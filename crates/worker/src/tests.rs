//! Domain verification against vuln-lab, and the re-check before every
//! verified scan (docs/MILESTONES.md M3).

use std::{collections::HashMap, sync::Arc};

use safe_http::{Client, RecordKind};
use sqlx::PgPool;
use uuid::Uuid;
use vuln_lab::{App, Lab, Twin};

use crate::{BrowserSlot, State, q, verify};

const SITE: &str = "verify.vuln-lab.test";
const REDIRECTING: &str = "verify-redirect.vuln-lab.test";

fn client(lab: &Lab, txt: Option<&str>) -> Client {
    let mut dns = vuln_lab::dns();
    if let Some(t) = txt {
        dns = dns.record(SITE, RecordKind::Txt, &format!("sealant-verify={t}"));
    }
    let mut b = Client::builder(Arc::new(dns));
    for (h, p) in lab.targets() {
        b = b.allow_lab_target(h, p);
    }
    b.build().unwrap()
}

async fn publish(lab: &Lab, method: &str, token: &str) {
    let url = format!("{}__lab/token", lab.get(App::Verify, Twin::Clean).http_url());
    let res =
        tokio::net::TcpStream::connect(("127.0.0.1", lab.get(App::Verify, Twin::Clean).http_port)).await;
    assert!(res.is_ok());
    // A tiny raw POST: the test talks to its own fixture, not through safe-http.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = format!(r#"{{"token":"{token}","method":"{method}"}}"#);
    let mut s = res.unwrap();
    let path = url
        .split_once(&format!(":{}", lab.get(App::Verify, Twin::Clean).http_port))
        .unwrap()
        .1;
    s.write_all(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {SITE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(
        String::from_utf8_lossy(&out).starts_with("HTTP/1.1 204"),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

fn bases(lab: &Lab, host: &str) -> Vec<safe_http::Url> {
    vuln_lab::bases(&lab.fixtures).remove(host).unwrap()
}

#[tokio::test]
async fn each_method_verifies_only_with_the_token_in_place() {
    let lab = Lab::start(None).await.unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    let b = bases(&lab, SITE);

    // DNS TXT
    assert!(
        verify::check(&client(&lab, None), SITE, "dns", token, &b)
            .await
            .is_err()
    );
    assert!(
        verify::check(&client(&lab, Some(token)), SITE, "dns", token, &b)
            .await
            .is_ok()
    );
    assert!(
        verify::check(&client(&lab, Some("other")), SITE, "dns", token, &b)
            .await
            .is_err()
    );

    let c = client(&lab, None);
    // File
    assert!(verify::check(&c, SITE, "file", token, &b).await.is_err());
    publish(&lab, "file", token).await;
    assert!(verify::check(&c, SITE, "file", token, &b).await.is_ok());
    assert!(verify::check(&c, SITE, "file", "wrong", &b).await.is_err());
    // Meta
    assert!(
        verify::check(&c, SITE, "meta", token, &b).await.is_err(),
        "file token isn't a meta tag"
    );
    publish(&lab, "meta", token).await;
    assert!(verify::check(&c, SITE, "meta", token, &b).await.is_ok());
    // Removing it stops verification.
    publish(&lab, "none", "").await;
    assert!(verify::check(&c, SITE, "meta", token, &b).await.is_err());
}

#[tokio::test]
async fn a_redirect_to_another_host_never_verifies() {
    let lab = Lab::start(None).await.unwrap();
    let token = "fedcba9876543210fedcba9876543210";
    publish(&lab, "file", token).await;
    let c = client(&lab, None);
    // verify-redirect.vuln-lab.test redirects to verify.vuln-lab.test, which has the token.
    let err = verify::check(&c, REDIRECTING, "file", token, &bases(&lab, REDIRECTING))
        .await
        .unwrap_err();
    assert!(err.contains("redirects to"), "{err}");
}

async fn verified_scan(pool: &PgPool, method: &str, token: &str) -> (Uuid, Uuid, q::ClaimedScan) {
    let mut c = pool.acquire().await.unwrap();
    let user = db::auth::create_user(&mut c, &format!("{}@example.com", Uuid::now_v7()), None, true)
        .await
        .unwrap();
    let ws = db::workspaces::personal(&mut c, user.id).await.unwrap().unwrap();
    let domain: Uuid = sqlx::query_scalar(
        "insert into domains (id, workspace_id, host, method, token, verified_at)
         values ($1, $2, $3, $4, $5, now()) returning id",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .bind(SITE)
    .bind(method)
    .bind(token)
    .fetch_one(&mut *c)
    .await
    .unwrap();
    let scan = db::scans::create(
        &mut c,
        db::scans::NewScan {
            owner: db::scans::Owner::Workspace {
                id: ws,
                user: user.id,
            },
            ip_prefix: "198.51.100.1/32",
            target_url: "http://verify.vuln-lab.test/",
            target_host: SITE,
            preset_id: "quick-check",
            verified: true,
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
        },
    )
    .await
    .unwrap();
    let Some(q::Claimed::Scan(claimed)) = q::claim(pool, "t", true).await.unwrap() else {
        panic!("expected the scan job")
    };
    assert_eq!(claimed.scan_id, scan);
    (domain, scan, claimed)
}

fn state(pool: &PgPool, lab: &Lab) -> State {
    State {
        pool: pool.clone(),
        client: client(lab, None),
        strict: client(lab, None),
        bases: vuln_lab::bases(&lab.fixtures),
        checks: Vec::new(),
        http_port_for: HashMap::new(),
        worker_id: "t".into(),
        browser: BrowserSlot(tokio::sync::RwLock::new(None)),
        ai: crate::ai_pass::AiConfig {
            server: Default::default(),
            kek: None,
        },
    }
}

struct Quiet(PgPool, Uuid);
#[async_trait::async_trait]
impl scanner_core::Progress for Quiet {
    async fn emit(&self, e: scanner_core::Event) {
        let data = serde_json::to_value(&e).unwrap();
        q::event(&self.0, self.1, "stage", &data).await.unwrap();
    }
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn the_token_is_rechecked_before_every_verified_scan(pool: PgPool) {
    let lab = Lab::start(None).await.unwrap();
    let st = state(&pool, &lab);
    let token = "00112233445566778899aabbccddeeff";

    // Token in place: the scan stays verified.
    publish(&lab, "file", token).await;
    let (_, scan, claimed) = verified_scan(&pool, "file", token).await;
    assert!(crate::recheck(&st, &claimed, &Quiet(pool.clone(), scan)).await);

    // Token gone: the scan drops to passive, says why, and the domain loses its verification.
    publish(&lab, "none", "").await;
    let (domain, scan, claimed) = verified_scan(&pool, "file", token).await;
    assert!(!crate::recheck(&st, &claimed, &Quiet(pool.clone(), scan)).await);
    let (verified, reason): (bool, Option<String>) =
        sqlx::query_as("select verified, downgraded_reason from scans where id = $1")
            .bind(scan)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!verified);
    assert!(reason.unwrap().contains("passive only"));
    let still: Option<time::OffsetDateTime> =
        sqlx::query_scalar("select verified_at from domains where id = $1")
            .bind(domain)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(still.is_none(), "the domain is no longer verified");
    let actions: Vec<String> = sqlx::query_scalar("select action from audit_log order by id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(
        actions.contains(&"scan.verified_start".to_owned()) && actions.contains(&"domain.lost".to_owned()),
        "{actions:?}"
    );
}
