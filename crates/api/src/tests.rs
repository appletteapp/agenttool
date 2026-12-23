//! API tests against a real Postgres (sqlx::test gives each test its own
//! database). The app runs with both pools, as in production: tenant reads
//! go through `sealant_app` under row-level security.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
};
use safe_http::{Client, StaticDns};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{AppState, app, limits, mail, oauth, password, turnstile};

const ORIGIN: &str = "http://app.test";

fn dns() -> StaticDns {
    StaticDns::new()
        .ip("site.example", "1.1.1.1".parse().unwrap())
        .ip("www.site.example", "1.1.1.1".parse().unwrap())
        .ip("other.example", "1.1.1.4".parse().unwrap())
        .ip("private.example", "10.0.0.5".parse().unwrap())
        .ip("optout.example", "1.1.1.2".parse().unwrap())
        .ip("www.optout.example", "1.1.1.3".parse().unwrap())
        .record("optout.example", safe_http::RecordKind::Txt, "sealant-optout")
}

async fn state(pool: &PgPool, oauth: oauth::Providers) -> AppState {
    let pools = db::Pools::for_tests(pool).await.unwrap();
    AppState {
        mailer: Arc::new(mail::Outbox {
            pool: pools.system.clone(),
        }),
        pools,
        sealer: crypto::Sealer::from_base64(&crypto::new_master_key().unwrap()).unwrap(),
        breached: Arc::new(password::NeverBreached),
        oauth,
        // Generous, so tests exercise logic rather than throttling.
        limits: limits::Limits::relaxed(),
        dummy_hash: password::dummy_hash(),
        scanner_policy: Client::builder(Arc::new(dns())).build().unwrap(),
        turnstile: Arc::new(turnstile::Fake),
        turnstile_site_key: "1x00000000000000000000AA".into(),
        app_origin: ORIGIN.into(),
        trusted_proxy: None,
        streams: crate::scans::StreamLimits::default(),
        // No network: provider hosts don't resolve in the test DNS.
        ai: ai::config::ServerAi {
            client: Some(Client::builder(Arc::new(dns())).build().unwrap()),
            ..Default::default()
        },
        ai_kek: Some(crypto::Sealer::from_base64(&crypto::new_master_key().unwrap()).unwrap()),
    }
}

async fn test_app(pool: &PgPool) -> Router {
    app(Arc::new(state(pool, oauth::Providers::default()).await))
}

struct Res {
    status: StatusCode,
    body: Value,
    raw: String,
    location: Option<String>,
}

/// A browser: a cookie jar, a client IP and the session's CSRF token.
struct Agent {
    app: Router,
    ip: String,
    jar: HashMap<String, String>,
    csrf: Option<String>,
}

impl Agent {
    fn new(app: &Router, ip: &str) -> Self {
        Self {
            app: app.clone(),
            ip: ip.into(),
            jar: HashMap::new(),
            csrf: None,
        }
    }

    async fn req(&mut self, method: &str, path: &str, body: Option<Value>) -> Res {
        let mut r = Request::builder()
            .method(method)
            .uri(path)
            .header(header::ORIGIN, ORIGIN);
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            r = r.header(header::COOKIE, c.join("; "));
        }
        if let Some(t) = &self.csrf {
            r = r.header("x-csrf-token", t);
        }
        let body = match body {
            Some(b) => {
                r = r.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let mut req = r.body(body).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(self.ip.parse().unwrap(), 5000)));
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        for v in res.headers().get_all(header::SET_COOKIE) {
            let v = v.to_str().unwrap();
            let pair = v.split(';').next().unwrap();
            let (k, val) = pair.split_once('=').unwrap();
            if v.contains("Max-Age=0") {
                self.jar.remove(k);
            } else {
                self.jar.insert(k.into(), val.into());
            }
        }
        let location = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        Res {
            status,
            raw: String::from_utf8_lossy(&bytes).into_owned(),
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            location,
        }
    }

    async fn get(&mut self, path: &str) -> Res {
        self.req("GET", path, None).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Res {
        self.req("POST", path, Some(body)).await
    }

    async fn guest(&mut self) {
        let r = self
            .post(
                "/api/guest/session",
                json!({ "turnstile_token": turnstile::DUMMY_TOKEN }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        assert!(self.jar.contains_key(crate::guest::COOKIE));
    }

    /// Fetches /api/me and keeps the CSRF token.
    async fn me(&mut self) -> Value {
        let r = self.get("/api/me").await;
        if let Some(t) = r.body["csrf_token"].as_str() {
            self.csrf = Some(t.into());
        }
        r.body
    }

    fn personal(me: &Value) -> String {
        me["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["kind"] == "personal")
            .unwrap()["workspace_id"]
            .as_str()
            .unwrap()
            .into()
    }
}

/// The token from the newest outbox mail to `to`.
async fn mailed_token(pool: &PgPool, to: &str) -> (String, String) {
    let mut c = pool.acquire().await.unwrap();
    let mail = db::auth::outbox_latest(&mut c, &to.to_lowercase())
        .await
        .unwrap()
        .expect("a mail");
    let frag = mail
        .text_body
        .split('#')
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let params: HashMap<String, String> = url::form_urlencoded::parse(frag.as_bytes())
        .into_owned()
        .collect();
    (
        params.get("purpose").cloned().unwrap_or_default(),
        params["token"].clone(),
    )
}

/// Signs up `email` through the emailed link; returns the /api/me body.
async fn sign_up(a: &mut Agent, pool: &PgPool, email: &str) -> Value {
    let r = a
        .post(
            "/api/auth/signup",
            json!({ "email": email, "password": "a long unbreached phrase" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.raw);
    let (purpose, token) = mailed_token(pool, email).await;
    assert_eq!(purpose, "signup");
    let r = a
        .post("/api/auth/consume", json!({ "purpose": purpose, "token": token }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    a.me().await
}

async fn scan(a: &mut Agent, url: &str, ws: Option<&str>) -> Res {
    let mut body = json!({ "url": url });
    if let Some(ws) = ws {
        body["workspace_id"] = json!(ws);
    }
    a.post("/api/scans", body).await
}

// Guests (M1, unchanged behaviour) ------------------------------------------------

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn private_targets_are_refused_at_intake(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.1");
    a.guest().await;
    for url in [
        "http://127.0.0.1",
        "http://2130706433",
        "http://[::1]",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1",
        "http://192.168.1.1",
        "http://100.64.0.1",
        "http://private.example",
    ] {
        let r = scan(&mut a, url, None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{url}");
        assert_eq!(
            r.body["error"], "That address points to a private network.",
            "{url}"
        );
    }
    assert_eq!(
        scan(&mut a, "file:///etc/passwd", None).await.body["error"],
        "Only http and https addresses can be scanned."
    );
    assert_eq!(
        scan(&mut a, "http://localhost.", None).await.body["error"],
        "That name is reserved for local networks."
    );
    assert_eq!(
        scan(&mut a, "https://nowhere.example", None).await.body["error"],
        "We couldn't find that domain."
    );
    assert_eq!(
        scan(&mut a, "https://optout.example", None).await.body["error"],
        "This site's owner has opted out of Sealant scans."
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn fourth_guest_scan_in_a_day_is_refused(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.2");
    a.guest().await;
    for _ in 0..3 {
        assert_eq!(
            scan(&mut a, "https://site.example", None).await.status,
            StatusCode::CREATED
        );
        done_all(&pool).await;
    }
    let r = scan(&mut a, "https://site.example", None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r.body["error"],
        "You've used today's 3 free scans. Create a free account for more, or come back tomorrow."
    );
    // A new guest session from the same network is refused too (per-IP limit),
    // although the app role can't see the first session's rows.
    let mut b = Agent::new(&app, "198.51.100.2");
    b.guest().await;
    let r = scan(&mut b, "https://site.example", None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        r.body["error"]
            .as_str()
            .unwrap()
            .starts_with("This network has used")
    );
}

/// Marks every scan finished, so the 3-per-host concurrency limit doesn't
/// interfere with tests about other limits.
async fn done_all(pool: &PgPool) {
    sqlx::query("update scans set status = 'done' where status in ('queued', 'running')")
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn ipv6_guests_share_a_64(pool: PgPool) {
    let app = test_app(&pool).await;
    for i in 1..=3 {
        let mut a = Agent::new(&app, &format!("2001:db8:5:6::{i}"));
        a.guest().await;
        assert_eq!(
            scan(&mut a, "https://site.example", None).await.status,
            StatusCode::CREATED
        );
        done_all(&pool).await;
    }
    let mut a = Agent::new(&app, "2001:db8:5:6:ffff::9");
    a.guest().await;
    assert_eq!(
        scan(&mut a, "https://site.example", None).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn writes_need_our_origin_and_a_session(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut req = Request::post("/api/guest/session")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "turnstile_token": turnstile::DUMMY_TOKEN }).to_string(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 3], 1))));
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let mut a = Agent::new(&app, "198.51.100.3");
    let r = a
        .post("/api/guest/session", json!({ "turnstile_token": "bad" }))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(a.jar.is_empty());
    a.jar.insert(crate::guest::COOKIE.into(), "0".repeat(64));
    assert_eq!(
        scan(&mut a, "https://site.example", None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn one_guest_cannot_read_or_cancel_anothers_scan(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.4");
    let mut b = Agent::new(&app, "198.51.100.5");
    a.guest().await;
    b.guest().await;
    let id = scan(&mut a, "https://site.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(a.get(&format!("/api/scans/{id}")).await.status, StatusCode::OK);
    for (m, p) in [
        ("GET", format!("/api/scans/{id}")),
        ("GET", format!("/api/scans/{id}/events")),
        ("POST", format!("/api/scans/{id}/cancel")),
    ] {
        assert_eq!(b.req(m, &p, None).await.status, StatusCode::NOT_FOUND, "{m} {p}");
    }
    assert_eq!(
        a.req("POST", &format!("/api/scans/{id}/cancel"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn sse_streams_and_resumes_from_last_event_id(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.6");
    a.guest().await;
    let id: Uuid = scan(&mut a, "https://site.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    for e in [
        json!({"kind":"stage","stage":"recon","state":"done"}),
        json!({"kind":"done","score":100,"grade":"A+","findings":0,"requests":3}),
    ] {
        db::worker::event(&pool, id, e["kind"].as_str().unwrap(), &e)
            .await
            .unwrap();
    }
    let all = a.get(&format!("/api/scans/{id}/events")).await.raw;
    let ids: Vec<i64> = all
        .lines()
        .filter_map(|l| l.strip_prefix("id: "))
        .map(|v| v.parse().unwrap())
        .collect();
    assert_eq!(ids.len(), 3, "intake, recon, done: {all}");
    assert!(all.contains("\"kind\":\"done\""));

    let cookie: Vec<String> = a.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut req = Request::get(format!("/api/scans/{id}/events"))
        .header(header::COOKIE, cookie.join("; "))
        .header("last-event-id", ids[1].to_string())
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 6], 1))));
    let res = app.clone().oneshot(req).await.unwrap();
    let rest = String::from_utf8(to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
    let rest_ids: Vec<&str> = rest.lines().filter_map(|l| l.strip_prefix("id: ")).collect();
    assert_eq!(rest_ids, [ids[2].to_string()]);
}

#[test]
fn live_streams_are_capped_per_guest_and_released_on_drop() {
    let limits = crate::scans::StreamLimits::default();
    let g = Uuid::now_v7();
    let a = limits.acquire_for_test(g).unwrap();
    let _b = limits.acquire_for_test(g).unwrap();
    assert!(limits.acquire_for_test(g).is_err(), "third stream for one guest");
    assert!(
        limits.acquire_for_test(Uuid::now_v7()).is_ok(),
        "other guests unaffected"
    );
    drop(a);
    assert!(limits.acquire_for_test(g).is_ok(), "slot released on drop");
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn healthz_pings_the_database(pool: PgPool) {
    let app = test_app(&pool).await;
    let r = Agent::new(&app, "198.51.100.7").get("/healthz").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, json!({ "status": "ok" }));
}

// Accounts ----------------------------------------------------------------------

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn a_guests_scans_move_into_the_new_account_on_sign_up(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.10");
    a.guest().await;
    let first = scan(&mut a, "https://site.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    done_all(&pool).await;
    let second = scan(&mut a, "https://other.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let me = sign_up(&mut a, &pool, "Ama@Example.com").await;
    assert_eq!(me["user"]["email"], "ama@example.com");
    assert!(
        !a.jar.contains_key(crate::guest::COOKIE),
        "guest cookie cleared after claiming"
    );
    let ws = Agent::personal(&me);
    let list = a.get(&format!("/api/workspaces/{ws}/scans")).await;
    let ids: Vec<&str> = list
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&first.as_str()) && ids.contains(&second.as_str()),
        "{}",
        list.raw
    );
    let r = a.get(&format!("/api/scans/{first}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["scan"]["workspace_id"], json!(ws));
    // History now follows the Free plan (30 days), not the guest's 24 hours.
    let expires: time::OffsetDateTime = time::OffsetDateTime::parse(
        r.body["scan"]["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(expires > time::OffsetDateTime::now_utc() + time::Duration::days(29));
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn sign_up_and_magic_links_answer_the_same_for_existing_addresses(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.11");
    sign_up(&mut a, &pool, "kofi@example.com").await;
    let mut b = Agent::new(&app, "198.51.100.12");
    let existing = b
        .post(
            "/api/auth/signup",
            json!({ "email": "kofi@example.com", "password": "another long phrase" }),
        )
        .await;
    let new = b
        .post(
            "/api/auth/signup",
            json!({ "email": "esi@example.com", "password": "another long phrase" }),
        )
        .await;
    assert_eq!((existing.status, existing.raw), (new.status, new.raw));
    // The existing account's password is unchanged: only the owner's old one works.
    let r = b
        .post(
            "/api/auth/login",
            json!({ "email": "kofi@example.com", "password": "another long phrase" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = b
        .post(
            "/api/auth/login",
            json!({ "email": "kofi@example.com", "password": "a long unbreached phrase" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    // Unknown address and wrong password read the same.
    let unknown = b
        .post(
            "/api/auth/login",
            json!({ "email": "nobody@example.com", "password": "whatever phrase" }),
        )
        .await;
    let wrong = b
        .post(
            "/api/auth/login",
            json!({ "email": "kofi@example.com", "password": "whatever phrase" }),
        )
        .await;
    assert_eq!((unknown.status, unknown.raw), (wrong.status, wrong.raw));
    // Breached passwords are refused at sign-up.
    let r = b
        .post(
            "/api/auth/signup",
            json!({ "email": "yaw@example.com", "password": "password123456" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn email_links_work_once(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.13");
    assert_eq!(
        a.post("/api/auth/magic-link", json!({ "email": "afia@example.com" }))
            .await
            .status,
        StatusCode::ACCEPTED
    );
    let (purpose, token) = mailed_token(&pool, "afia@example.com").await;
    assert_eq!(purpose, "magic");
    let r = a
        .post("/api/auth/consume", json!({ "purpose": "magic", "token": token }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(a.me().await["user"]["email"], "afia@example.com");
    let mut b = Agent::new(&app, "198.51.100.14");
    let r = b
        .post("/api/auth/consume", json!({ "purpose": "magic", "token": token }))
        .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "a used link must not work twice"
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn signed_in_writes_need_the_csrf_token(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.15");
    sign_up(&mut a, &pool, "abena@example.com").await;
    let token = a.csrf.take();
    let r = a.post("/api/workspaces", json!({ "name": "Team" })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.raw);
    a.csrf = token;
    assert_eq!(
        a.post("/api/workspaces", json!({ "name": "Team" })).await.status,
        StatusCode::CREATED
    );
    // Logout ends the session.
    assert_eq!(
        a.post("/api/auth/logout", json!({})).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(a.get("/api/me").await.status, StatusCode::UNAUTHORIZED);
}

// IDOR and row-level security ------------------------------------------------------

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn user_b_cannot_reach_user_as_objects_by_id(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.20");
    let mut b = Agent::new(&app, "198.51.100.21");
    let me_a = sign_up(&mut a, &pool, "a@example.com").await;
    sign_up(&mut b, &pool, "b@example.com").await;
    let ws = Agent::personal(&me_a);
    let team = a.post("/api/workspaces", json!({ "name": "A team" })).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan_id = scan(&mut a, "https://site.example", Some(&ws)).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let domain = a
        .post(
            &format!("/api/workspaces/{team}/domains"),
            json!({ "host": "site.example", "method": "file" }),
        )
        .await
        .body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let invite = a
        .post(
            &format!("/api/workspaces/{team}/invites"),
            json!({ "email": "c@example.com", "role": "member" }),
        )
        .await;
    assert_eq!(invite.status, StatusCode::NO_CONTENT);
    let a_user = me_a["user"]["id"].as_str().unwrap();
    let key = a
        .post(
            &format!("/api/workspaces/{team}/ai/keys"),
            json!({ "provider": "anthropic", "key": "sk-ant-test-0000000000001234" }),
        )
        .await;
    assert_eq!(key.status, StatusCode::CREATED, "{}", key.raw);
    let kid = key.body["id"].as_str().unwrap().to_owned();
    let rid = uuid::Uuid::now_v7();

    let probes = [
        ("GET", format!("/api/scans/{scan_id}/ai"), None),
        ("POST", format!("/api/scans/{scan_id}/ai"), Some(json!({}))),
        ("GET", format!("/api/scans/{scan_id}/ai/requests"), None),
        (
            "POST",
            format!("/api/scans/{scan_id}/ai/requests/{rid}"),
            Some(json!({})),
        ),
        (
            "POST",
            format!("/api/scans/{scan_id}/ask"),
            Some(json!({ "question": "what?" })),
        ),
        ("GET", format!("/api/workspaces/{team}/ai"), None),
        (
            "PUT",
            format!("/api/workspaces/{team}/ai"),
            Some(json!({ "off_cloud": true, "routes": {} })),
        ),
        (
            "POST",
            format!("/api/workspaces/{team}/ai/keys"),
            Some(json!({ "provider": "openai", "key": "sk-test-000000000000" })),
        ),
        ("DELETE", format!("/api/workspaces/{team}/ai/keys/{kid}"), None),
        (
            "POST",
            format!("/api/workspaces/{team}/ai/keys/{kid}/test"),
            Some(json!({})),
        ),
        ("GET", format!("/api/scans/{scan_id}"), None),
        ("GET", format!("/api/scans/{scan_id}/events"), None),
        ("POST", format!("/api/scans/{scan_id}/cancel"), Some(json!({}))),
        ("GET", format!("/api/workspaces/{ws}"), None),
        ("GET", format!("/api/workspaces/{team}"), None),
        (
            "PATCH",
            format!("/api/workspaces/{team}"),
            Some(json!({ "name": "pwned" })),
        ),
        ("GET", format!("/api/workspaces/{team}/members"), None),
        (
            "PATCH",
            format!("/api/workspaces/{team}/members/{a_user}"),
            Some(json!({ "role": "viewer" })),
        ),
        ("DELETE", format!("/api/workspaces/{team}/members/{a_user}"), None),
        (
            "POST",
            format!("/api/workspaces/{team}/invites"),
            Some(json!({ "email": "x@example.com", "role": "admin" })),
        ),
        ("GET", format!("/api/workspaces/{team}/audit"), None),
        ("GET", format!("/api/workspaces/{ws}/scans"), None),
        ("GET", format!("/api/workspaces/{team}/domains"), None),
        (
            "POST",
            format!("/api/workspaces/{team}/domains"),
            Some(json!({ "host": "x.example", "method": "dns" })),
        ),
        ("DELETE", format!("/api/workspaces/{team}/domains/{domain}"), None),
        (
            "POST",
            format!("/api/workspaces/{team}/domains/{domain}/check"),
            Some(json!({})),
        ),
        (
            "POST",
            "/api/scans".to_owned(),
            Some(json!({ "url": "https://site.example", "workspace_id": ws })),
        ),
    ];
    for (m, p, body) in &probes {
        let r = b.req(m, p, body.clone()).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{m} {p}: {}", r.raw);
    }
    // Nothing changed for A.
    assert_eq!(
        a.get(&format!("/api/workspaces/{team}")).await.body["name"],
        "A team"
    );
    assert_eq!(
        a.get(&format!("/api/scans/{scan_id}")).await.status,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn a_role_in_one_workspace_grants_nothing_in_another(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.22");
    let mut b = Agent::new(&app, "198.51.100.23");
    sign_up(&mut a, &pool, "owner@example.com").await;
    let me_b = sign_up(&mut b, &pool, "viewer@example.com").await;
    let team = a.post("/api/workspaces", json!({ "name": "Shared" })).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    a.post(
        &format!("/api/workspaces/{team}/invites"),
        json!({ "email": "viewer@example.com", "role": "viewer" }),
    )
    .await;
    let token = {
        let mut c = pool.acquire().await.unwrap();
        let mail = db::auth::outbox_latest(&mut c, "viewer@example.com")
            .await
            .unwrap()
            .unwrap();
        mail.text_body.split("#token=").nth(1).unwrap()[..64].to_owned()
    };
    assert_eq!(
        b.post("/api/invites/accept", json!({ "token": token }))
            .await
            .status,
        StatusCode::OK
    );
    // B owns their personal workspace; in Shared they're only a viewer.
    let b_ws = Agent::personal(&me_b);
    assert_eq!(
        scan(&mut b, "https://site.example", Some(&b_ws)).await.status,
        StatusCode::CREATED
    );
    let team_scan = scan(&mut a, "https://other.example", Some(&team)).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        b.get(&format!("/api/scans/{team_scan}")).await.status,
        StatusCode::OK,
        "viewers can read"
    );
    assert_eq!(
        b.get(&format!("/api/workspaces/{team}/scans")).await.status,
        StatusCode::OK
    );
    for (m, p, body) in [
        ("POST", format!("/api/scans/{team_scan}/cancel"), json!({})),
        (
            "POST",
            "/api/scans".to_owned(),
            json!({ "url": "https://site.example", "workspace_id": team }),
        ),
        (
            "POST",
            format!("/api/workspaces/{team}/domains"),
            json!({ "host": "site.example", "method": "dns" }),
        ),
        (
            "POST",
            format!("/api/workspaces/{team}/invites"),
            json!({ "email": "z@example.com", "role": "viewer" }),
        ),
        (
            "PATCH",
            format!("/api/workspaces/{team}"),
            json!({ "name": "renamed" }),
        ),
        ("GET", format!("/api/workspaces/{team}/audit"), json!(null)),
    ] {
        let body = if body.is_null() { None } else { Some(body) };
        let r = b.req(m, &p, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {p}: {}", r.raw);
    }
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn row_level_security_holds_even_for_an_unscoped_query(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.24");
    let mut b = Agent::new(&app, "198.51.100.25");
    let ws_a = Agent::personal(&sign_up(&mut a, &pool, "rls-a@example.com").await);
    let ws_b = Agent::personal(&sign_up(&mut b, &pool, "rls-b@example.com").await);
    scan(&mut a, "https://site.example", Some(&ws_a)).await;
    done_all(&pool).await;
    scan(&mut b, "https://other.example", Some(&ws_b)).await;

    let pools = db::Pools::for_tests(&pool).await.unwrap();
    let count = |sql: &'static str| sqlx::query_scalar::<_, i64>(sql);
    // A deliberately unscoped query through the app role sees only the scope's rows.
    let mut tx = db::tenant(&pools.app, &db::Scope::workspace(ws_b.parse().unwrap()))
        .await
        .unwrap();
    assert_eq!(
        count("select count(*) from scans")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        count("select count(*) from workspaces")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        count("select count(*) from scan_events")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    // A reused connection with no setting sees nothing, and doesn't error.
    let mut c = pools.app.acquire().await.unwrap();
    assert_eq!(
        count("select count(*) from scans")
            .fetch_one(&mut *c)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        count("select count(*) from domains")
            .fetch_one(&mut *c)
            .await
            .unwrap(),
        0
    );
    // The app role can't read auth tables at all.
    assert!(
        count("select count(*) from users")
            .fetch_one(&mut *c)
            .await
            .is_err()
    );
    assert!(
        count("select count(*) from sessions")
            .fetch_one(&mut *c)
            .await
            .is_err()
    );
}

// Shared limits and verification scope -------------------------------------------

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn the_per_host_limit_counts_every_users_scans(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut users = Vec::new();
    for i in 0..3 {
        let mut a = Agent::new(&app, &format!("198.51.100.{}", 30 + i));
        let ws = Agent::personal(&sign_up(&mut a, &pool, &format!("host{i}@example.com")).await);
        users.push((a, ws));
    }
    // 15 + 5 unverified scans of one host from two workspaces...
    for _ in 0..15 {
        let (a, ws) = &mut users[0];
        let ws = ws.clone();
        assert_eq!(
            scan(a, "https://site.example", Some(&ws)).await.status,
            StatusCode::CREATED
        );
        done_all(&pool).await;
    }
    for _ in 0..5 {
        let (a, ws) = &mut users[1];
        let ws = ws.clone();
        assert_eq!(
            scan(a, "https://site.example", Some(&ws)).await.status,
            StatusCode::CREATED
        );
        done_all(&pool).await;
    }
    // ...and a third user's next one is refused: the limit is per host, shared.
    let (a, ws) = &mut users[2];
    let ws = ws.clone();
    let r = scan(a, "https://site.example", Some(&ws)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.raw);
    assert!(
        r.body["error"]
            .as_str()
            .unwrap()
            .contains("scanned too often today")
    );
    // The first workspace hit its own monthly Free limit too.
    let (a0, ws0) = &mut users[0];
    let ws0 = ws0.clone();
    let r = scan(a0, "https://other.example", Some(&ws0)).await;
    assert!(
        r.body["error"]
            .as_str()
            .unwrap()
            .contains("this month's 15 scans"),
        "{}",
        r.raw
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn a_host_verified_by_one_workspace_isnt_verified_for_another(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.40");
    let mut b = Agent::new(&app, "198.51.100.41");
    let ws_a = Agent::personal(&sign_up(&mut a, &pool, "va@example.com").await);
    let ws_b = Agent::personal(&sign_up(&mut b, &pool, "vb@example.com").await);
    let d = a
        .post(
            &format!("/api/workspaces/{ws_a}/domains"),
            json!({ "host": "site.example", "method": "dns" }),
        )
        .await;
    let d_id: Uuid = d.body["id"].as_str().unwrap().parse().unwrap();
    // Stand in for the worker's successful check.
    let mut c = pool.acquire().await.unwrap();
    db::domains::record_check(&mut c, d_id, None).await.unwrap();
    assert_eq!(
        scan(&mut a, "https://www.site.example", Some(&ws_a)).await.body["verified"],
        true,
        "TXT covers subdomains"
    );
    done_all(&pool).await;
    assert_eq!(
        scan(&mut b, "https://site.example", Some(&ws_b)).await.body["verified"],
        false
    );
}

// Two-factor ----------------------------------------------------------------------

fn code_for(setup_key: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(setup_key).unwrap();
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_account_name("t")
        .build()
        .unwrap()
        .generate_current()
        .to_string()
}

/// Turns 2FA on; returns the setup key, the recovery codes and the code used.
async fn enable_2fa_with_code(a: &mut Agent) -> (String, Vec<String>, String) {
    let setup = a.post("/api/auth/totp/setup", json!({})).await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.raw);
    let key = setup.body["setup_key"].as_str().unwrap().to_owned();
    let used = code_for(&key);
    let r = a.post("/api/auth/totp/enable", json!({ "code": used })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let codes = r.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    (key, codes, used)
}

async fn enable_2fa(a: &mut Agent) -> (String, Vec<String>) {
    let (key, codes, _) = enable_2fa_with_code(a).await;
    (key, codes)
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn every_sign_in_path_goes_through_the_2fa_gate(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.50");
    sign_up(&mut a, &pool, "totp@example.com").await;
    let r = a
        .post(
            "/api/auth/password",
            json!({ "current": "a long unbreached phrase", "new": "a long unbreached phrase 2" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    let (_, recovery, used) = enable_2fa_with_code(&mut a).await;
    assert_eq!(recovery.len(), 10);

    // Password sign-in: pending until the second factor.
    let mut b = Agent::new(&app, "198.51.100.51");
    let r = b
        .post(
            "/api/auth/login",
            json!({ "email": "totp@example.com", "password": "a long unbreached phrase 2" }),
        )
        .await;
    assert_eq!(r.body["mfa_required"], true, "{}", r.raw);
    assert_eq!(b.me().await["mfa_required"], true);
    assert_eq!(b.get("/api/workspaces").await.status, StatusCode::UNAUTHORIZED);
    // The exact code that enabled 2FA can't be replayed, even if a new
    // 30-second step has started since (it still falls within the skew).
    let r = b.post("/api/auth/totp/verify", json!({ "code": used })).await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "a used time step must not work again"
    );
    // A recovery code works, once.
    let r = b
        .post("/api/auth/totp/verify", json!({ "recovery_code": recovery[0] }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    b.me().await;
    assert_eq!(b.get("/api/workspaces").await.status, StatusCode::OK);

    // Magic link sign-in is gated too.
    let mut c = Agent::new(&app, "198.51.100.52");
    c.post("/api/auth/magic-link", json!({ "email": "totp@example.com" }))
        .await;
    let (_, token) = mailed_token(&pool, "totp@example.com").await;
    let r = c
        .post("/api/auth/consume", json!({ "purpose": "magic", "token": token }))
        .await;
    assert_eq!(r.body["mfa_required"], true);
    assert_eq!(c.me().await["mfa_required"], true); // pending sessions get a CSRF token too
    let r = c
        .post("/api/auth/totp/verify", json!({ "recovery_code": recovery[0] }))
        .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "a used recovery code must not work again"
    );

    // Five wrong codes end the pending session.
    for _ in 0..4 {
        c.post("/api/auth/totp/verify", json!({ "code": "000000" })).await;
    }
    let r = c.post("/api/auth/totp/verify", json!({ "code": "000000" })).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.raw);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn a_workspace_can_require_2fa_for_its_owners(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.60");
    let mut b = Agent::new(&app, "198.51.100.61");
    sign_up(&mut a, &pool, "own1@example.com").await;
    let me_b = sign_up(&mut b, &pool, "own2@example.com").await;
    let team = a.post("/api/workspaces", json!({ "name": "Strict" })).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Can't turn it on while an owner (A) lacks 2FA.
    let r = a
        .req(
            "PATCH",
            &format!("/api/workspaces/{team}"),
            Some(json!({ "require_owner_2fa": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
    enable_2fa(&mut a).await;
    a.me().await; // enabling revoked nothing for this session; refresh CSRF anyway
    let r = a
        .req(
            "PATCH",
            &format!("/api/workspaces/{team}"),
            Some(json!({ "require_owner_2fa": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);

    // B joins and is made an owner without 2FA: the workspace refuses them.
    a.post(
        &format!("/api/workspaces/{team}/invites"),
        json!({ "email": "own2@example.com", "role": "admin" }),
    )
    .await;
    let token = {
        let mut c = pool.acquire().await.unwrap();
        let mail = db::auth::outbox_latest(&mut c, "own2@example.com")
            .await
            .unwrap()
            .unwrap();
        mail.text_body.split("#token=").nth(1).unwrap()[..64].to_owned()
    };
    b.post("/api/invites/accept", json!({ "token": token })).await;
    let b_id = me_b["user"]["id"].as_str().unwrap();
    let r = a
        .req(
            "PATCH",
            &format!("/api/workspaces/{team}/members/{b_id}"),
            Some(json!({ "role": "owner" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    // Role changes end B's sessions; B signs in again.
    assert_eq!(b.get("/api/me").await.status, StatusCode::UNAUTHORIZED);
    b.post(
        "/api/auth/login",
        json!({ "email": "own2@example.com", "password": "a long unbreached phrase" }),
    )
    .await;
    b.me().await;
    let r = b.get(&format!("/api/workspaces/{team}/scans")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.body["error"], crate::workspaces::TWO_FA_NEEDED);
    // Their personal workspace still works, and 2FA opens the team one.
    assert_eq!(
        b.get(&format!("/api/workspaces/{}/scans", Agent::personal(&me_b)))
            .await
            .status,
        StatusCode::OK
    );
    enable_2fa(&mut b).await;
    assert_eq!(
        b.get(&format!("/api/workspaces/{team}/scans")).await.status,
        StatusCode::OK
    );
    // An owner of a 2FA workspace can't turn 2FA off.
    let r = b
        .post("/api/auth/totp/disable", json!({ "code": "123456" }))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn invites_need_the_invited_address_and_owners_cant_all_leave(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.70");
    let mut c = Agent::new(&app, "198.51.100.71");
    let me_a = sign_up(&mut a, &pool, "inviter@example.com").await;
    sign_up(&mut c, &pool, "someone-else@example.com").await;
    let team = a.post("/api/workspaces", json!({ "name": "T" })).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    a.post(
        &format!("/api/workspaces/{team}/invites"),
        json!({ "email": "invited@example.com", "role": "member" }),
    )
    .await;
    let token = {
        let mut conn = pool.acquire().await.unwrap();
        let mail = db::auth::outbox_latest(&mut conn, "invited@example.com")
            .await
            .unwrap()
            .unwrap();
        mail.text_body.split("#token=").nth(1).unwrap()[..64].to_owned()
    };
    let r = c.post("/api/invites/accept", json!({ "token": token })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body["error"].as_str().unwrap().contains("different address"));
    // The last owner can't leave or be demoted.
    let a_id = me_a["user"]["id"].as_str().unwrap();
    let r = a
        .req("DELETE", &format!("/api/workspaces/{team}/members/{a_id}"), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
    let r = a
        .req(
            "PATCH",
            &format!("/api/workspaces/{team}/members/{a_id}"),
            Some(json!({ "role": "admin" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
    // The audit log recorded the invite.
    let log = a.get(&format!("/api/workspaces/{team}/audit")).await;
    assert!(log.raw.contains("member.invited"), "{}", log.raw);
}

// OAuth -------------------------------------------------------------------------------

/// A fake GitHub on 127.0.0.1 (lab target), for the whole sign-in flow.
async fn fake_github() -> (u16, oauth::Provider) {
    use axum::{
        Json,
        routing::{get, post},
    };
    let app = Router::new()
        .route("/login/oauth/access_token", post(|| async { Json(json!({ "access_token": "gho_test", "token_type": "bearer" })) }))
        .route("/user", get(|| async { Json(json!({ "id": 4242 })) }))
        .route(
            "/user/emails",
            get(|| async { Json(json!([{ "email": "Octo@Example.com", "primary": true, "verified": true, "visibility": null }])) }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let base = format!("http://github.vuln-lab.test:{port}/");
    let p = oauth::Provider {
        name: "github",
        client_id: "cid".into(),
        client_secret: "csecret".into(),
        authorize_url: safe_http::Url::parse(&format!("{base}login/oauth/authorize")).unwrap(),
        token_url: safe_http::Url::parse(&format!("{base}login/oauth/access_token")).unwrap(),
        api_base: safe_http::Url::parse(&base).unwrap(),
    };
    (port, p)
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn github_sign_in_creates_links_and_resists_login_csrf(pool: PgPool) {
    let (port, provider) = fake_github().await;
    let client = Client::builder(Arc::new(
        StaticDns::new().ip("github.vuln-lab.test", "127.0.0.1".parse().unwrap()),
    ))
    .allow_lab_target("github.vuln-lab.test", port)
    .build()
    .unwrap();
    let providers = oauth::Providers {
        github: Some(provider),
        google: None,
        client: Some(client),
    };
    let app = app(Arc::new(state(&pool, providers).await));
    let mut a = Agent::new(&app, "198.51.100.80");
    let start = a.get("/api/auth/oauth/github/start").await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let loc = safe_http::Url::parse(start.location.as_deref().unwrap()).unwrap();
    let q: HashMap<String, String> = loc.query_pairs().into_owned().collect();
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(a.jar.contains_key(oauth::COOKIE));

    // Another browser (no flow cookie) can't complete this flow: login CSRF.
    let mut evil = Agent::new(&app, "198.51.100.81");
    let r = evil
        .get(&format!(
            "/api/auth/oauth/github/callback?code=x&state={}",
            q["state"]
        ))
        .await;
    assert_eq!(r.location.as_deref(), Some("/signin?error=expired"));
    // A wrong state fails too.
    let mut a2 = Agent::new(&app, "198.51.100.80");
    a2.jar = a.jar.clone();
    let r = a2.get("/api/auth/oauth/github/callback?code=x&state=wrong").await;
    assert_eq!(r.location.as_deref(), Some("/signin?error=expired"));

    let r = a
        .get(&format!(
            "/api/auth/oauth/github/callback?code=x&state={}",
            q["state"]
        ))
        .await;
    assert_eq!(r.location.as_deref(), Some("/app"), "{}", r.raw);
    let me = a.me().await;
    assert_eq!(me["user"]["email"], "octo@example.com");
    assert!(!a.jar.contains_key(oauth::COOKIE), "flow cookie cleared");
}

// Security review M3 ------------------------------------------------------------------

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn a_link_opened_in_another_browser_needs_confirmation_and_claims_nothing(pool: PgPool) {
    let app = test_app(&pool).await;
    // The attacker asks for a magic link to their own account...
    let mut attacker = Agent::new(&app, "198.51.100.100");
    sign_up(&mut attacker, &pool, "attacker@example.com").await;
    let mut fresh = Agent::new(&app, "198.51.100.100");
    fresh
        .post("/api/auth/magic-link", json!({ "email": "attacker@example.com" }))
        .await;
    let (_, token) = mailed_token(&pool, "attacker@example.com").await;

    // ...and sends it to a victim who has guest scans in their browser.
    let mut victim = Agent::new(&app, "198.51.100.101");
    victim.guest().await;
    let scan_id = scan(&mut victim, "https://site.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = victim
        .post("/api/auth/consume", json!({ "purpose": "magic", "token": token }))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.raw);
    assert_eq!(
        r.body["confirm_email"], "attacker@example.com",
        "the victim is told whose account this is"
    );
    assert!(!victim.jar.contains_key(crate::auth::SESSION_COOKIE));
    // Even if the victim confirms, their guest scans stay theirs.
    let r = victim
        .post(
            "/api/auth/consume",
            json!({ "purpose": "magic", "token": token, "confirm": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert!(
        victim.jar.contains_key(crate::guest::COOKIE),
        "guest cookie untouched"
    );
    let ws = Agent::personal(&attacker.me().await);
    let list = attacker.get(&format!("/api/workspaces/{ws}/scans")).await;
    assert!(
        !list.raw.contains(&scan_id),
        "the victim's guest scan moved: {}",
        list.raw
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn a_rival_sign_up_cant_set_the_owners_password(pool: PgPool) {
    let app = test_app(&pool).await;
    // The attacker signs up the victim's address with their own password...
    let mut attacker = Agent::new(&app, "198.51.100.102");
    attacker
        .post(
            "/api/auth/signup",
            json!({ "email": "owner@example.com", "password": "attacker chosen phrase" }),
        )
        .await;
    let (_, attacker_token) = mailed_token(&pool, "owner@example.com").await;
    // ...and the victim signs up too, in their own browser.
    let mut owner = Agent::new(&app, "198.51.100.103");
    owner
        .post(
            "/api/auth/signup",
            json!({ "email": "owner@example.com", "password": "the owners own phrase" }),
        )
        .await;
    let (_, owner_token) = mailed_token(&pool, "owner@example.com").await;

    // The victim clicks the attacker's mail (it arrived first): it's from
    // another browser, so it needs confirming and the account gets no password.
    let r = owner
        .post(
            "/api/auth/consume",
            json!({ "purpose": "signup", "token": attacker_token, "confirm": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(owner.me().await["user"]["has_password"], false);
    let r = attacker
        .post(
            "/api/auth/login",
            json!({ "email": "owner@example.com", "password": "attacker chosen phrase" }),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::UNAUTHORIZED,
        "the attacker's password must not work"
    );
    // Using one sign-up link cancelled the other.
    let mut other = Agent::new(&app, "198.51.100.104");
    let r = other
        .post(
            "/api/auth/consume",
            json!({ "purpose": "signup", "token": owner_token, "confirm": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn the_verified_domain_limit_holds_under_racing_checks(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.105");
    let ws = Agent::personal(&sign_up(&mut a, &pool, "race@example.com").await);
    let mut ids = Vec::new();
    for host in ["one.example", "two.example"] {
        let d = a
            .post(
                &format!("/api/workspaces/{ws}/domains"),
                json!({ "host": host, "method": "dns" }),
            )
            .await;
        ids.push(d.body["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }
    // Both checks were queued while nothing was verified; both tokens were found.
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(
        db::domains::record_check(&mut c, ids[0], None).await.unwrap(),
        None
    );
    let second = db::domains::record_check(&mut c, ids[1], None).await.unwrap();
    assert!(second.unwrap().contains("1 verified domain"));
    // A second "Check now" while one is waiting is refused.
    let wsid: Uuid = ws.parse().unwrap();
    sqlx::query("delete from jobs").execute(&pool).await.unwrap();
    assert!(db::domains::enqueue_check(&mut c, wsid, ids[1]).await.unwrap());
    assert!(!db::domains::enqueue_check(&mut c, wsid, ids[1]).await.unwrap());
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn services_refuse_to_run_as_the_owner(pool: PgPool) {
    let owner = (*pool.connect_options()).clone();
    let r = db::Pools::from_options(owner.clone(), owner).await;
    assert!(
        matches!(r, Err(db::ConnectError::WrongRole(_))),
        "the owner must never serve requests"
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn every_table_the_app_role_can_reach_forces_row_level_security(pool: PgPool) {
    let tables: Vec<(String, bool)> = sqlx::query_as(
        "select c.relname::text, c.relforcerowsecurity from pg_class c
         join pg_namespace n on n.oid = c.relnamespace
         where n.nspname = 'public' and c.relkind = 'r'
           and has_table_privilege('sealant_app', c.oid, 'select')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!tables.is_empty());
    for (t, forced) in tables {
        assert!(
            forced,
            "{t} is reachable by sealant_app without FORCE ROW LEVEL SECURITY"
        );
    }
}

// AI (M4) --------------------------------------------------------------------------

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn ai_keys_are_sealed_and_only_their_last_four_shown(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.30");
    let me = sign_up(&mut a, &pool, "keys@example.com").await;
    let ws = Agent::personal(&me);
    let secret = "sk-ant-api03-SECRETSECRETSECRET-wxyz";
    let r = a
        .post(
            &format!("/api/workspaces/{ws}/ai/keys"),
            json!({ "provider": "anthropic", "label": "Mine", "key": secret, "monthly_cap_usd": 5.0 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert_eq!(r.body["last4"], "wxyz");
    assert_eq!(r.body["monthly_cap_micros"], 5_000_000);
    assert!(!r.raw.contains("SECRET"));
    let kid = r.body["id"].as_str().unwrap().to_owned();

    let got = a.get(&format!("/api/workspaces/{ws}/ai")).await;
    assert_eq!(got.status, StatusCode::OK);
    assert!(!got.raw.contains("SECRET"), "{}", got.raw);
    assert_eq!(got.body["keys"][0]["last4"], "wxyz");
    assert_eq!(got.body["anthropic_defaults"]["triage"][0], "claude-haiku-5-5");

    // Stored sealed: neither the key nor its body appears in the row.
    let sealed: Vec<u8> = sqlx::query_scalar("select sealed from ai_keys")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("SECRET"));

    // Compatible base URLs must be public https.
    for bad in [
        "http://127.0.0.1:11434/v1",
        "https://10.0.0.5/v1",
        "http://api.example.com/v1",
    ] {
        let r = a
            .post(
                &format!("/api/workspaces/{ws}/ai/keys"),
                json!({ "provider": "openai_compatible", "base_url": bad, "key": "k-0000000000" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.raw);
    }
    // Settings may only name this workspace's keys and valid models.
    let bad = a
        .req(
            "PUT",
            &format!("/api/workspaces/{ws}/ai"),
            Some(json!({ "off_cloud": false, "routes": { "summary": [{ "key": uuid::Uuid::now_v7().to_string(), "model": "m" }] } })),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let ok = a
        .req(
            "PUT",
            &format!("/api/workspaces/{ws}/ai"),
            Some(json!({ "off_cloud": true, "routes": { "summary": [{ "key": kid, "model": "claude-sonnet-5-5" }] } })),
        )
        .await;
    assert_eq!(ok.status, StatusCode::NO_CONTENT, "{}", ok.raw);
    assert_eq!(
        a.get(&format!("/api/workspaces/{ws}/ai")).await.body["off_cloud"],
        true
    );

    // Test connection fails cleanly without network, and never echoes the key.
    let t = a
        .post(&format!("/api/workspaces/{ws}/ai/keys/{kid}/test"), json!({}))
        .await;
    assert_eq!(t.status, StatusCode::OK);
    assert_eq!(t.body["ok"], false);
    assert!(!t.raw.contains("SECRET"));

    assert_eq!(
        a.req("DELETE", &format!("/api/workspaces/{ws}/ai/keys/{kid}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let actions: Vec<String> =
        sqlx::query_scalar("select action from audit_log where action like 'ai.%' order by id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(actions, ["ai.key_added", "ai.settings_changed", "ai.key_removed"]);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn guests_can_rerun_ai_on_their_own_ollama_once_at_a_time(pool: PgPool) {
    let app = test_app(&pool).await;
    let mut g = Agent::new(&app, "198.51.100.40");
    g.guest().await;
    let id = scan(&mut g, "https://site.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let early = g
        .post(
            &format!("/api/scans/{id}/ai"),
            json!({ "bridge_model": "qwen3:14b" }),
        )
        .await;
    assert_eq!(early.status, StatusCode::BAD_REQUEST, "not finished yet");
    sqlx::query("update scans set status = 'done' where id = $1::uuid")
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    let bad = g
        .post(&format!("/api/scans/{id}/ai"), json!({ "bridge_model": "../x" }))
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let r = g
        .post(
            &format!("/api/scans/{id}/ai"),
            json!({ "bridge_model": "qwen3:14b" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.raw);
    let again = g
        .post(
            &format!("/api/scans/{id}/ai"),
            json!({ "bridge_model": "qwen3:14b" }),
        )
        .await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS);
    let ai = g.get(&format!("/api/scans/{id}/ai")).await;
    assert_eq!(ai.body["status"], "queued");
    assert_eq!(ai.body["bridge_model"], "qwen3:14b");

    // A request id that isn't pending for this scan can't be answered.
    let rid = uuid::Uuid::now_v7();
    let r = g
        .post(
            &format!("/api/scans/{id}/ai/requests/{rid}"),
            json!({ "message": {} }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Oversized replies are refused before parsing.
    let big = json!({ "message": { "content": "x".repeat(300 * 1024) } });
    let r = g.post(&format!("/api/scans/{id}/ai/requests/{rid}"), big).await;
    assert!(
        matches!(r.status, StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE),
        "{}",
        r.status
    );
    // Guests can't use Ask: it runs on a workspace's own models.
    let r = g
        .post(&format!("/api/scans/{id}/ask"), json!({ "question": "Why?" }))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn spending_caps_fail_closed_and_reserve_before_each_call(pool: PgPool) {
    use ai::engine::Hooks;
    let app = test_app(&pool).await;
    let mut a = Agent::new(&app, "198.51.100.50");
    let me = sign_up(&mut a, &pool, "caps@example.com").await;
    let ws: uuid::Uuid = Agent::personal(&me).parse().unwrap();
    let add = |provider: &str, cap: Option<f64>| {
        let mut b = json!({ "provider": provider, "key": "sk-test-0000000000000000" });
        if let Some(c) = cap {
            b["monthly_cap_usd"] = json!(c);
        }
        b
    };
    let openai = a
        .post(&format!("/api/workspaces/{ws}/ai/keys"), add("openai", Some(5.0)))
        .await;
    let anthropic_tiny = a
        .post(
            &format!("/api/workspaces/{ws}/ai/keys"),
            add("anthropic", Some(0.00001)),
        )
        .await;
    let anthropic_open = a
        .post(&format!("/api/workspaces/{ws}/ai/keys"), add("anthropic", None))
        .await;
    let id = |r: &Res| r.body["id"].as_str().unwrap().to_owned();

    let pools = db::Pools::for_tests(&pool).await.unwrap();
    let hooks = db::ai::UsageHooks::new(pools.system.clone(), Some(ws), None, 1_000_000);
    let client = Client::builder(Arc::new(dns())).build().unwrap();
    let route = |key: String, model: &str, p: Arc<dyn ai::LlmProvider>| ai::Route {
        provider: p,
        model: model.into(),
        source: ai::Source::Byok,
        key_id: Some(key),
    };
    let req = |model: &str| ai::CompletionRequest {
        model: model.into(),
        system: "s".repeat(3000),
        messages: vec![],
        schema: None,
        schema_name: "summary".into(),
        max_tokens: 2000,
        timeout: Duration::from_secs(1),
    };
    let oa: Arc<dyn ai::LlmProvider> = Arc::new(ai::OpenAi::new(client.clone(), "k".into()).unwrap());
    let an: Arc<dyn ai::LlmProvider> = Arc::new(ai::Anthropic::new(client, "k".into()).unwrap());

    // A capped key on a model with no known price: refused, not unlimited.
    let r = hooks
        .before_call(&route(id(&openai), "gpt-x", oa.clone()), &req("gpt-x"))
        .await;
    assert!(r.unwrap_err().contains("price"));
    // A cap smaller than the call's worst case: refused.
    let r = hooks
        .before_call(
            &route(id(&anthropic_tiny), "claude-sonnet-5-5", an.clone()),
            &req("claude-sonnet-5-5"),
        )
        .await;
    assert!(r.unwrap_err().contains("cap"));
    // No cap: allowed, with a reservation that already counts.
    hooks
        .before_call(
            &route(id(&anthropic_open), "claude-sonnet-5-5", an),
            &req("claude-sonnet-5-5"),
        )
        .await
        .unwrap();
    let pending: Vec<(bool, Option<i64>)> = sqlx::query_as("select pending, cost_micros from ai_usage")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].0 && pending[0].1.unwrap() > 0);
    // A removed key can't be used by a pass that loaded it earlier.
    let r = hooks
        .before_call(
            &route(uuid::Uuid::now_v7().to_string(), "claude-sonnet-5-5", oa),
            &req("claude-sonnet-5-5"),
        )
        .await;
    assert!(r.is_err());
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn ai_reruns_are_rate_limited(pool: PgPool) {
    let mut st = state(&pool, oauth::Providers::default()).await;
    st.limits.rerun = limits::Window::new(2, Duration::from_secs(3600));
    let app = app(Arc::new(st));
    let mut g = Agent::new(&app, "198.51.100.41");
    g.guest().await;
    let id = scan(&mut g, "https://site.example", None).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("update scans set status = 'done' where id = $1::uuid")
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    let mut last = StatusCode::OK;
    for _ in 0..3 {
        sqlx::query("update jobs set status = 'done' where kind = 'ai'")
            .execute(&pool)
            .await
            .unwrap();
        last = g.post(&format!("/api/scans/{id}/ai"), json!({})).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}
