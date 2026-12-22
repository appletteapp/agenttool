//! API tests against a real Postgres (sqlx::test gives each test its own database).

use std::{net::SocketAddr, sync::Arc};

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

use crate::{AppState, app, turnstile};

const ORIGIN: &str = "http://app.test";

fn test_app(pool: PgPool) -> Router {
    let dns = StaticDns::new()
        .ip("site.example", "1.1.1.1".parse().unwrap())
        .ip("private.example", "10.0.0.5".parse().unwrap())
        .ip("optout.example", "1.1.1.2".parse().unwrap())
        .ip("www.optout.example", "1.1.1.3".parse().unwrap())
        .record("optout.example", safe_http::RecordKind::Txt, "sealant-optout");
    let state = AppState {
        pool,
        scanner_policy: Client::builder(Arc::new(dns)).build().unwrap(),
        turnstile: Arc::new(turnstile::Fake),
        turnstile_site_key: "1x00000000000000000000AA".into(),
        app_origin: ORIGIN.into(),
        trusted_proxy: None,
        streams: crate::scans::StreamLimits::default(),
    };
    app(Arc::new(state))
}

struct Res {
    status: StatusCode,
    cookie: Option<String>,
    body: Value,
    raw: String,
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
    ip: &str,
) -> Res {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let body = match body {
        Some(b) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let mut req = req.body(body).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 5000)));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    Res {
        status,
        cookie,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        raw,
    }
}

async fn guest(app: &Router, ip: &str) -> String {
    let r = call(
        app,
        "POST",
        "/api/guest/session",
        None,
        Some(json!({ "turnstile_token": turnstile::DUMMY_TOKEN })),
        ip,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let set = r.cookie.unwrap();
    for attr in ["HttpOnly", "Secure", "SameSite=Lax", "Max-Age=86400"] {
        assert!(set.contains(attr), "cookie lacks {attr}: {set}");
    }
    set.split(';').next().unwrap().to_owned()
}

async fn scan(app: &Router, cookie: &str, url: &str, ip: &str) -> Res {
    call(
        app,
        "POST",
        "/api/scans",
        Some(cookie),
        Some(json!({ "url": url })),
        ip,
    )
    .await
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn private_targets_are_refused_at_intake(pool: PgPool) {
    let app = test_app(pool);
    let c = guest(&app, "198.51.100.1").await;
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
        let r = scan(&app, &c, url, "198.51.100.1").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{url}");
        assert_eq!(
            r.body["error"], "That address points to a private network.",
            "{url}"
        );
    }
    let r = scan(&app, &c, "file:///etc/passwd", "198.51.100.1").await;
    assert_eq!(r.body["error"], "Only http and https addresses can be scanned.");
    let r = scan(&app, &c, "http://localhost.", "198.51.100.1").await;
    assert_eq!(r.body["error"], "That name is reserved for local networks.");
    let r = scan(&app, &c, "https://nowhere.example", "198.51.100.1").await;
    assert_eq!(r.body["error"], "We couldn't find that domain.");
    let r = scan(&app, &c, "https://optout.example", "198.51.100.1").await;
    assert_eq!(
        r.body["error"],
        "This site's owner has opted out of Sealant scans."
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn fourth_guest_scan_in_a_day_is_refused(pool: PgPool) {
    let app = test_app(pool);
    let c = guest(&app, "198.51.100.2").await;
    for _ in 0..3 {
        assert_eq!(
            scan(&app, &c, "https://site.example", "198.51.100.2")
                .await
                .status,
            StatusCode::CREATED
        );
    }
    let r = scan(&app, &c, "https://site.example", "198.51.100.2").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r.body["error"],
        "You've used today's 3 free scans. Create a free account for more, or come back tomorrow."
    );

    // A new session from the same network is refused too (per-IP limit).
    let c2 = guest(&app, "198.51.100.2").await;
    let r = scan(&app, &c2, "https://site.example", "198.51.100.2").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        r.body["error"]
            .as_str()
            .unwrap()
            .starts_with("This network has used")
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn ipv6_guests_share_a_64(pool: PgPool) {
    let app = test_app(pool);
    for i in 1..=3 {
        let c = guest(&app, &format!("2001:db8:5:6::{i}")).await;
        assert_eq!(
            scan(&app, &c, "https://site.example", &format!("2001:db8:5:6::{i}"))
                .await
                .status,
            StatusCode::CREATED
        );
    }
    let c = guest(&app, "2001:db8:5:6:ffff::9").await;
    assert_eq!(
        scan(&app, &c, "https://site.example", "2001:db8:5:6:ffff::9")
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn writes_need_our_origin_and_a_session(pool: PgPool) {
    let app = test_app(pool);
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

    let r = call(
        &app,
        "POST",
        "/api/guest/session",
        None,
        Some(json!({ "turnstile_token": "bad" })),
        "198.51.100.3",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.cookie.is_none());

    let r = scan(
        &app,
        "__Host-sealant_guest=0000000000000000000000000000000000000000000000000000000000000000",
        "https://site.example",
        "198.51.100.3",
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn one_guest_cannot_read_or_cancel_anothers_scan(pool: PgPool) {
    let app = test_app(pool);
    let a = guest(&app, "198.51.100.4").await;
    let b = guest(&app, "198.51.100.5").await;
    let id = scan(&app, &a, "https://site.example", "198.51.100.4").await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_eq!(
        call(
            &app,
            "GET",
            &format!("/api/scans/{id}"),
            Some(&a),
            None,
            "198.51.100.4"
        )
        .await
        .status,
        StatusCode::OK
    );
    for (m, p) in [
        ("GET", format!("/api/scans/{id}")),
        ("GET", format!("/api/scans/{id}/events")),
        ("POST", format!("/api/scans/{id}/cancel")),
    ] {
        assert_eq!(
            call(&app, m, &p, Some(&b), None, "198.51.100.5").await.status,
            StatusCode::NOT_FOUND,
            "{m} {p}"
        );
    }
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("/api/scans/{id}/cancel"),
            Some(&a),
            None,
            "198.51.100.4"
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn sse_streams_and_resumes_from_last_event_id(pool: PgPool) {
    let app = test_app(pool.clone());
    let c = guest(&app, "198.51.100.6").await;
    let id: uuid::Uuid = scan(&app, &c, "https://site.example", "198.51.100.6").await.body["id"]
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
    let all = call(
        &app,
        "GET",
        &format!("/api/scans/{id}/events"),
        Some(&c),
        None,
        "198.51.100.6",
    )
    .await
    .raw;
    let ids: Vec<i64> = all
        .lines()
        .filter_map(|l| l.strip_prefix("id: "))
        .map(|v| v.parse().unwrap())
        .collect();
    assert_eq!(ids.len(), 3, "intake, recon, done: {all}");
    assert!(all.contains("\"kind\":\"done\""));

    let mut req = Request::get(format!("/api/scans/{id}/events"))
        .header(header::COOKIE, &c)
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
    let g = uuid::Uuid::now_v7();
    let a = limits.acquire_for_test(g).unwrap();
    let _b = limits.acquire_for_test(g).unwrap();
    assert!(limits.acquire_for_test(g).is_err(), "third stream for one guest");
    assert!(
        limits.acquire_for_test(uuid::Uuid::now_v7()).is_ok(),
        "other guests unaffected"
    );
    drop(a);
    assert!(limits.acquire_for_test(g).is_ok(), "slot released on drop");
}

#[sqlx::test(migrator = "db::MIGRATOR")]
async fn healthz_pings_the_database(pool: PgPool) {
    let app = test_app(pool);
    let r = call(&app, "GET", "/healthz", None, None, "198.51.100.7").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, json!({ "status": "ok" }));
}
