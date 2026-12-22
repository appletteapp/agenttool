//! Imitates a Firebase Studio app. Both twins ship the Firebase web config,
//! which is public by design. Vulnerable: the bundle also carries a Google
//! service-account key.

use axum::{
    Router,
    http::header,
    response::{Html, IntoResponse},
    routing::get,
};

use crate::{Twin, fake};

const BUNDLE: &str = "/static/js/app.9b1d.js";

pub fn router(twin: Twin) -> Router {
    Router::new()
        .route("/", get(index))
        .route(BUNDLE, get(move || bundle(twin)))
}

async fn index() -> Html<String> {
    Html(format!(
        "<!doctype html><html><head><title>Tasks</title></head>\
         <body><div id=\"app\"></div><script src=\"{BUNDLE}\"></script></body></html>"
    ))
}

async fn bundle(twin: Twin) -> impl IntoResponse {
    let config = format!(
        "const firebaseConfig={{apiKey:\"{}\",authDomain:\"vulnlab-fixture.firebaseapp.com\",\
         projectId:\"vulnlab-fixture\",storageBucket:\"vulnlab-fixture.appspot.com\",appId:\"1:123:web:abc\"}};\
         initializeApp(firebaseConfig);function initializeApp(){{}}\n",
        fake::firebase_web_api_key()
    );
    let body = match twin {
        Twin::Vulnerable => format!(
            "{config}const admin={{\"type\":\"service_account\",\"project_id\":\"vulnlab-fixture\",\
             \"private_key_id\":\"{}\",\"client_email\":\"admin@vulnlab-fixture.iam.gserviceaccount.com\"}};\n",
            fake::service_account_key_id()
        ),
        Twin::Clean => config,
    };
    ([(header::CONTENT_TYPE, "application/javascript")], body)
}
