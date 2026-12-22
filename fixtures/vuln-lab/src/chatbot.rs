//! Imitates a chatbot with a FastAPI backend (served by uvicorn).
//! Vulnerable: the page calls Anthropic straight from the browser with the key
//! in the bundle, and ships a Pinecone key and index host. Clean: the page
//! calls its own `/api/chat`. (The open LLM proxy is an active check, M5.)

use axum::{
    Json, Router,
    http::header,
    response::{Html, IntoResponse},
    routing::{get, post},
};
use serde_json::json;

use crate::{Twin, fake};

const BUNDLE: &str = "/assets/chat-31aa.js";

pub fn router(twin: Twin) -> Router {
    Router::new()
        .route("/", get(index))
        .route(BUNDLE, get(move || bundle(twin)))
        .route("/api/chat", post(|| async { Json(json!({"reply": "hi"})) }))
}

async fn index() -> impl IntoResponse {
    (
        [(header::SERVER, "uvicorn")],
        Html(format!(
            "<!doctype html><html><head><title>Ask</title></head>\
             <body><div id=\"chat\"></div><script src=\"{BUNDLE}\"></script></body></html>"
        )),
    )
}

async fn bundle(twin: Twin) -> impl IntoResponse {
    let body = match twin {
        Twin::Vulnerable => format!(
            "const cfg={{PINECONE_API_KEY:\"{pc}\",pineconeHost:\"https://notes-a1b2c3.svc.pinecone.io\"}};\
             fetch(\"https://api.anthropic.com/v1/messages\",{{method:\"POST\",headers:{{\"x-api-key\":\"{key}\"}},\
             body:JSON.stringify({{max_tokens:64,messages:[]}})}}).catch(()=>{{}});\n",
            pc = fake::pinecone_key(),
            key = fake::anthropic_key()
        ),
        Twin::Clean => "fetch(\"/api/chat\",{method:\"POST\",body:\"{}\"}).catch(()=>{});\n".to_owned(),
    };
    ([(header::CONTENT_TYPE, "application/javascript")], body)
}
