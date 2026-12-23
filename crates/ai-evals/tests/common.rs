#![allow(dead_code, clippy::unwrap_used)] // shared test code

use std::sync::Arc;

use ai::{
    AiError, Completion, CompletionRequest, LlmProvider, ModelInfo, ProviderId, Route, Source, Task, Usage,
};
use async_trait::async_trait;
use serde_json::json;

pub type Answer = dyn Fn(Task, &str) -> String + Send + Sync;

/// A scripted model: answers each task from a closure over the user message.
pub struct Scripted(pub Box<Answer>);

#[async_trait]
impl LlmProvider for Scripted {
    fn id(&self) -> ProviderId {
        ProviderId::OpenaiCompatible
    }
    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        Ok(vec![])
    }
    async fn complete(&self, req: CompletionRequest) -> Result<Completion, AiError> {
        let task = Task::parse(&req.schema_name).unwrap();
        Ok(Completion {
            text: (self.0)(task, &req.messages[0].content),
            usage: Usage {
                input_tokens: 10,
                output_tokens: 10,
            },
        })
    }
}

pub fn route(f: impl Fn(Task, &str) -> String + Send + Sync + 'static) -> Route {
    Route {
        provider: Arc::new(Scripted(Box::new(f))),
        model: "scripted".into(),
        source: Source::Byok,
        key_id: None,
    }
}

/// A schema-valid answer, with `extra` in its text.
pub fn good(task: Task, extra: &str) -> String {
    let s = |t: &str| format!("{t}{extra}");
    match task {
        Task::Explain => json!({"builder": {"what": s("w"), "why": "y", "who": "o"}, "engineer": {"what": "w", "why": "y", "who": "o"}}),
        Task::Fix => json!({"steps": [s("Fix it")], "changes": []}),
        Task::FixPrompts => json!({"lovable": s("l"), "bolt": "b", "v0": "v", "cursor": "c", "claude_code": "cc", "replit": "r"}),
        Task::Triage => json!({"duplicates": [], "weak": []}),
        Task::Summary => json!({"headline": s("Fix the top issue first."), "body": "b"}),
        Task::AttackPaths => json!({"paths": []}),
        Task::Ask => json!({"answer": s("a"), "answerable": true, "finding_ids": []}),
    }
    .to_string()
}
