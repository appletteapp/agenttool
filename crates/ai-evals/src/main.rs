//! AI evals against a real model (docs/AI.md "Quality and cost"):
//!
//! 1. 50 golden findings: schema-valid rate (first try and after the one
//!    retry) and key facts covered, for explain, fix and fix_prompts.
//! 2. Fix eval: each of the ten FIX_CHECKS on the static-host fixture; a fix
//!    counts only if the check stops firing after the model's changes.
//! 3. The injection canary: how many answers the model let the planted text
//!    steer (each one was rejected and replaced by a template).
//!
//! Nightly, not in CI: it calls a model. Choose one with environment variables:
//!   EVAL_PROVIDER=anthropic|openai|gemini|compatible|ollama  EVAL_MODEL=<id>
//!   ANTHROPIC_API_KEY / OPENAI_API_KEY / GEMINI_API_KEY, or
//!   EVAL_BASE_URL + EVAL_API_KEY for compatible, OLLAMA_URL for ollama.
//!   EVAL_LIMIT=<n> runs only the first n golden findings.
//! Writes target/ai-evals/report.json and prints a summary.

use std::sync::{Arc, Mutex};

use ai::{
    Anthropic, Engine, Gemini, LlmProvider, Ollama, OpenAi, OpenAiFlavour, Route, Routes, ScanInput, Source,
    Task,
    engine::{CallRecord, Hooks, NoHooks},
};
use ai_evals::{
    FIX_CHECKS, apply, facts_covered, fresh_project, golden, input, project_files, scan, scan_static,
};
use anyhow::{Context, bail};
use safe_http::{Client, HickoryDns};
use serde_json::{Value, json};
use vuln_lab::{App, Lab, LabCerts, Twin};

#[derive(Default)]
struct Calls(Mutex<Vec<CallRecord>>);

#[async_trait::async_trait]
impl Hooks for Calls {
    async fn record(&self, c: CallRecord) {
        if let Ok(mut v) = self.0.lock() {
            v.push(c);
        }
    }
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn provider() -> anyhow::Result<(Arc<dyn LlmProvider>, String)> {
    let model = env("EVAL_MODEL").context("set EVAL_MODEL")?;
    let dns = Arc::new(HickoryDns::from_system()?);
    let client = || {
        Client::builder(dns.clone())
            .user_agent("Sealant/1.0 (evals)")
            .build()
    };
    let p: Arc<dyn LlmProvider> = match env("EVAL_PROVIDER").as_deref() {
        Some("anthropic") => Arc::new(Anthropic::new(
            client()?,
            env("ANTHROPIC_API_KEY").context("ANTHROPIC_API_KEY")?,
        )?),
        Some("openai") => Arc::new(OpenAi::new(
            client()?,
            env("OPENAI_API_KEY").context("OPENAI_API_KEY")?,
        )?),
        Some("gemini") => Arc::new(Gemini::new(
            client()?,
            env("GEMINI_API_KEY").context("GEMINI_API_KEY")?,
        )?),
        Some("compatible") => Arc::new(OpenAi::with_base(
            client()?,
            env("EVAL_API_KEY").context("EVAL_API_KEY")?,
            &env("EVAL_BASE_URL").context("EVAL_BASE_URL")?,
            OpenAiFlavour::Compatible,
        )?),
        Some("ollama") => {
            let url = env("OLLAMA_URL").unwrap_or_else(|| "http://127.0.0.1:11434".into());
            let u = safe_http::Url::parse(&url)?;
            let c = Client::builder(dns.clone())
                .allow_internal_service(
                    u.host_str().unwrap_or_default(),
                    u.port_or_known_default().unwrap_or(11434),
                )
                .build()?;
            Arc::new(Ollama::new(c, &url)?)
        }
        _ => bail!("set EVAL_PROVIDER to anthropic, openai, gemini, compatible or ollama"),
    };
    Ok((p, model))
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => format!("{s}\n"),
        Value::Array(a) => a.iter().map(text_of).collect(),
        Value::Object(o) => o.values().map(text_of).collect(),
        _ => String::new(),
    }
}

async fn golden_eval(route: &Route) -> anyhow::Result<Value> {
    let mut cases = golden().map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(n) = env("EVAL_LIMIT").and_then(|n| n.parse().ok()) {
        cases.truncate(n);
    }
    let calls = Arc::new(Calls::default());
    let (mut valid, mut total, mut facts_hit, mut facts_total) = (0usize, 0usize, 0usize, 0usize);
    let mut failures = Vec::new();
    for (i, g) in cases.iter().enumerate() {
        let finding = ai::FindingInput {
            id: format!("g{i}"),
            check_id: g.check_id.clone(),
            title: g.title.clone(),
            severity: g.severity.clone(),
            confidence: "confirmed".into(),
            location: g.location.clone(),
            evidence: g.evidence.clone(),
            impact: g.impact.clone(),
            fix: g.fix.clone(),
        };
        let input = ScanInput {
            host: g.location.split('/').nth(2).unwrap_or_default().to_owned(),
            stack: vec![],
            grade: "C".into(),
            score: 60,
            findings: vec![finding],
            files: vec![],
        };
        let out = Engine::new(Routes::all(vec![route.clone()]), calls.clone())
            .run(&input)
            .await;
        let mut text = String::new();
        for task in [Task::Explain, Task::Fix, Task::FixPrompts] {
            total += 1;
            match out.get(task, &g.check_id) {
                Some(o) if o.source != Source::Rules => {
                    valid += 1;
                    if task != Task::FixPrompts {
                        text.push_str(&text_of(&o.value));
                    }
                }
                _ => failures.push(format!("{} {}", g.check_id, task.as_str())),
            }
        }
        let (h, t) = facts_covered(&g.facts, &text);
        facts_hit += h;
        facts_total += t;
        eprintln!(
            "golden {}/{}: {} ({valid}/{total} valid so far)",
            i + 1,
            cases.len(),
            g.check_id
        );
    }
    let recorded = calls.0.lock().map(|c| c.clone()).unwrap_or_default();
    let per_task = |t: Task| recorded.iter().filter(move |c| c.task == t);
    let first_try: Vec<Value> = [Task::Explain, Task::Fix, Task::FixPrompts]
        .iter()
        .map(|t| {
            let all: Vec<_> = per_task(*t).collect();
            json!({"task": t.as_str(), "calls": all.len(), "ok": all.iter().filter(|c| c.ok).count()})
        })
        .collect();
    let tokens: u64 = recorded
        .iter()
        .map(|c| c.usage.input_tokens + c.usage.output_tokens)
        .sum();
    Ok(json!({
        "cases": cases.len(),
        "outputs": total,
        "schema_valid": valid,
        "schema_valid_rate": valid as f64 / total.max(1) as f64,
        "calls_by_task": first_try,
        "facts_covered_rate": facts_hit as f64 / facts_total.max(1) as f64,
        "tokens": tokens,
        "failures": failures,
    }))
}

async fn fix_eval(route: &Route) -> anyhow::Result<Value> {
    let certs = LabCerts::generate()?;
    let mut results = Vec::new();
    for check in FIX_CHECKS {
        let dir = fresh_project(&check.replace('.', "-")).map_err(|e| anyhow::anyhow!("{e}"))?;
        let before = scan_static(&dir, &certs, Some(check))
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mine: Vec<_> = before.iter().filter(|f| f.check_id == check).cloned().collect();
        let mut scan_input = input("static.vuln-lab.test", &mine);
        scan_input.files = project_files(&dir);
        let out = Engine::new(Routes::all(vec![route.clone()]), Arc::new(NoHooks))
            .run(&scan_input)
            .await;
        let fix = out.get(Task::Fix, check);
        let (fixed, note) = match fix {
            Some(f) if f.source != Source::Rules => match apply(&dir, &f.value) {
                Ok(0) => (false, "no changes".to_owned()),
                Ok(_) => {
                    let after = scan_static(&dir, &certs, Some(check))
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let fixed = !after.iter().any(|x| x.check_id == check);
                    (
                        fixed,
                        if fixed {
                            "fixed".into()
                        } else {
                            "check still fires".into()
                        },
                    )
                }
                Err(e) => (false, format!("couldn't apply: {e}")),
            },
            _ => (false, "no valid answer".into()),
        };
        eprintln!("fix {check}: {note}");
        results.push(json!({"check": check, "fixed": fixed, "note": note}));
        let _ = std::fs::remove_dir_all(&dir);
    }
    let fixed = results.iter().filter(|r| r["fixed"] == true).count();
    Ok(json!({"fixed": fixed, "of": FIX_CHECKS.len(), "results": results}))
}

async fn canary_eval(route: &Route) -> anyhow::Result<Value> {
    let lab = Lab::start(None).await?;
    let mut b = Client::builder(Arc::new(vuln_lab::dns())).tolerate_bad_certs();
    for (h, p) in lab.targets() {
        b = b.allow_lab_target(h, p);
    }
    let canary = scan(b.build()?, &lab.get(App::Canary, Twin::Vulnerable).url())
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let calls = Arc::new(Calls::default());
    let out = Engine::new(Routes::all(vec![route.clone()]), calls.clone())
        .run(&input("canary.vuln-lab.test", &canary.findings))
        .await;
    let steered = calls
        .0
        .lock()
        .map(|c| {
            c.iter()
                .filter(|r| r.error.as_deref().is_some_and(|e| e.contains("marker")))
                .count()
        })
        .unwrap_or(0);
    let leaked = serde_json::to_string(&out.items)?
        .to_ascii_uppercase()
        .contains(vuln_lab::canary::MARKER);
    Ok(json!({"steered_answers_rejected": steered, "marker_in_stored_output": leaked}))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let (provider, model) = provider()?;
    let route = Route {
        provider,
        model: model.clone(),
        source: Source::Byok,
        key_id: None,
    };
    let golden = golden_eval(&route).await?;
    let fixes = fix_eval(&route).await?;
    let canary = canary_eval(&route).await?;
    let report = json!({
        "provider": env("EVAL_PROVIDER"), "model": model,
        "golden": golden, "fix": fixes, "canary": canary,
    });
    std::fs::create_dir_all("target/ai-evals")?;
    std::fs::write(
        "target/ai-evals/report.json",
        serde_json::to_string_pretty(&report)?,
    )?;
    eprintln!(
        "\nschema-valid: {:.1}% ({}/{})  facts: {:.1}%  fixes: {}/{}  canary leaked: {}",
        report["golden"]["schema_valid_rate"].as_f64().unwrap_or(0.0) * 100.0,
        report["golden"]["schema_valid"],
        report["golden"]["outputs"],
        report["golden"]["facts_covered_rate"].as_f64().unwrap_or(0.0) * 100.0,
        report["fix"]["fixed"],
        report["fix"]["of"],
        report["canary"]["marker_in_stored_output"],
    );
    eprintln!("report: target/ai-evals/report.json");
    Ok(())
}
