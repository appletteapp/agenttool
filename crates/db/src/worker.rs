//! The job queue and everything the worker writes.

use sqlx::PgPool;
use uuid::Uuid;

/// A running job whose lock is older than this is handed out again.
/// Scans hard-stop at 10 minutes, so 12 leaves a margin.
pub const STALE_LOCK_MINUTES: f64 = 12.0;
/// A scan whose worker died is tried at most this many times in total.
pub const MAX_ATTEMPTS: i32 = 3;

pub struct Claimed {
    pub job_id: i64,
    pub scan_id: Uuid,
    pub target_url: String,
    pub preset_id: String,
    pub verified: bool,
}

/// Claims the oldest runnable job with FOR UPDATE SKIP LOCKED, and reclaims
/// jobs whose worker died.
pub async fn claim(pool: &PgPool, worker: &str) -> Result<Option<Claimed>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let job = sqlx::query!(
        "select j.id, j.scan_id from jobs j
         where (j.status = 'queued' and j.run_after <= now())
            or (j.status = 'running' and j.locked_at < now() - make_interval(mins => $1::float8::int)
                and j.attempts < $2)
         order by j.run_after
         limit 1
         for update skip locked",
        STALE_LOCK_MINUTES,
        MAX_ATTEMPTS
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(job) = job else {
        tx.commit().await?;
        return Ok(None);
    };
    sqlx::query!(
        "update jobs set status = 'running', locked_at = now(), locked_by = $2, attempts = attempts + 1 where id = $1",
        job.id,
        worker
    )
    .execute(&mut *tx)
    .await?;
    let scan = sqlx::query!(
        "update scans set status = 'running', started_at = now()
         where id = $1 and status in ('queued', 'running')
         returning target_url, preset_id, verified",
        job.scan_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(scan) = scan else {
        // Cancelled before it started.
        sqlx::query!("update jobs set status = 'done' where id = $1", job.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    };
    tx.commit().await?;
    Ok(Some(Claimed {
        job_id: job.id,
        scan_id: job.scan_id,
        target_url: scan.target_url,
        preset_id: scan.preset_id,
        verified: scan.verified,
    }))
}

pub async fn event(
    pool: &PgPool,
    scan_id: Uuid,
    kind: &str,
    data: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "insert into scan_events (scan_id, kind, data) values ($1, $2, $3)",
        scan_id,
        kind,
        data
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn is_cancelled(pool: &PgPool, scan_id: Uuid) -> Result<bool, sqlx::Error> {
    let s = sqlx::query_scalar!("select status from scans where id = $1", scan_id)
        .fetch_optional(pool)
        .await?;
    Ok(s.is_none_or(|s| s == "cancelled"))
}

pub struct FindingRow<'a> {
    pub check_id: &'a str,
    pub family: &'a str,
    pub title: &'a str,
    pub severity: &'a str,
    pub confidence: &'a str,
    pub cwe: Option<i32>,
    pub owasp: Option<&'a str>,
    pub location: &'a str,
    pub evidence: &'a str,
    pub secret_fingerprint: Option<&'a str>,
    pub impact: &'a str,
    pub fix: &'a str,
    pub dedupe_key: &'a str,
}

pub struct Done<'a> {
    pub score: i16,
    pub grade: &'a str,
    pub summary: &'a str,
    pub requests: i32,
    pub stack: Option<serde_json::Value>,
}

/// Stores findings and the result in one transaction, unless the scan was cancelled meanwhile.
pub async fn finish(
    pool: &PgPool,
    job_id: i64,
    scan_id: Uuid,
    findings: &[FindingRow<'_>],
    done: Done<'_>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let updated = sqlx::query!(
        "update scans set status = 'done', score = $2, grade = $3, summary = $4, requests_made = $5, stack = $6,
                finished_at = now()
         where id = $1 and status = 'running'",
        scan_id,
        done.score,
        done.grade,
        done.summary,
        done.requests,
        done.stack
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 1 {
        for f in findings {
            sqlx::query!(
                "insert into findings (id, scan_id, check_id, family, title, severity, confidence, cwe, owasp, location,
                                       evidence, secret_fingerprint, impact, fix, dedupe_key)
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
                Uuid::now_v7(),
                scan_id,
                f.check_id,
                f.family,
                f.title,
                f.severity,
                f.confidence,
                f.cwe,
                f.owasp,
                f.location,
                f.evidence,
                f.secret_fingerprint,
                f.impact,
                f.fix,
                f.dedupe_key
            )
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::query!("update jobs set status = 'done' where id = $1", job_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

pub async fn fail(pool: &PgPool, job_id: i64, scan_id: Uuid, error: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query!(
        "update scans set status = 'failed', error = $2, finished_at = now() where id = $1 and status = 'running'",
        scan_id,
        error
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "update jobs set status = 'failed', last_error = $2 where id = $1",
        job_id,
        error
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Ends a job for a scan that was cancelled while running.
pub async fn release_cancelled(pool: &PgPool, job_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query!("update jobs set status = 'done' where id = $1", job_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Fails jobs whose worker died on every attempt, so they stop being retried.
pub async fn fail_abandoned(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let scans: Vec<Uuid> = sqlx::query_scalar!(
        "update jobs set status = 'failed', last_error = 'worker stopped responding'
         where status = 'running' and attempts >= $2
           and locked_at < now() - make_interval(mins => $1::float8::int)
         returning scan_id",
        STALE_LOCK_MINUTES,
        MAX_ATTEMPTS
    )
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query!(
        "update scans set status = 'failed', error = 'The scan stopped unexpectedly. Try again.', finished_at = now()
         where id = any($1) and status = 'running'",
        &scans
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(scans.len() as u64)
}

/// Deletes expired guest reports and sessions (docs/SPEC.md: guest reports live 24 hours).
pub async fn delete_expired(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let scans = sqlx::query!("delete from scans where expires_at < now()")
        .execute(pool)
        .await?
        .rows_affected();
    sqlx::query!("delete from guest_sessions where expires_at < now()")
        .execute(pool)
        .await?;
    Ok(scans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{guests, scans};

    async fn enqueue(pool: &PgPool, host: &str) -> Uuid {
        let g = guests::create(pool, host.as_bytes(), &format!("{host}/32"))
            .await
            .unwrap();
        let s = scans::NewScan {
            guest_id: g.id,
            ip_prefix: &format!("{host}/32"),
            target_url: "https://site.example/",
            target_host: host,
            preset_id: "quick-check",
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(24),
        };
        scans::create_guest_scan(pool, s).await.unwrap()
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn concurrent_workers_never_share_a_job(pool: PgPool) {
        let a = enqueue(&pool, "a.example").await;
        let b = enqueue(&pool, "b.example").await;
        let (x, y) = tokio::join!(claim(&pool, "w1"), claim(&pool, "w2"));
        let mut got = vec![x.unwrap().unwrap().scan_id, y.unwrap().unwrap().scan_id];
        got.sort();
        let mut want = vec![a, b];
        want.sort();
        assert_eq!(got, want);
        assert!(claim(&pool, "w3").await.unwrap().is_none());
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn cancelled_before_start_is_skipped(pool: PgPool) {
        let id = enqueue(&pool, "c.example").await;
        sqlx::query!("update scans set status = 'cancelled' where id = $1", id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(claim(&pool, "w1").await.unwrap().is_none());
        assert!(
            claim(&pool, "w1").await.unwrap().is_none(),
            "job must be closed, not retried"
        );
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn a_scan_that_keeps_crashing_is_failed_not_retried_forever(pool: PgPool) {
        let id = enqueue(&pool, "e.example").await;
        for _ in 0..MAX_ATTEMPTS {
            assert!(claim(&pool, "w").await.unwrap().is_some());
            sqlx::query!("update jobs set locked_at = now() - interval '13 minutes'")
                .execute(&pool)
                .await
                .unwrap();
        }
        assert!(claim(&pool, "w").await.unwrap().is_none());
        assert_eq!(fail_abandoned(&pool).await.unwrap(), 1);
        let status = sqlx::query_scalar!("select status from scans where id = $1", id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "failed");
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn stale_locks_are_reclaimed(pool: PgPool) {
        let id = enqueue(&pool, "d.example").await;
        assert_eq!(claim(&pool, "dead").await.unwrap().unwrap().scan_id, id);
        assert!(claim(&pool, "w2").await.unwrap().is_none());
        sqlx::query!("update jobs set locked_at = now() - interval '13 minutes'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(claim(&pool, "w2").await.unwrap().unwrap().scan_id, id);
    }
}
