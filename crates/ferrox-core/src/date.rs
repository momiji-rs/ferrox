use parking_lot::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

static CACHED_DATE: RwLock<(u64, String)> = RwLock::new((0, String::new()));

pub fn current_http_date<F, R>(f: F) -> R
where
    F: FnOnce(&str) -> R,
{
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    {
        let guard = CACHED_DATE.read();
        if guard.0 == secs && !guard.1.is_empty() {
            return f(&guard.1);
        }
    }

    let formatted = httpdate::fmt_http_date(UNIX_EPOCH + std::time::Duration::from_secs(secs));
    let mut guard = CACHED_DATE.write();
    if guard.0 != secs || guard.1.is_empty() {
        guard.0 = secs;
        guard.1 = formatted;
    }
    f(&guard.1)
}
