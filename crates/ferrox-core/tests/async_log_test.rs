use ferrox_core::async_log::{AsyncLogger, LogTarget, DEFAULT_MAX_QUEUE_BYTES};
use std::fs;
use std::sync::Arc;
use std::thread;

fn temp_log_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "ferrox-async-log-{tag}-{}-{nanos}.log",
        std::process::id()
    ))
}

#[test]
fn writes_and_flushes_accurately_to_file() {
    let path = temp_log_path("basic");
    let logger = AsyncLogger::new(LogTarget::File(path.clone()), DEFAULT_MAX_QUEUE_BYTES).unwrap();

    assert!(logger.write(b"line 1\n"));
    assert!(logger.write(b"line 2\n"));
    logger.flush();

    let content = fs::read_to_string(&path).unwrap();
    assert_eq!(content, "line 1\nline 2\n");

    let stats = logger.stats();
    assert_eq!(stats.written_lines, 2);
    assert_eq!(stats.written_bytes, 14);
    assert_eq!(stats.dropped_lines, 0);
    assert_eq!(stats.dropped_bytes, 0);
    assert_eq!(stats.queued_bytes, 0);
    assert_eq!(stats.flushes, 1);
    assert!(!stats.closed);

    logger.close();
    assert!(!logger.write(b"after close\n"));
    let final_stats = logger.stats();
    assert!(final_stats.closed);
    assert_eq!(final_stats.dropped_lines, 1);

    let _ = fs::remove_file(&path);
}

#[test]
fn reopen_handles_logrotate_rename_without_dropping_lines() {
    let path = temp_log_path("rotate");
    let rotated = path.with_extension("log.1");
    let logger = AsyncLogger::new(LogTarget::File(path.clone()), DEFAULT_MAX_QUEUE_BYTES).unwrap();

    assert!(logger.write(b"before rotate\n"));
    logger.flush();

    fs::rename(&path, &rotated).unwrap();
    logger.reopen();

    assert!(logger.write(b"after rotate\n"));
    logger.flush();
    logger.close();

    assert_eq!(fs::read_to_string(&rotated).unwrap(), "before rotate\n");
    assert_eq!(fs::read_to_string(&path).unwrap(), "after rotate\n");

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&rotated);
}

#[test]
fn backpressure_drops_oversized_or_overflow_writes_without_blocking() {
    let path = temp_log_path("drop");
    let logger = AsyncLogger::new(LogTarget::File(path.clone()), 32).unwrap();

    // Guaranteed > 32 bytes cap -> immediately dropped without blocking.
    let oversized = vec![b'x'; 64];
    for _ in 0..10 {
        assert!(!logger.write(&oversized));
    }

    assert!(logger.write(b"small line\n"));
    logger.close();

    let stats = logger.stats();
    assert_eq!(stats.dropped_lines, 10);
    assert_eq!(stats.dropped_bytes, 640);
    assert_eq!(stats.written_lines, 1);
    assert_eq!(fs::read_to_string(&path).unwrap(), "small line\n");

    let _ = fs::remove_file(&path);
}

#[test]
fn concurrent_threads_preserve_every_log_line() {
    let path = temp_log_path("threads");
    let logger = Arc::new(AsyncLogger::new(LogTarget::File(path.clone()), 0).unwrap());

    let mut handles = Vec::new();
    for tid in 0..8 {
        let lg = Arc::clone(&logger);
        handles.push(thread::spawn(move || {
            for seq in 0..250 {
                let line = format!("t={tid} seq={seq}\n");
                assert!(lg.write(line.as_bytes()));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    logger.close();

    let content = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2000);
    let stats = logger.stats();
    assert_eq!(stats.written_lines, 2000);
    assert_eq!(stats.dropped_lines, 0);

    let _ = fs::remove_file(&path);
}
