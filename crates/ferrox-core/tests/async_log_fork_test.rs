#[cfg(unix)]
#[test]
fn fork_safety_resumes_flusher_in_child_without_deadlock() {
    use ferrox_core::async_log::{AsyncLogger, LogTarget, DEFAULT_MAX_QUEUE_BYTES};
    use std::fs;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "ferrox-async-log-fork-{}-{nanos}.log",
        std::process::id()
    ));

    let logger = AsyncLogger::new(LogTarget::File(path.clone()), DEFAULT_MAX_QUEUE_BYTES).unwrap();
    assert!(logger.write(b"parent-before\n"));
    logger.flush();

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let _ = logger.write(b"child-after\n");
        logger.flush();
        unsafe { libc::_exit(0) };
    }

    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

    assert!(logger.write(b"parent-after\n"));
    logger.close();

    let content = fs::read_to_string(&path).unwrap();
    assert!(content.contains("parent-before\n"));
    assert!(content.contains("child-after\n"));
    assert!(content.contains("parent-after\n"));

    let _ = fs::remove_file(&path);
}
