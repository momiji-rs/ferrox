use std::fs::{self, OpenOptions};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use ferrox_core::dispatch::ReadyResponse;
use ferrox_core::http::write_status_line;

#[test]
fn write_status_line_101_switching_protocols() {
    let mut out = Vec::new();
    write_status_line(101, &mut out);
    assert_eq!(out, b"HTTP/1.1 101 Switching Protocols\r\n");
}

#[test]
fn ready_response_single_sets_expected_fields() {
    let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let resp = ReadyResponse::single(42, 3, true, buf.clone());

    assert_eq!(resp.conn_id, 42);
    assert_eq!(resp.gen, 3);
    assert!(resp.keep_alive);
    assert!(resp.is_final);
    assert!(!resp.abort);
    assert!(resp.stream_closed.is_none());
    assert_eq!(resp.buf, buf);
    assert!(resp.file.is_none());
}

#[test]
fn ready_response_file_sets_expected_fields_and_preserves_metadata() {
    let unique_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let temp_path = std::env::temp_dir().join(format!(
        "ferrox_core_sendfile_test_{}_{}.bin",
        std::process::id(),
        unique_nanos
    ));

    let payload = b"static file body payload";
    let expected_len = payload.len() as u64;
    {
        let mut writer = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)
            .expect("create temp file");
        writer.write_all(payload).expect("write temp file");
        writer.flush().expect("flush temp file");
    }

    let file = OpenOptions::new()
        .read(true)
        .open(&temp_path)
        .expect("open temp file for reading");

    let conn_id = 99;
    let generation = 7;
    let keep_alive = false;
    let header_buf = b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n".to_vec();

    let resp = ReadyResponse::file(
        conn_id,
        generation,
        keep_alive,
        header_buf.clone(),
        file,
        expected_len,
    );

    assert!(resp.is_final);
    assert!(!resp.abort);
    assert!(resp.stream_closed.is_none());
    assert_eq!(resp.conn_id, conn_id);
    assert_eq!(resp.gen, generation);
    assert_eq!(resp.keep_alive, keep_alive);
    assert_eq!(resp.buf, header_buf);

    assert!(resp.file.is_some());
    if let Some((ref attached_file, len)) = resp.file {
        assert_eq!(len, expected_len);
        assert_eq!(
            attached_file
                .metadata()
                .expect("read attached file metadata")
                .len(),
            expected_len
        );
    }

    drop(resp);
    let _ = fs::remove_file(&temp_path);
}
