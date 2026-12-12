#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod body_stream;
mod cache;
mod control;
mod env_strings;
mod gvl;
mod h3_client;
mod h3_shard;
mod io_shard;
mod logger;
mod server;
mod transport;
mod worker;
mod ws;

use magnus::{function, method, prelude::*, Error, RHash, Ruby};

fn gc_audit_info(ruby: &Ruby) -> Result<RHash, Error> {
    let info = ruby.hash_new();
    info.aset(ruby.to_symbol("ractor_safe_ext"), true)?;
    info.aset(ruby.to_symbol("pinned_env_strings"), true)?;

    let classes = ruby.ary_new();
    let worker_entry = ruby.hash_new();
    worker_entry.aset(ruby.to_symbol("class_name"), "Ferrox::Native::Worker")?;
    worker_entry.aset(ruby.to_symbol("free_immediately"), true)?;
    worker_entry.aset(ruby.to_symbol("wb_protected"), true)?;
    worker_entry.aset(ruby.to_symbol("size_reporting"), true)?;
    worker_entry.aset(ruby.to_symbol("send_sync"), true)?;
    worker_entry.aset(ruby.to_symbol("holds_ruby_values"), false)?;
    worker_entry.aset(ruby.to_symbol("thread_safe_free_ready"), true)?;
    classes.push(worker_entry)?;

    let ws_entry = ruby.hash_new();
    ws_entry.aset(ruby.to_symbol("class_name"), "Ferrox::Native::WebSocket")?;
    ws_entry.aset(ruby.to_symbol("free_immediately"), true)?;
    ws_entry.aset(ruby.to_symbol("wb_protected"), true)?;
    ws_entry.aset(ruby.to_symbol("size_reporting"), true)?;
    ws_entry.aset(ruby.to_symbol("send_sync"), true)?;
    ws_entry.aset(ruby.to_symbol("holds_ruby_values"), false)?;
    ws_entry.aset(ruby.to_symbol("thread_safe_free_ready"), true)?;
    classes.push(ws_entry)?;

    let bs_entry = ruby.hash_new();
    bs_entry.aset(ruby.to_symbol("class_name"), "Ferrox::Native::BodyStream")?;
    bs_entry.aset(ruby.to_symbol("free_immediately"), true)?;
    bs_entry.aset(ruby.to_symbol("wb_protected"), true)?;
    bs_entry.aset(ruby.to_symbol("size_reporting"), true)?;
    bs_entry.aset(ruby.to_symbol("send_sync"), true)?;
    bs_entry.aset(ruby.to_symbol("holds_ruby_values"), false)?;
    bs_entry.aset(ruby.to_symbol("thread_safe_free_ready"), true)?;
    classes.push(bs_entry)?;

    let h3c_entry = ruby.hash_new();
    h3c_entry.aset(ruby.to_symbol("class_name"), "Ferrox::Native::H3Client")?;
    h3c_entry.aset(ruby.to_symbol("free_immediately"), true)?;
    h3c_entry.aset(ruby.to_symbol("wb_protected"), true)?;
    h3c_entry.aset(ruby.to_symbol("size_reporting"), true)?;
    h3c_entry.aset(ruby.to_symbol("send_sync"), true)?;
    h3c_entry.aset(ruby.to_symbol("holds_ruby_values"), false)?;
    h3c_entry.aset(ruby.to_symbol("thread_safe_free_ready"), true)?;
    classes.push(h3c_entry)?;

    info.aset(ruby.to_symbol("typed_data_classes"), classes)?;
    Ok(info)
}

#[magnus::init]
fn init(ruby: &Ruby) -> Result<(), Error> {
    unsafe { rb_sys::rb_ext_ractor_safe(true) };

    let module = ruby.define_module("Ferrox")?;
    let native = module.define_module("Native")?;

    native.define_singleton_method("init_env_cache", function!(env_strings::init_env_cache, 6))?;
    native.define_singleton_method("bind_listener", function!(server::bind_listener, 3))?;
    native.define_singleton_method("close_fd", function!(server::close_fd, 1))?;
    native.define_singleton_method("dup_fd", function!(server::dup_fd, 1))?;
    native.define_singleton_method("set_fd_cloexec", function!(server::set_fd_cloexec, 2))?;
    native.define_singleton_method(
        "inspect_listener_fd",
        function!(server::inspect_listener_fd, 1),
    )?;
    native.define_singleton_method("server_start", function!(server::server_start, 5))?;
    native.define_singleton_method(
        "server_dup_listener_fds",
        function!(server::server_dup_listener_fds, 1),
    )?;
    native.define_singleton_method(
        "server_mark_inherited",
        function!(server::server_mark_inherited, 1),
    )?;
    native.define_singleton_method("workers_ready?", function!(server::workers_ready, 1))?;
    native.define_singleton_method(
        "wait_workers_ready",
        function!(server::wait_workers_ready, 1),
    )?;
    native.define_singleton_method("server_stats", function!(server::server_stats, 1))?;
    native.define_singleton_method(
        "server_bound_ports",
        function!(server::server_bound_ports, 1),
    )?;
    native.define_singleton_method("server_h3_ports", function!(server::server_h3_ports, 1))?;
    native.define_singleton_method("server_stop", function!(server::server_stop, 1))?;
    native.define_singleton_method(
        "server_reopen_access_log",
        function!(server::server_reopen_access_log, 1),
    )?;
    native.define_singleton_method("record_respawn", function!(server::record_respawn, 1))?;
    native.define_singleton_method("mark_draining", function!(server::mark_draining, 1))?;
    native.define_singleton_method(
        "server_set_immediate_halt",
        function!(server::server_set_immediate_halt, 1),
    )?;
    native.define_singleton_method("server_heartbeat", function!(server::server_heartbeat, 1))?;
    native.define_singleton_method(
        "server_set_target_workers",
        function!(server::server_set_target_workers, 2),
    )?;
    native.define_singleton_method(
        "server_retire_worker",
        function!(server::server_retire_worker, 2),
    )?;
    native.define_singleton_method(
        "server_unretire_worker",
        function!(server::server_unretire_worker, 2),
    )?;

    native.define_singleton_method(
        "cluster_metrics_create",
        function!(server::cluster_metrics_create, 1),
    )?;
    native.define_singleton_method(
        "cluster_metrics_create_with_capacity",
        function!(server::cluster_metrics_create_with_capacity, 2),
    )?;
    native.define_singleton_method(
        "cluster_metrics_set_active",
        function!(server::cluster_metrics_set_active, 2),
    )?;
    native.define_singleton_method(
        "cluster_metrics_bank_slot",
        function!(server::cluster_metrics_bank_slot, 2),
    )?;
    native.define_singleton_method(
        "cluster_metrics_shadow_slot",
        function!(server::cluster_metrics_shadow_slot, 2),
    )?;
    native.define_singleton_method(
        "cluster_metrics_promote_shadow",
        function!(server::cluster_metrics_promote_shadow, 2),
    )?;
    native.define_singleton_method(
        "cluster_metrics_bank_raw_slot",
        function!(server::cluster_metrics_bank_raw_slot, 2),
    )?;
    native.define_singleton_method(
        "cluster_metrics_destroy",
        function!(server::cluster_metrics_destroy, 1),
    )?;
    native.define_singleton_method(
        "cluster_metrics_snapshot",
        function!(server::cluster_metrics_snapshot, 1),
    )?;

    native.define_singleton_method(
        "control_start_for_server",
        function!(control::control_start_for_server, 5),
    )?;
    native.define_singleton_method(
        "control_start_master",
        function!(control::control_start_master, 8),
    )?;
    native.define_singleton_method(
        "control_update_master",
        function!(control::control_update_master, 5),
    )?;
    native.define_singleton_method(
        "control_update_master_processes",
        function!(control::control_update_master_processes, 2),
    )?;
    native.define_singleton_method(
        "control_take_scale_target",
        function!(control::control_take_scale_target, 1),
    )?;
    native.define_singleton_method(
        "control_take_hot_restart",
        function!(control::control_take_hot_restart, 1),
    )?;
    native.define_singleton_method(
        "control_take_stop",
        function!(control::control_take_stop, 1),
    )?;
    native.define_singleton_method(
        "control_take_halt",
        function!(control::control_take_halt, 1),
    )?;
    native.define_singleton_method(
        "control_set_draining",
        function!(control::control_set_draining, 1),
    )?;
    native.define_singleton_method(
        "control_take_phased_restart",
        function!(control::control_take_phased_restart, 1),
    )?;
    native.define_singleton_method(
        "control_set_phased_restarting",
        function!(control::control_set_phased_restarting, 2),
    )?;
    native.define_singleton_method(
        "control_record_phased_restart",
        function!(control::control_record_phased_restart, 1),
    )?;
    native.define_singleton_method(
        "control_record_watchdog_kill",
        function!(control::control_record_watchdog_kill, 1),
    )?;
    native.define_singleton_method(
        "control_record_rss_rotation",
        function!(control::control_record_rss_rotation, 1),
    )?;
    native.define_singleton_method(
        "control_set_fork_worker",
        function!(control::control_set_fork_worker, 2),
    )?;
    native.define_singleton_method(
        "control_take_refork",
        function!(control::control_take_refork, 1),
    )?;
    native.define_singleton_method(
        "control_record_refork",
        function!(control::control_record_refork, 1),
    )?;
    native.define_singleton_method("control_stop", function!(control::control_stop, 1))?;
    native.define_singleton_method(
        "control_detach_in_child",
        function!(control::control_detach_in_child, 1),
    )?;

    native.define_singleton_method("cache_create", function!(cache::cache_create, 1))?;
    native.define_singleton_method("cache_read", function!(cache::cache_read, 2))?;
    native.define_singleton_method("cache_write", function!(cache::cache_write, 4))?;
    native.define_singleton_method("cache_delete", function!(cache::cache_delete, 2))?;
    native.define_singleton_method("cache_exist?", function!(cache::cache_exist, 2))?;
    native.define_singleton_method("cache_clear", function!(cache::cache_clear, 1))?;
    native.define_singleton_method("cache_size", function!(cache::cache_size, 1))?;
    native.define_singleton_method("cache_destroy", function!(cache::cache_destroy, 1))?;

    native.define_singleton_method("logger_create", function!(logger::logger_create, 2))?;
    native.define_singleton_method("logger_write", function!(logger::logger_write, 2))?;
    native.define_singleton_method("logger_flush", function!(logger::logger_flush, 1))?;
    native.define_singleton_method("logger_reopen", function!(logger::logger_reopen, 1))?;
    native.define_singleton_method("logger_stats", function!(logger::logger_stats, 1))?;
    native.define_singleton_method("logger_close", function!(logger::logger_close, 1))?;
    native.define_singleton_method("gc_audit_info", function!(gc_audit_info, 0))?;

    let worker_class = native.define_class("Worker", ruby.class_object())?;
    worker_class.define_singleton_method("new", function!(worker::NativeWorker::new, 3))?;
    worker_class.define_method("take_one", method!(worker::NativeWorker::take_one, 2))?;
    worker_class.define_method("take_one_us", method!(worker::NativeWorker::take_one_us, 2))?;
    worker_class.define_method("respond", method!(worker::NativeWorker::respond, 4))?;
    worker_class.define_method(
        "respond_with_trailers",
        method!(worker::NativeWorker::respond_with_trailers, 5),
    )?;
    worker_class.define_method(
        "send_early_hints",
        method!(worker::NativeWorker::send_early_hints, 2),
    )?;
    worker_class.define_method(
        "respond_and_take_one",
        method!(worker::NativeWorker::respond_and_take_one, 6),
    )?;
    worker_class.define_method(
        "stream_start",
        method!(worker::NativeWorker::stream_start, 3),
    )?;
    worker_class.define_method(
        "stream_write",
        method!(worker::NativeWorker::stream_write, 2),
    )?;
    worker_class.define_method(
        "stream_write_nonblock",
        method!(worker::NativeWorker::stream_write_nonblock, 2),
    )?;
    worker_class.define_method(
        "stream_arm_wake",
        method!(worker::NativeWorker::stream_arm_wake, 2),
    )?;
    worker_class.define_method(
        "stream_disarm_wake",
        method!(worker::NativeWorker::stream_disarm_wake, 1),
    )?;
    worker_class.define_method(
        "stream_finish",
        method!(worker::NativeWorker::stream_finish, 2),
    )?;
    worker_class.define_method(
        "stream_finish_with_trailers",
        method!(worker::NativeWorker::stream_finish_with_trailers, 3),
    )?;
    worker_class.define_method(
        "respond_file",
        method!(worker::NativeWorker::respond_file, 4),
    )?;
    worker_class.define_method("hijack", method!(worker::NativeWorker::hijack, 1))?;
    worker_class.define_method("close", method!(worker::NativeWorker::close, 0))?;
    worker_class.define_method("wake", method!(worker::NativeWorker::wake, 0))?;
    worker_class.define_method(
        "fiber_parked",
        method!(worker::NativeWorker::fiber_parked, 0),
    )?;
    worker_class.define_method(
        "fiber_resumed",
        method!(worker::NativeWorker::fiber_resumed, 0),
    )?;
    worker_class.define_method("shutdown?", method!(worker::NativeWorker::is_shutdown, 0))?;
    worker_class.define_method(
        "try_claim_out_of_band?",
        method!(worker::NativeWorker::try_claim_out_of_band, 0),
    )?;
    worker_class.define_method(
        "finish_out_of_band",
        method!(worker::NativeWorker::finish_out_of_band, 0),
    )?;

    let ws_class = native.define_class("WebSocket", ruby.class_object())?;
    ws_class.define_singleton_method("new", function!(ws::NativeWebSocket::new, 1))?;
    ws_class.define_singleton_method(
        "compute_accept_key",
        function!(ws::NativeWebSocket::compute_accept_key, 1),
    )?;
    ws_class.define_singleton_method(
        "build_handshake",
        function!(ws::NativeWebSocket::build_handshake, 3),
    )?;
    ws_class.define_singleton_method(
        "encode_text",
        function!(ws::NativeWebSocket::encode_text, 1),
    )?;
    ws_class.define_singleton_method(
        "encode_binary",
        function!(ws::NativeWebSocket::encode_binary, 1),
    )?;
    ws_class.define_singleton_method(
        "encode_ping",
        function!(ws::NativeWebSocket::encode_ping, 1),
    )?;
    ws_class.define_singleton_method(
        "encode_pong",
        function!(ws::NativeWebSocket::encode_pong, 1),
    )?;
    ws_class.define_singleton_method(
        "encode_close",
        function!(ws::NativeWebSocket::encode_close, 2),
    )?;
    ws_class.define_method("feed", method!(ws::NativeWebSocket::feed, 1))?;

    let bs_class = native.define_class("BodyStream", ruby.class_object())?;
    bs_class.define_method(
        "read_nonblock",
        method!(body_stream::NativeBodyStream::read_nonblock, 1),
    )?;
    bs_class.define_method(
        "read_blocking",
        method!(body_stream::NativeBodyStream::read_blocking, 1),
    )?;
    bs_class.define_method(
        "arm_wake",
        method!(body_stream::NativeBodyStream::arm_wake, 1),
    )?;
    bs_class.define_method(
        "disarm_wake",
        method!(body_stream::NativeBodyStream::disarm_wake, 0),
    )?;
    bs_class.define_method("eof?", method!(body_stream::NativeBodyStream::is_eof, 0))?;
    bs_class.define_method(
        "closed?",
        method!(body_stream::NativeBodyStream::is_closed, 0),
    )?;
    bs_class.define_method("close", method!(body_stream::NativeBodyStream::close, 0))?;
    bs_class.define_method(
        "trailers",
        method!(body_stream::NativeBodyStream::trailers, 0),
    )?;

    let h3c_class = native.define_class("H3Client", ruby.class_object())?;
    h3c_class
        .define_singleton_method("connect", function!(h3_client::NativeH3Client::connect, 3))?;
    h3c_class.define_method("request", method!(h3_client::NativeH3Client::request, 5))?;
    h3c_class.define_method(
        "batch_requests",
        method!(h3_client::NativeH3Client::batch_requests, 1),
    )?;
    h3c_class.define_method(
        "open_stream",
        method!(h3_client::NativeH3Client::open_stream, 3),
    )?;
    h3c_class.define_method(
        "send_data",
        method!(h3_client::NativeH3Client::send_data, 3),
    )?;
    h3c_class.define_method(
        "send_trailers",
        method!(h3_client::NativeH3Client::send_trailers, 2),
    )?;
    h3c_class.define_method(
        "read_chunk",
        method!(h3_client::NativeH3Client::read_chunk, 2),
    )?;
    h3c_class.define_method("close", method!(h3_client::NativeH3Client::close, 0))?;

    // Eagerly initialize Magnus's TypedData class cache on the Main Ractor
    // so Worker Ractors never race on OnceLock during YJIT Ractor spawn barriers.
    let _ = <worker::NativeWorker as magnus::TypedData>::class(ruby);
    let _ = <ws::NativeWebSocket as magnus::TypedData>::class(ruby);
    let _ = <body_stream::NativeBodyStream as magnus::TypedData>::class(ruby);
    let _ = <h3_client::NativeH3Client as magnus::TypedData>::class(ruby);

    Ok(())
}
