# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-11

- **Streaming Backpressure across HTTP/1.1 & HTTP/2 (`#9`)**: Added bounded streaming flow control (`StreamControl` with 512 KiB high / 256 KiB low watermarks), GVL release during blocking backpressure waits, non-blocking Fiber wake-pipe parking when `Fiber.scheduler` is active, 128 KiB HTTP/2 outbound framing caps, and `IOError` wakeups on client disconnect or `RST_STREAM`.
- **Configurable `max_body_size`, Tempfile Spill & Lingering `413` Close (`#5`)**: Changed default `max_body_size` to unlimited (configurable via DSL, `--max-body-size`, and Rackup handler) while keeping the 64 KiB header cap (`431`), added incremental 112 KiB request body spill to unlinked tempfiles backed by `Ferrox::FileInput` across HTTP/1.1 (`Content-Length` and `chunked`) and HTTP/2, and added lingering half-close drains after `413` responses.
- **`Expect: 100-continue` Support (`#7`)**: Emits `HTTP/1.1 100 Continue` or HTTP/2 `:status: 100` for requests carrying `Expect: 100-continue` while the body is pending, rejects unsupported `Expect` tokens with `417 Expectation Failed`, and prioritizes `413` size limits before sending `100 Continue`.
- **Activity-Based `body_timeout` & Configurable `shutdown_timeout` (`#6`, `#8`)**: Separated initial `header_timeout` from activity-reset `body_timeout` (`--body-timeout`) so slow but active uploads succeed while stalled bodies time out with `408`; unified `shutdown_timeout` (`--shutdown-timeout`, defaulting to `request_timeout`) across I/O shards and multi-process drains.
- **Rails & Rackup Ergonomics, Non-Destructive `mode: :auto` & Fiber Scheduler Defaults (`#1`, `#2`, `#10`, `#11`)**: Fixed Fiber Scheduler GC segfault for blocked fibers without timeouts; disabled `fiber_scheduler` by default in `:threaded` mode with `--[no-]fiber-scheduler` CLI control; switched `mode: :auto` probing to non-destructive `Ferrox::Check.analyze` with `Ractor::Error` fallback; defaulted `Rackup::Handler::Ferrox` to `:threaded` under Rails with automatic `config/ferrox.rb` loading and actionable Ractor shareability error messages.
- **HTTP & CGI Protocol Compliance (`#3`, `#4`, `#12`, `#13`)**: Populated `REMOTE_ADDR` from the accepted peer socket address, dropped request header names containing underscores to prevent CGI env key collisions, complied with RFC 9110 `HEAD` `Content-Length` semantics, and implemented the full RFC 9110 status reason phrase table (with empty reason phrase for unknown codes).
- **Verification**: Verified 99 Rust tests across 14 suites (`cargo test`, 0 `clippy` warnings) and 236 Ruby runs (`4,514+` assertions, `bundle exec rake test` passing cleanly).

## [0.4.0] - 2026-12-11

- **Hung-Worker Watchdog & RSS-Based Zero-Downtime Worker Rotation**: Added `worker_timeout` (`--worker-timeout`) to detect stalled/hung worker child processes and automatically replace them (`watchdog_kills`), and `max_worker_rss` (`--max-worker-rss`) to smoothly rotate memory-bloated child processes via zero-downtime replacement (`rss_rotations`), exposing `worker_rss_bytes` and `worker_last_heartbeat_age_ms` in `/stats` and Prometheus `/metrics`.
- **`systemd` Socket Activation (`LISTEN_FDS` / `LISTEN_PID`)**: Adopted pre-bound TCP and Unix domain socket file descriptors passed by `systemd` across both single-process and multi-process modes while preserving inherited listener FDs across reloads without closing or unlinking caller-owned sockets.
- **Zero-Downtime Master `exec` Hot Upgrade (`hot_restart`)**: Added `Ferrox::Server#hot_restart`, Control Plane `POST /hot-restart`, `before_hot_restart`, and `restart_command` passing open listener descriptors across `FD_CLOEXEC` to a newly `exec`'d master process, waiting for ready workers before retiring the old master with automatic rollback if the replacement fails to boot.
- **`103 Early Hints` (`rack.early_hints`)**: Added RFC 8297 Early Hints support across both HTTP/1.1 and HTTP/2 (`h2` / `h2c`) via `early_hints: true` / `--early-hints` so Rack/Rails apps can push preload headers prior to final status/body.
- **Mutual TLS Client Certificate Verification (mTLS)**: Added `tls_ca` (`--tls-ca`) and `tls_verify_client` (`--tls-verify-client`, supporting `:none`, `:optional`, `:required`) powered by `rustls` `RootCertStore` + `WebPkiClientVerifier`, exposing `SSL_CLIENT_VERIFY => "SUCCESS"` in the Rack environment for verified client certificates.
- **`tmp/restart.txt` Automatic Reload (`restart_file` / `tmp_restart`)**: Added `--restart-file` and `restart_file` / `tmp_restart` DSL options supporting both single-process rolling worker reloads (with `ScriptError`/`StandardError` rollback keeping live `@app` intact) and multi-process `phased_restart`.
- **Graceful Shutdown Drain & Backpressure Fixes**: Updated `server_stop` to drain `io_shards` (`shards_shutdown`) before waking and terminating Ruby workers, eliminating transient empty responses during concurrent load + `phased_restart`, and incremented `requests_rejected` before writing `503` on `max_connections` overflow.
- **Verification**: Verified 92 Rust integration tests across 14 suites (`cargo test`, 0 `clippy` warnings) and 186 Ruby runs (`3,733+` assertions, 5/5 consecutive `rake test` passes).

## [0.3.0] - 2026-12-11

- **Native Rust Control Plane & Prometheus `/metrics`**: Non-blocking `mio`-multiplexed control server (`control_bind` / `--control-bind`, Bearer `control_token` / `--control-token`, TCP or `unix://`) independent of the Ruby GVL serving `/live`, `/ready` (`503 draining` immediately on shutdown), JSON `/stats` (`worker_status`, `children`, `rss_bytes`, `responses_aborted`, `queue_wait_count`, `max_worker_busy_ms`), and Prometheus `/metrics` (`ferrox_request_queue_seconds` latency histogram, resident memory, per-worker and per-child metrics), backed by double-buffered lock-free `mmap` shadow-slot cluster aggregation (`crates/ferrox-core/src/cluster_metrics.rs`).
- **Error Reporting & Composable Lifecycle Hooks**: Added `lowlevel_error_handler` for custom fallback responses, post-response `on_error`, exponential crash-backoff worker/child respawn (`on_worker_exit`), and repeatable lifecycle hooks (`after_boot`, `after_worker_boot`, `before_worker_shutdown`, `after_request_complete`, `before_shutdown`, `after_stopped`, `before_fork`, `after_fork`, `before_phased_restart`, `after_phased_restart`).
- **Zero-Downtime Phased Restart & Multiple Simultaneous Binds**: Rolling worker replacement (`Ferrox::Server#phased_restart`, `SIGUSR2`, `POST /phased-restart`) with `preload_app false` (`--no-preload`), `--directory` symlink resolution for true `v1` -> `v2` hot code rollouts, bad-release rollback protection, two-phase acceptor drain before shard shutdown eliminating transient `EPIPE`, and repeatable `bind` / `-b` across multiple TCP and Unix domain socket listeners.
- **Operations Tooling (`Ferrox::Check` & Async `Ferrox::Logger`)**: Added `Ferrox::Check.analyze` / `ferrox --check` non-destructive static Ractor shareability analyzer (closures, unshareable objects, class `@ivar` traps), and lock-free async batching `Ferrox::Logger < ::Logger` (`Ractor.shareable?`, `fork(2)`-safe, backpressure-bounded, `logrotate`-ready via `#reopen`).
- **Ruby 4.1+ Per-Ractor GC / `RUBY_TYPED_THREAD_SAFE_FREE` Hardening**: Audited and hardened native `TypedData` wrappers (`Ferrox::Native::Worker`, `Ferrox::Native::WebSocket`) with `free_immediately` + accurate `size` (`dsize`) accounting, `parking_lot::Mutex` replacing `RefCell`, compile-time `Send + Sync` assertions, `Worker#shutdown?`, and `Ferrox::Native.gc_audit_info`, verified under `GC.compact` across 8 Ractors.
- **Native Rust RFC 6455 WebSocket (`rack.upgrade`)**: Optional zero-`TCPSocket` WebSocket upgrade (`rack.upgrade? == :websocket` + `rack.upgrade`) powered by pure-Rust SHA-1/Base64 handshake, streaming `WsDecoder` (`crates/ferrox-core/src/ws.rs`), cooperative per-Ractor Fiber `io_wait` / `write_nonblock` via `Ferrox::WebSocket::Connection`, and clean `1001 Going Away` shutdown close.
- **Elastic Worker & Process Scaling**: Added live scaling API (`scale_workers`, `add_worker`, `remove_worker`, `scale_processes`, `add_process`, `remove_process`, `max_workers` / `max_processes` capacity bounds), POSIX `SIGTTIN` / `SIGTTOU` self-pipe handling, Control Plane `POST /scale?workers=N` & `POST /scale?processes=N`, clean worker retirement with zero false respawns, and dynamic `SharedClusterMetrics` capacity sizing.
- **Verification**: Verified 90 Rust integration/property tests across 14 suites (`cargo test`, 0 `clippy` warnings) and 165 Ruby runs (`3,465+` assertions, 10/10 consecutive `rake test` passes).

## [0.2.0] - 2026-12-11

- **HTTP/2 (`h2` + `h2c` + ALPN)**: Pure-Rust RFC 9113 sans-I/O state machine (`crates/ferrox-core/src/h2.rs`) with `fluke-hpack` header compression, supporting `h2` over TLS ALPN (`["h2", "http/1.1"]`) and `h2c` cleartext prior knowledge, multiplexed concurrent streams per connection, per-stream & connection `WINDOW_UPDATE` flow control, streaming bodies, `to_path` response fallback, `SETTINGS` / `PING` / `RST_STREAM` / `GOAWAY`, `in_flight_requests` tracking, and `Rack::Lint` compliance across `:ractor` and `:threaded` modes.
- **Zero-copy `sendfile(2)` & `rack.hijack` / WebSockets**: `Ferrox::Native::Worker#respond_file` and `ReadyResponse::file` for `body.to_path` on macOS/Linux TCP sockets with non-blocking chunked fallback over TLS/Unix sockets (`206` / `Content-Range` fallback and `body.close` lifecycle); full and partial Rack 3 `rack.hijack` (`101 Switching Protocols`, WebSocket upgrades via `Ferrox::Hijack` preserving pipelined leftovers, and partial header hijack streaming across TCP, UDS, and TLS).
- **Precompiled native gem packages**: Ruby 4.0+ native gem builds for `x86_64-linux`, `aarch64-linux`, `x86_64-linux-musl` (Alpine), `aarch64-linux-musl`, `arm64-darwin`, and `x86_64-darwin` via `RbSys::ExtensionTask` + `oxidize-rb/actions/cross-gem@v1` (`.github/workflows/release.yml`), `mimalloc` `local_dynamic_tls` for musl `dlopen`, versioned fat-binary loader with RubyGems 4.2 `require` compatibility, release debuginfo stripping (`Cargo.toml`), `script/verify_native_gem.rb` isolated smoke verifier, `test/packaging_test.rb`, and multi-OS CI smoke tests.
- **Near-VM-floor cold startup optimizations**: `File.exist?`-guarded extension `require`, lazy `socket` loading on `rack.hijack`, pure-Ruby `Ferrox::StringInput` removing `stringio`, `autoload` optional modules, lightweight zero-`optparse` CLI parser and `Ferrox::CLI::RackupBuilder` fast-path for simple `config.ru`, and Rust `Condvar`-based `Ferrox::Native.wait_workers_ready` replacing the 1 ms polling loop while fixing a `start`/`stop` concurrency race.
- **Strict `Rack::Lint` & test coverage hardening**: Fixed `EmptyInput#read(0)`, added `external_encoding`/`binmode?` to `EmptyInput`/`StringInput`, tightened `RackupBuilder` fallback detection, and fixed a timing race in `test/sendfile_and_hijack_test.rb` (109 Ruby tests / 2,063 assertions at 93.7% line coverage; 67 Rust tests + `proptest` at 90.07% line coverage).

## [0.1.0] - 2026-12-10

- True incremental Rack 3 response streaming (`#each` enumerables and callable `#call(stream)` SSE bodies via `Ferrox::ResponseStream`) with zero-allocation `Transfer-Encoding: chunked` framing, client disconnect detection, and `Rack::Lint` compliance.
- Native non-blocking TLS termination via Rust `rustls` (`tls_cert:`, `tls_key:`, `--tls-cert`, `--tls-key`, `rack.url_scheme = "https"`).
- Unix domain socket listener support (`unix:`, `-b unix:///path`, `--unix`) with stale socket cleanup and removal on stop.
- Bounded dispatch queue backpressure (`queue_depth` -> `503 Service Unavailable`) and connection cap (`max_connections` -> `503`).
- Non-blocking per-connection I/O shard timeouts: `header_timeout` (`408 Request Timeout`), `keepalive_timeout` (clean idle close), and generation-safe `request_timeout` (`504 Gateway Timeout`).
- Live atomic server metrics (`Ferrox::Server#stats`, `#format_stats_line`, and `SIGUSR1` stats reporting), optional `log_requests`, `mode: :auto` fallback (`:ractor` -> `:threaded`), and safe `pidfile` ownership management.
- `ferrox` CLI (`exe/ferrox`, `Ferrox::CLI`), Ruby DSL configuration (`Ferrox::Configuration`, `-C`/`config_file`), and `Rackup::Handler::Ferrox` integration.
- Workspace split extracting pure-Rust `crates/ferrox-core` (`http`, `cors`, `cache`, `dispatch`, `date`) for standalone unit, property, and LLVM coverage testing.
- Strict FIFO global queue + LIFO idle-worker wakeup stack, lock-free local buffer recycling, inline header storage (`<= 16` headers), and fused `respond_and_take_one` FFI crossing.
- HTTP/1.1 `Transfer-Encoding: chunked` request body decoding, request smuggling defenses (`Content-Length` + `Transfer-Encoding`, conflicting dual `Content-Length`), and `400`/`413`/`431` error responses.
- Rack 3 `Rack::Lint` compliance across `:ractor` and `:threaded` modes, RFC 9110 duplicate request header merging, `Encoding::BINARY` `EmptyInput`, and `204`/`304`/`HEAD` `body.close` lifecycle guarantees.
- Comprehensive Rust (`proptest` + concurrency + HTTP) and Ruby (`Rack::Lint`, raw TCP protocol, security, Fiber scheduler, graceful shutdown, `CacheStore`) test suites.
- Portable `RbConfig.ruby` detection in benchmark scripts and GitHub Actions CI workflow.

## [0.0.1] - 2026-12-10

- Initial preview release published to RubyGems (`ferrox 0.0.1`).
- Ruby 4.0+ Ractor-native Rack 3 server (`:ractor` and `:threaded` modes) backed by Rust `mio`, `httparse`, and `mimalloc`.
- Built-in per-Ractor `Ferrox::Scheduler` (`Fiber::Scheduler`) with reusable Fiber pool.
- Zero-Ruby Fetch-spec pre-Rack CORS engine (`Options` preflight handling + `Vary` merging).
- Ractor-shareable 32-shard `Ferrox::Cache` and Rails-compatible `Ferrox::CacheStore`.
