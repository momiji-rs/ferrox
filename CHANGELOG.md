# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
