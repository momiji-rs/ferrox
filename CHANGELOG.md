# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Optimize cold startup latency (~18–42 ms saved via `require_relative` native extension loading, ~3.8 ms via lazy `socket` require on `rack.hijack`, ~3.3 ms via custom `Ferrox::StringInput` removing `stringio`, `autoload` for optional modules in `lib/ferrox.rb`, ~8.3 ms via zero-`optparse` CLI parser, ~10–69 ms via lightweight `Ferrox::CLI::RackupBuilder` avoiding `require "rack"` when unused, and sub-millisecond `Condvar`-based `Ferrox::Native.wait_workers_ready` replacing the 1 ms polling loop and fixing a `start`/`stop` race).
- Precompiled native gem packaging for Ruby 4.0+ across `x86_64-linux`, `aarch64-linux`, `x86_64-linux-musl`, `aarch64-linux-musl`, `arm64-darwin`, and `x86_64-darwin` via `RbSys::ExtensionTask` + `oxidize-rb/actions/cross-gem@v1` (`.github/workflows/release.yml`), versioned fat-binary loader fallback in `lib/ferrox.rb`, release debuginfo stripping in `Cargo.toml`, `script/verify_native_gem.rb` isolated install & HTTP smoke verifier, `test/packaging_test.rb`, and CI host native gem smoke testing.
- HTTP/2 (`h2` over TLS ALPN `["h2", "http/1.1"]` and `h2c` cleartext prior-knowledge) support via pure-Rust RFC 9113 sans-I/O state machine (`crates/ferrox-core/src/h2.rs`) and `fluke-hpack` header compression, including concurrent multiplexed request streams, `WINDOW_UPDATE` flow control, streaming bodies, `to_path` response fallback, `SETTINGS` / `PING` / `RST_STREAM` / `GOAWAY` handling, `in_flight_requests` tracking, and `Rack::Lint` compliance across `:ractor` and `:threaded` modes.
- Fix a race condition in `test/sendfile_and_hijack_test.rb` where hijacked echo assertions could inspect buffered socket data before the echoed bytes arrived.
- Zero-copy `to_path` static file serving via kernel `sendfile(2)` on macOS/Linux TCP sockets (`Ferrox::Native::Worker#respond_file`, `ReadyResponse::file`) with non-blocking chunked fallback over TLS and Unix domain sockets, plus `206` / `Content-Range` fallback and `body.close` lifecycle handling.
- Full and partial Rack 3 `rack.hijack` support (`rack.hijack? = true`, `101 Switching Protocols` status line, WebSocket upgrades via `Ferrox::Hijack` + `TCPSocket.for_fd`/`UNIXSocket.for_fd` with pipelined leftover byte restoration, and streaming partial hijack via `headers["rack.hijack"]` across TCP, UDS, and TLS).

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
