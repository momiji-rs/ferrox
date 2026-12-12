# Ferrox

Ractor-native Rack 3 HTTP/1.1, HTTP/2 (`h2`/`h2c` ALPN) & opt-in HTTP/3 (QUIC) server for Ruby 4.0+ backed by Rust (`mio` + `httparse` + `fluke-hpack` + `quinn-proto` + `rustls` + `mimalloc`), featuring a built-in per-Ractor Fiber Scheduler, zero-Ruby pre-Rack CORS engine, and native Ractor-shareable in-memory cache.

[![RubyGems Version](https://img.shields.io/gem/v/ferrox?logo=rubygems&color=e9573f)](https://rubygems.org/gems/ferrox)
[![RubyGems Downloads](https://img.shields.io/gem/dt/ferrox?logo=rubygems&color=blue)](https://rubygems.org/gems/ferrox)
[![CI](https://github.com/momiji-rs/ferrox/actions/workflows/ci.yml/badge.svg)](https://github.com/momiji-rs/ferrox/actions/workflows/ci.yml)
[![Ruby](https://img.shields.io/badge/ruby-%3E%3D%204.0-CC342D?logo=ruby&logoColor=white)](https://www.ruby-lang.org/)
[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Rack 3](https://img.shields.io/badge/rack-3.0%2B%20Lint%20passing-brightgreen)](test/rack_lint_test.rb)
[![Rust Coverage](https://img.shields.io/badge/rust%20cov-90.1%25-brightgreen)](#testing--coverage)
[![Ruby Coverage](https://img.shields.io/badge/ruby%20cov-93.7%25-brightgreen)](#testing--coverage)
[![License: MIT](https://img.shields.io/github/license/momiji-rs/ferrox?color=blue)](LICENSE.txt)

---

## Highlights

- **Single-process Ractor efficiency & Hybrid multi-process scaling**: Runs **123,839 req/s** `/plaintext` at **15.4 MB RSS** in single-process `:ractor` mode (~5x less memory than Kino, ~31x less than Puma), OR scale horizontally with `processes:` (`-n`) hybrid cluster mode (**53,345 req/s** Rails `/health`, **40,130 req/s** cached API, **63,523 req/s** pure-Ruby SSR, **17,504 msg/s** WebSockets — sweeping both Puma 8.2 cluster & Kino 0.8).
- **Near-VM-floor cold startup**: `require "ferrox"` takes **~2.3–3.0 ms**; `ferrox` CLI boots 8 Ractors and serves its first HTTP `200` in **43.3 ms** (**13.1–14.1 ms** with `--disable-gems`), with sub-millisecond `Server#start` (**0.41–0.60 ms** via Rust `Condvar`).
- **HTTP/1.1 + HTTP/2 (`h2` ALPN & `h2c`) + Opt-in HTTP/3 (`QUIC`), Native TLS / mTLS / Multi-Cert SNI (`rustls`) & WebSockets**: Built-in RFC 9113 HTTP/2 multiplexing, opt-in RFC 9114 + QPACK HTTP/3 (`--http3`, `Alt-Svc`), HPACK, flow control, `103 Early Hints` (`rack.early_hints`) across HTTP/1.1, HTTP/2 & HTTP/3, per-listener `ssl_bind`, exact + wildcard SNI (`sni:`), mutual TLS (`tls_ca` / `tls_verify_client`), Unix domain sockets, Rack 3 streaming/SSE, zero-copy `sendfile(2)`, optional native Rust RFC 6455 WebSocket engine (`rack.upgrade`), and full/partial `rack.hijack`.
- **Drop-in Rack 3 & Rails 8 ready**: Passes strict `Rack::Lint` across single-process and multi-process `:ractor`/`:threaded` x Fiber Scheduler modes (`EmptyInput` + `StringInput` verified), ships `ferrox` CLI, Ruby config DSL, `Rackup::Handler::Ferrox` (`bin/rails server -u ferrox`), and `Ferrox::CacheStore`.
- **Zero-downtime ops, per-Ractor GC hardening & elastic scaling**: `systemd` socket activation (`LISTEN_FDS` / `LISTEN_PID`), master `exec` hot upgrades (`hot_restart` / `POST /hot-restart`), `tmp/restart.txt` auto-reload (`restart_file` / `tmp_restart`), hung-worker watchdog (`worker_timeout`) & RSS rotation (`max_worker_rss`), precompiled native gems for 6 Linux (glibc + Alpine `musl`) and macOS architectures, Ruby 4.1+ `RUBY_TYPED_THREAD_SAFE_FREE` audit, and live worker/process elasticity (`SIGTTIN`/`SIGTTOU` & `POST /scale`), backed by **129 Rust tests** (`cargo test` + `proptest`) and **300 Ruby tests** (`6,046+ assertions`).

---

## Key Features

- **Single-process Ractor parallelism & Hybrid Multi-Process Cluster (`processes:`)**:
  - `:ractor` mode delivers true multi-core Ruby parallelism in one process with a fraction of multi-process cluster RSS memory, plus `:threaded` mode for non-Ractor-safe Rack/Rails apps.
  - Optional `processes:` pre-fork supervisor (`-n`/`--processes`, `before_fork` / `after_fork`) shares a pre-bound TCP/Unix/TLS listener fd across `N` processes with self-balancing least-connections `accept()` throttling — unlocking independent Ruby heaps/GCs and native ActiveRecord pools when scaling high-allocation or Edge Rails workloads.
  - **Ruby 4.1+ Per-Ractor GC Hardening**: All wrapped native types (`Ferrox::Native::Worker`, `Ferrox::Native::WebSocket`) implement thread-safe `TypedData` (`free_immediately` + accurate `dsize` memory accounting), compile-time `Send + Sync` verification, `parking_lot::Mutex` synchronization instead of `RefCell`, and runtime inspection via `Ferrox::Native.gc_audit_info`.
- **High-throughput Rust I/O & Dispatch Architecture**:
  - Dedicated `mio` (`kqueue` / `epoll`) I/O shards handle non-blocking reads/writes and HTTP/1.1 + HTTP/2 framing.
  - Strict FIFO global request queue + LIFO idle-worker wakeup stack to keep L1/L2 caches warm while preventing tail-latency starvation.
  - Lock-free shard-local and worker-local buffer recycling, pooled `Hijack` state, unboxed inline header storage (`<= 16` headers), and fused `respond_and_take_one` FFI crossing.
- **Fused Per-Ractor `Fiber::Scheduler`**: Cooperative Fiber concurrency inside each worker (`io_wait`, `kernel_sleep`, `block` / `unblock`, `fiber`) backed by O(1) `@min_deadline` timer tracking and a **fused synchronous Fiber fast-path** (`respond_and_take_one` directly inside the running Fiber whenever no async Fibers are pending).
- **Zero-Ruby Fetch-Spec Pre-Rack CORS Engine**: Handles CORS preflight (`OPTIONS`) directly inside the Rust I/O shard without entering Ruby or allocating Ruby objects. Uses exact `HashSet` + scheme-scoped reversed-label subdomain trie + segment-safe path matchers (zero regex, zero ReDoS), Private Network Access (PNA), and case-insensitive `Vary` header merging.
- **Native 32-Shard Ractor-Shareable Cache**: `Ferrox::Cache` and `Ferrox::CacheStore` (a drop-in `Rails.cache` backend supporting versioning and TTLs) backed by a 32-shard `parking_lot::RwLock` Rust store.
- **Streaming Request & Response Bodies, Trailers, Early Hints, Zero-Copy `sendfile`, Unix Sockets & Native TLS / mTLS (`rustls`)**:
  - True incremental Rack 3 response streaming (`#each` enumerables and callable `#call(stream)` SSE bodies) with HTTP/1.1 `Transfer-Encoding: chunked` framing, client disconnect detection (`IOError`), explicit `Content-Length` passthrough, opt-in full-duplex streaming `rack.input` (`stream_input: true` / `--stream-input` / `Ferrox::StreamInput` with high/low-water backpressure, Fiber Scheduler wakeup pipe, `StreamInput#trailers`, and zero fast-path overhead when disabled by default), **RFC 9110 / 9112 / 9113 HTTP/1.1 & HTTP/2 Trailers** (`env["rack.trailers"]`, `env["rack.response_trailers"]`, enumerable `body.trailers`, `ResponseStream#write_trailers`, `ResponseStream#close(trailers:)` with RFC 9110 §6.5.1 forbidden trailer filtering), and **RFC 8297 `103 Early Hints`** (`early_hints: true` / `--early-hints` / `env["rack.early_hints"]`) across both HTTP/1.1 and HTTP/2, keeping the `Array` hot path zero-overhead.
  - Zero-copy kernel `sendfile(2)` file serving for `body.to_path` (`Rack::Files`) on macOS & Linux TCP sockets, with non-blocking chunked fallback over TLS and Unix domain sockets.
  - Optional native Rust RFC 6455 WebSocket upgrade (`rack.upgrade? == :websocket` + `rack.upgrade` callback, pure-Rust SHA-1 handshake, streaming frame codec, cooperative per-Ractor Fiber `wait_readable` / `write_nonblock`, and automatic `1001 Going Away` close on shutdown), alongside full & partial `rack.hijack` (`TCPSocket.for_fd` / `UNIXSocket.for_fd` with pipelined leftover preservation across TCP, UDS, and TLS).
- **Built-in non-blocking TLS, mTLS & Multi-Cert SNI (`rustls`)**: Backed by Rust `rustls` (`ring` crypto provider, PEM cert/key loading, exact + single-label wildcard multi-certificate SNI via `sni:`, per-listener `ssl_bind` / `ssl://` alongside plaintext `tcp://` or `unix://` listeners, optional `tls_ca` + `tls_verify_client` `:none`/`:optional`/`:required` setting `env["SSL_CLIENT_VERIFY"] = "SUCCESS"` on verified client certs, ALPN `["h2", "http/1.1"]` negotiation, per-connection `rack.url_scheme = "https"`).
- **HTTP/2 (`h2` + `h2c`) & Opt-in HTTP/3 (`h3` / QUIC) Multiplexed Framing**:
  - RFC 9113 sans-I/O HTTP/2 state machine (`crates/ferrox-core/src/h2.rs`) with `fluke-hpack` HPACK header compression, supporting both `h2` (TLS ALPN) and `h2c` (cleartext prior knowledge).
  - Concurrent multiplexed request streams per connection (`SERVER_PROTOCOL = "HTTP/2"`), per-stream & connection `WINDOW_UPDATE` flow control (including opt-in `stream_input: true` per-stream window withholding/replenishment for full-duplex bidirectional streaming), `103 Early Hints` HEADERS frames prior to final status/DATA, trailing `HEADERS` frames with `END_STREAM` (`rack.trailers`, `rack.response_trailers`, `ResponseStream#write_trailers`), streaming response bodies, `SETTINGS` / `PING` / `RST_STREAM` / `GOAWAY` frame handling, and `Rack::Lint` compliance across `:ractor` and `:threaded` modes.
  - **Opt-in HTTP/3 over QUIC (`http3: true` / `--http3` / `ssl_bind(..., http3: true)`)**: RFC 9114 + RFC 9204 QPACK sans-I/O state machine (`crates/ferrox-core/src/h3.rs`) driven by `quinn-proto` + `rustls` TLS 1.3 (`ALPN: h3`) UDP shards (`ext/ferrox/src/h3_shard.rs`), automatically advertising `Alt-Svc: h3=":<port>"; ma=86400` on companion TLS HTTP/1.1 & HTTP/2 listeners while supporting concurrent multiplexed QUIC streams (`SERVER_PROTOCOL = "HTTP/3"`), `103 Early Hints`, request/response trailers, opt-in full-duplex `stream_input: true`, multi-cert SNI, mTLS (`SSL_CLIENT_VERIFY`), Pre-Rack Rust CORS, and JSON/CLF access logs.
- **Production Hardening, Zero-Downtime Operations & Observability**:
  - Zero-downtime phased restart (`server.phased_restart`, `SIGUSR2`, Control Plane `POST /phased-restart`) with double-buffered `mmap` shadow metrics slots, `preload_app false` (`--no-preload`) + `--directory` symlink resolution, bad-release protection, **master `exec` hot upgrades** (`server.hot_restart`, `POST /hot-restart`, `before_hot_restart`, `restart_command`) passing open listeners across `FD_CLOEXEC`, **`systemd` socket activation** (`LISTEN_FDS` / `LISTEN_PID`), and **`tmp/restart.txt` auto-reload** (`restart_file`, `tmp_restart`, `--restart-file`) for both single-process worker rolling reloads and multiprocess phased restarts.
  - **Hung-worker watchdog & RSS rotation**: `worker_timeout` (`--worker-timeout`) detects and replaces unresponsive child processes (`watchdog_kills`), while `max_worker_rss` (`--max-worker-rss`) gracefully rotates memory-bloated worker processes via zero-downtime replacement (`rss_rotations`), exposing per-worker `worker_rss_bytes` and `worker_last_heartbeat_age_ms` in `/stats` and Prometheus `/metrics`.
  - Elastic live worker and process scaling (`server.scale_workers`, `add_worker`/`remove_worker`, `server.scale_processes`, `add_process`/`remove_process`, `max_workers` / `max_processes` capacity bounds, `SIGTTIN` / `SIGTTOU`, and Control Plane `POST /scale?workers=N` / `POST /scale?processes=N`) with zero false crash respawns and monotonic `mmap` cluster metrics aggregation.
  - Ractor shareability static diagnostic tool (`Ferrox::Check.analyze`, `ferrox --check config.ru`) detecting closures capturing unshareable locals/`self`, nested `Mutex`/`Queue`/`IO`/stdlib `::Logger` objects, and the class-level `@ivar` trap non-destructively.
  - Lock-free async batching Rust logger (`Ferrox::Logger < ::Logger` & `Ferrox::Logger::Device`) that is `Ractor.shareable?`, `fork(2)`-safe, backpressure-bounded, and supports `logrotate` via `#reopen`.
  - Multiple simultaneous `bind` listeners (`bind` repeated in `config/ferrox.rb` or `-b` repeated on CLI across `tcp://` and `unix://`), bounded dispatch queue backpressure (`queue_depth` -> `503 Service Unavailable`), `max_connections` cap (`503`), Slowloris/idle/execution timeouts (`header_timeout` -> `408`, `keepalive_timeout` -> clean close, `request_timeout` -> `504`), safe `pidfile` management, and automatic `mode: :auto` fallback (`:ractor` -> `:threaded`).
  - Live atomic metrics via `Ferrox::Server#stats` and `SIGUSR1`, optional access logging (`log_requests`), zero-`optparse` `ferrox` CLI (`exe/ferrox`) with fast-path `config.ru` loader, custom `Ferrox::StringInput` (zero `stringio` boot cost), `autoload` optional modules, lazy `socket` loading, Rust `Condvar` ready notification (`wait_workers_ready`), `Ferrox::Configuration` DSL (`-C`/`config_file`), and `Rackup::Handler::Ferrox`.
- **Hardened HTTP/1.1 Parser & Rack 3 `Rack::Lint` Compliance**:
  - `Transfer-Encoding: chunked` decoding (extensions and trailers), request smuggling rejection (`Content-Length` + `Transfer-Encoding`, conflicting dual `Content-Length`), configurable header/body bounds (`400`, `413`, `431`), and RFC 9110 duplicate request header merging (`Cookie` joined with `"; "`, others with `", "`).
  - Passes `Rack::Lint` across both `:ractor` and `:threaded` modes (with and without Fiber Scheduler).

---

## Architecture

```
                  TCP / Unix / TLS (rustls ALPN) Listener (non-blocking)
                                      |
                             Accept Thread (mio)
                       [least-connections distribution]
                                      |
               +----------------------+----------------------+
               v                      v                      v
        mio I/O Shard 0        mio I/O Shard 1      ...  mio I/O Shard N
        - httparse + HTTP/2 (h2 / h2c) + chunked decoder + smuggling guards
        - Zero-Ruby CORS preflight (204) directly on socket
        - Local buffer pool + span-based ParsedRequest
               |
               v
      Dispatcher (Strict FIFO Request Queue + LIFO Idle Worker Stack)
               |
     +---------+---------+---------+
     v         v         v         v
  Ractor 0  Ractor 1  Ractor 2  Ractor W-1   (or Ruby Threads in :threaded mode)
  - Ferrox::Native::Worker (fused respond_and_take_one FFI + local buffer cache)
  - Optional per-Ractor Ferrox::Scheduler + reusable Fiber pool
  - Pinned frozen Ractor-shareable Rack 3 env keys/values
  - Rack 3 App + optional Ferrox::CacheStore (32-shard Rust RwLock)
```

---

## Benchmarks

Measured on Apple Silicon (12-core macOS), Ruby `4.0.10 +YJIT`, `wrk -t8 -c64 -d5s --latency`, 0 socket or HTTP errors.

### Synthetic Rack 3 + 50-Rule CORS Benchmarks (`bench/vs_kino.rb`)

| Server | `/plaintext` | `/10k` | `/cpu` (`fib 20`) | `/io` (`sleep 5ms`) | CORS Preflight (500 origins) | RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|
| **Ferrox `:ractor` (8)** | **123,839** (`p99 5.94ms`) | **123,306** (`p99 2.35ms`) | **56,253** (`p99 7.82ms`) | **10,772** (`p99 7.16ms`) | **135,128** (`p99 4.45ms`) | **15.4** |
| Kino 0.8 `:ractor` (8x1) | 110,850 (`p99 2.72ms`) | 91,848 (`p99 5.20ms`) | 43,965 (`p99 16.67ms`) | 1,345 (`p99 72.64ms`) | 100,309 (`p99 20.15ms`) | 76.1 |
| Kino 0.8 `:ractor+lanes` (8x1) | 124,233 (`p99 4.18ms`) | 114,479 (`p99 4.34ms`) | 3,040 (`p99 221.46ms`) | 965 (`p99 186.26ms`) | 110,462 (`p99 7.10ms`) | 83.7 |
| Puma 8.2 cluster (8x3) | 96,204 (`p99 14.85ms`) | 93,779 (`p99 2.64ms`) | 46,401 (`p99 3.40ms`) | 4,004 (`p99 18.90ms`) | 32,596 (`p99 75.57ms`) | 488.6 |

### Edge Rails `8.2.0.alpha` + SQLite ([`ferrox-examples/rails-hello`](https://github.com/momiji-rs/ferrox-examples/tree/main/rails-hello))

| Server | `GET /` | `/` p99 | `GET /posts` | `/posts` p99 | `GET /posts/cached` | `/cached` p99 | RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Ferrox `:ractor` (8, direct)** | **20,611** | **5.87ms** | **3,243** | 54.56ms | 3,002 | 54.35ms | 142.8 |
| **Ferrox `:ractor` (8, fiber)** | **20,075** | 6.19ms | **3,227** | **27.34ms** | **3,239** | 45.72ms | 146.0 |
| **Ferrox `:ractor` + `CacheStore`** | 14,750 | 28.19ms | 2,775 | 50.34ms | **17,296** | **18.65ms** | 136.5 |
| Kino 0.8 `:ractor` (8x1) | 15,956 | 7.91ms | 2,406 | 64.77ms | 2,833 | 37.51ms | 104.5 |
| **Ferrox `:threaded` (8)** | **10,714** | **7.00ms** | 4,647 | **21.49ms** | **4,752** | **17.21ms** | **107.0** |
| Kino 0.8 `:threaded` (8x5) | 10,294 | 10.32ms | 4,666 | 28.08ms | 4,437 | 29.10ms | 151.1 |
| Puma 8.2 cluster (8x5) | 36,427 | 5.45ms | 18,353 | 15.93ms | 17,686 | 14.36ms | 925.4 |

> Single-process Ractor throughput reflects Ruby 4.0's current VM barrier and ActiveRecord Ractor proxy behavior compared to 8 OS worker processes (`Puma`), while using ~6–8x less memory.

### Cold Startup Latency (`Process.spawn` -> First HTTP `200`, Median of 5 Runs)

Measured on Apple Silicon (macOS), Ruby `4.0.10`:

| Command / Server | `--disable-gems` | Default RubyGems | Net Overhead vs Bare Ruby |
|---|---:|---:|---:|
| Bare `ruby -e 1` (VM floor) | 10.1 ms | 37.8 ms | — |
| `ruby -Ilib -e 'require "ferrox"'` | 12.2 ms | 40.2 ms | +2.1 ms / +2.4 ms |
| **`Ferrox CLI :threaded` (1w)** | **13.1 ms** | **42.6 ms** | **+3.0 ms / +4.8 ms** |
| **`Ferrox CLI :ractor` (8w)** | **14.1 ms** | **43.3 ms** | **+4.0 ms / +5.5 ms** |

In Bundler and Rails comparisons:
- **Minimal Rack 3 (Bundler)**: Ferrox CLI `:ractor` (8w) **126.1 ms** vs Puma 8.2 single (`-t 3:3`) **164.3 ms** / cluster (`-w 8`) **183.5 ms**.
- **Edge Rails 8.2 ([`rails-hello`](https://github.com/momiji-rs/ferrox-examples/tree/main/rails-hello))**: Ferrox CLI `:threaded` (1w) **890.1 ms** (8w: **974.8 ms**) vs Puma 8.2 cluster (`--preload -w 8`) **1,031.4 ms** / Puma single **1,468.5 ms**.

---

## Requirements & Installation

- **Ruby `>= 4.0`** (recommended with `--yjit`)
- **Rack `>= 3.0`**
- **Precompiled native gems** (no Rust toolchain required): published for `x86_64-linux`, `aarch64-linux`, `x86_64-linux-musl` (Alpine), `aarch64-linux-musl`, `arm64-darwin`, and `x86_64-darwin`. Installing from the source fallback gem (`ruby` platform) requires the **Rust stable toolchain** (`cargo` / `rustc`).

Add `ferrox` to your `Gemfile`:

```ruby
gem "ferrox"
```

Or install directly:

```sh
gem install ferrox
```

When developing locally and running the comparison benchmarks in `bench/vs_kino.rb`, install the optional benchmark servers with:

```sh
bundle install --with benchmark
```

---

## Quick Start

### Minimal Ractor Rack 3 App with Pre-Rack CORS

```ruby
# frozen_string_literal: true

require "ferrox"

app = Ractor.shareable_proc do |env|
  case env["PATH_INFO"]
  when "/plaintext"
    [200, { "content-type" => "text/plain" }, ["Hello, World!"]]
  when "/api/items"
    [200, { "content-type" => "application/json", "vary" => "Accept-Encoding" }, ['{"ok":true}']]
  else
    [404, { "content-type" => "text/plain" }, ["Not Found"]]
  end
end

server = Ferrox::Server.new(
  app,
  host: "127.0.0.1",
  port: 9292,
  workers: 8,
  mode: :ractor,           # or :threaded for non-Ractor-shareable apps
  fiber_scheduler: true,   # per-Ractor Fiber::Scheduler concurrency
  cors: [
    {
      origins: ["https://app.example.com", "https://*.tenant.example.com"],
      paths: ["/api/*"],
      methods: %i[get post],
      headers: %w[Authorization Content-Type],
      expose: ["X-Request-Id"],
      max_age: 3600,
      credentials: true
    }
  ]
)

server.run
```

### CLI, Config DSL & Rackup Usage

```sh
# Start from config.ru using automatic Ractor fallback, 8 workers, and bounded limits
ferrox -b tcp://127.0.0.1:9292 -w 8 -m auto \
  --max-connections 1024 --queue-depth 1024 \
  --header-timeout 5 --keepalive-timeout 30 --request-timeout 30 \
  --pidfile tmp/pids/ferrox.pid config.ru

# Or load settings from a Ruby DSL config file (including Unix socket or TLS):
ferrox init --systemd --kamal   # generate config/ferrox.rb (+ optional systemd/Kamal files)
ferrox -C config/ferrox.rb config.ru

# Or run with Unix domain socket, multiple listeners (mixing plaintext & ssl://), PROXY protocol, native rustls TLS / mTLS, 103 Early Hints, or h2c:
ferrox -b "tcp://0.0.0.0:3000?proxy_protocol=v2" -b "ssl://0.0.0.0:3443?cert=cert.pem&key=key.pem" -b unix:///tmp/ferrox.sock config.ru
ferrox --tls-cert cert.pem --tls-key key.pem --tls-ca ca.pem --tls-verify-client required --access-log log/access.jsonl config.ru
ferrox --early-hints --worker-timeout 30 --max-worker-rss 512MB --restart-file tmp/restart.txt config.ru
curl --http2 -k https://127.0.0.1:9292/
curl --http2-prior-knowledge http://127.0.0.1:9292/

# Check Ractor shareability before deploying in :ractor mode:
ferrox --check config.ru

# Enable zero-downtime phased restart or master exec hot upgrade:
ferrox -n 4 -w 2 --no-preload --directory /srv/app/current --control-bind 127.0.0.1:9293 config.ru
kill -USR2 <master_pid>   # or curl -X POST http://127.0.0.1:9293/phased-restart
                           # or curl -X POST http://127.0.0.1:9293/hot-restart

# Or run via rackup / Rails 8 bin/rails server:
# Note: fiber_scheduler defaults to false in :threaded mode (true in :ractor).
# If you explicitly enable `--fiber-scheduler` / `fiber_scheduler true` with Rails,
# set `config.active_support.isolation_level = :fiber` so CurrentAttributes and
# ActiveRecord connections stay isolated per request.
bundle exec rackup -s ferrox -p 9292 config.ru
bin/rails generate ferrox:install   # via Ferrox::Railtie
bin/rails server -u ferrox
```

```ruby
# config/ferrox.rb
bind "tcp://127.0.0.1:9292"
# bind "tcp://0.0.0.0:3000?proxy_protocol=v2" # per-listener HAProxy PROXY protocol override
# bind "unix:///tmp/ferrox.sock"  # repeatable: listen on multiple TCP and Unix endpoints at once
# ssl_bind "0.0.0.0", 9443, cert: "config/cert.pem", key: "config/key.pem", sni: { "api.example.com" => { cert: "api.pem", key: "api.key" } }
# proxy_protocol :auto # global HAProxy PROXY protocol v1/v2 detection (off, :v1, :v2, :auto)
# tls cert: "config/cert.pem", key: "config/key.pem", ca: "config/ca.pem", verify_client: :required, sni: [...]
# access_log "log/access.jsonl", format: :json # native Rust non-blocking access logger (:json, :clf, :combined, :text; SIGHUP logrotate)
processes 1          # set > 1 (e.g. 8) with workers 1 + mode :threaded for hybrid multi-process clustering
# max_processes 16   # upper capacity bound for elastic process scaling (default: max(processes, 64))
# preload_app false  # reload disk code per worker child on phased_restart / SIGUSR2
# nakayoshi_fork true # run 4-pass GC compaction/sweep before fork to maximize CoW page sharing
# fork_worker 1000   # fork siblings from warmed worker 0 after N requests (0 = manual /refork or SIGURG only)
# directory "/srv/app/current"
workers 8
# max_workers 64     # upper capacity bound for single-process elastic worker scaling (default: max(workers, 64))
mode :auto
# early_hints true
# tmp_restart "tmp/restart.txt"  # or `plugin :tmp_restart`
# plugin :solid_queue if ENV["SOLID_QUEUE_IN_FERROX"] || ENV["SOLID_QUEUE_IN_PUMA"]
# supervise :jobs, command: "bundle exec rake solid_queue:start", respawn: true
max_connections 1024
queue_depth 1024
header_timeout 5.0
tls_handshake_timeout 5.0
body_timeout 15.0
keepalive_timeout 30.0
request_timeout 30.0
shutdown_timeout 30.0
# max_body_size "50MB"   # unlimited (nil) by default; spills >112 KiB to unlinked tempfile
# worker_timeout 30.0
# max_worker_rss "512MB"
pidfile "tmp/pids/ferrox.pid"
state_path "tmp/pids/ferrox.state"
control_bind "127.0.0.1:9293"   # or "unix:///tmp/ferrox-ctl.sock"; serves /live /ready /stats /metrics & POST /stop /halt /phased-restart /refork /hot-restart /scale
control_token ENV["FERROX_CONTROL_TOKEN"]
log_requests false
# Error reporting & full lifecycle hooks (repeatable; multiple registrations chain in order)
# lowlevel_error_handler ->(err, env, status) { [500, { "content-type" => "application/json" }, ['{"error":"internal"}']] }
# on_error ->(err, env) { ErrorTracker.capture(err, env) }
# after_boot { |server| }
# after_worker_boot { |worker_id| }
# before_worker_shutdown { |worker_id| }
# after_request_complete { |env, status| }
# out_of_band { |_worker_id| GC.start(full_mark: false, immediate_sweep: true) } # runs after request drain before sleep
# before_shutdown { |server| }
# after_stopped { |server| }
# on_worker_exit { |worker_idx, cause| }
# before_fork { ActiveRecord::Base.connection_handler.clear_all_connections!(:all) }
# after_fork { |_worker_idx| }
# before_refork { |*_args| }
# after_refork { |_worker_idx| }
# before_phased_restart { |server| }
# after_phased_restart { |server| }
# before_hot_restart { |server| }
# restart_command ["bundle", "exec", "ferrox", "-C", "config/ferrox.rb", "config.ru"]
```

```ruby
# Rack 3 streaming / SSE body inside Ferrox:
app = Ractor.shareable_proc do |_env|
  stream_body = proc do |stream|
    stream.write("data: hello\n\n")
    stream.write("data: world\n\n")
  ensure
    stream.close
  end
  [200, { "content-type" => "text/event-stream" }, stream_body]
end

# Optional native Rust RFC 6455 WebSocket upgrade (rack.upgrade? == :websocket):
ws_app = Ractor.shareable_proc do |env|
  if env["rack.upgrade?"] == :websocket
    env["rack.upgrade"] = Ractor.shareable_proc do |ws|
      while (msg = ws.read)
        ws.write("echo:#{msg}")
      end
    end
    [200, {}, []]
  else
    [426, { "content-type" => "text/plain" }, ["WebSocket required"]]
  end
end
```

Send `SIGUSR1` to inspect live metrics (`total`, `rejected`, `timed_out`, `in_flight`, `queue`, `conns`, `respawns`), `SIGUSR2` to trigger a rolling **zero-downtime phased restart** (`processes > 1`), `SIGURG` to trigger a **zero-downtime `fork_worker` sibling refork** (`fork_worker` mode), `SIGTTIN` / `SIGTTOU` to dynamically scale worker threads/Ractors (single-process) or child processes (cluster) up or down by 1, inspect `server.stats` in Ruby, or enable the non-blocking `mio`-multiplexed native Rust **Control Plane** (`control_bind` / `--control-bind` and optional Bearer `control_token` / `--control-token`):
- **`/live`** & **`/ready`**: unauthenticated liveness and readiness probes (`503 {"status":"draining"}` immediately upon graceful shutdown, independent of the Ruby GVL or stalled control clients).
- **`/stats`**: JSON server & per-worker/per-child saturation snapshot (`worker_status`, `children`, `rss_bytes`, `responses_aborted`, `respawns`, `phased_restarts`, `reforks`, `queue_wait_count`, `max_worker_busy_ms`). Multi-process clusters aggregate live metrics across double-buffered `mmap` shadow slots for strictly monotonic totals without double-counting during phased restarts or reforks.
- **`/metrics`**: Full Prometheus exposition (`# HELP` / `# TYPE`) including `ferrox_request_queue_seconds` latency histogram, `ferrox_process_resident_memory_bytes`, `ferrox_phased_restarts_total`, `ferrox_reforks_total`, `ferrox_worker_*`, and `ferrox_child_*` cluster metrics.
- **`POST /phased-restart`**: Authenticated (`control_token` Bearer) trigger for zero-downtime rolling worker replacement (`202 Accepted {"status":"restarting"}`, `400` in single-process mode).
- **`POST /refork`**: Authenticated (`control_token` Bearer) trigger for zero-downtime `fork_worker` refork from warmed Worker 0 (`202 Accepted {"status":"reforking"}`, `ferroxctl refork`, `SIGURG`, `Server#refork`, with `nakayoshi_fork` CoW GC compaction and `before_refork`/`after_refork` hooks).
- **`POST /hot-restart`**, **`POST /stop`**, **`POST /halt`**: Authenticated triggers for zero-downtime master `exec` hot upgrades, graceful shutdown, and immediate halt (`Server#halt` / `SIGQUIT`).
- **`POST /scale?workers=N`** / **`POST /scale?processes=N`**: Authenticated (`control_token` Bearer) live elastic scaling endpoint (`202 Accepted {"status":"scaling",...}`, validating `1..max_workers` in single-process mode or `1..max_processes` in multiprocess mode).
- **`ferroxctl` / `ferrox ctl` CLI & `state_path`**: Set `--state` (`-S`) / `state_path "tmp/pids/ferrox.state"` to write a `0600` JSON state file (including resolved ephemeral control port, token, binds, and PID), then control any server directly via `ferroxctl status`, `stats`, `metrics`, `phased-restart`, `refork`, `hot-restart`, `scale workers N`, `add-worker`, `remove-worker`, `stop`, or `halt` (with automatic `config/ferrox.rb` / `tmp/pids/ferrox.state` discovery and PID signal fallbacks).

```ruby
# Ractor-shareable async batching logger (logrotate-ready via #reopen):
config.logger = Ferrox::Logger.new("log/production.log", level: ::Logger::INFO, shareable: true)
config.logger.reopen # reopens underlying file descriptor after logrotate
```

Failed workers and crashed child processes automatically trigger `on_worker_exit` and respawn with exponential crash backoff (`0.1s`–`5.0s`), aborting abandoned in-flight responses cleanly.

### Showcase Examples & Edge Rails `Ferrox::CacheStore`

Production examples and reproducible benchmarks live in the companion repository [**`momiji-rs/ferrox-examples`**](https://github.com/momiji-rs/ferrox-examples) (including `ai-sse-gateway`, `rails-saas-catalog`, `mixed-ssr-bff`, `realtime-hub`, and [`rails-hello`](https://github.com/momiji-rs/ferrox-examples/tree/main/rails-hello)):

```ruby
config.cache_store = Ferrox::CacheStore.new(max_entries: 10_000)
```

Run any example from `ferrox-examples`:

```sh
git clone https://github.com/momiji-rs/ferrox-examples.git
cd ferrox-examples/rails-hello
bundle install
bundle exec ruby --yjit run_ferrox.rb ractor 9299 8 fiber
# Or run the full Ferrox vs Kino vs Puma comparison:
bundle exec ruby --yjit bench.rb
```

---

## Testing & Coverage

Ferrox splits pure Rust core logic into `crates/ferrox-core` (zero Ruby/Magnus dependency) so unit, integration, `proptest` fuzzing, `clippy`, and `llvm-cov` checks run standalone alongside full Ruby E2E and `Rack::Lint` tests.

```sh
# Rust formatting, strict lint, tests, and LLVM coverage
cargo fmt --all -- --check
cargo clippy -p ferrox-core --all-targets -- -D warnings
cargo clippy -p ferrox --lib -- -D warnings
cargo nextest run -p ferrox-core
cargo llvm-cov nextest -p ferrox-core --summary-only

# Build native Ruby extension (release) & run full Ruby + Rack::Lint suite with coverage
RB_SYS_CARGO_PROFILE=release bundle exec rake compile
COVERAGE=1 bundle exec ruby --yjit -Ilib:test -rtest_helper -e 'Dir["test/*_test.rb"].sort.each { |f| require File.expand_path(f) }'

# Run mixed-protocol chaos & soak test harness (H1, h2c, TLS h2, SSE, WS, uploads, PROXY v2, phased_restart/refork/scale)
DURATION=60 bundle exec rake soak
bundle exec ruby --yjit script/soak.rb --duration 3600 --tls --fork-worker --json-out tmp/soak-report.json
```

Verified counts:
- **Rust (`ferrox-core` + `ext/ferrox`)**: **129 tests** across 19 suites (`cargo test`) + zero-warning `cargo clippy --all-targets -- -D warnings`.
- **Ruby (`lib/ferrox`)**: **300 runs, 6,046+ assertions** covering `Rack::Lint`, opt-in HTTP/3 over QUIC (`http3: true` / `--http3` / `ssl_bind(..., http3: true)` with `quinn-proto`, RFC 9114 + RFC 9204 QPACK, `Alt-Svc`, full-duplex `stream_input: true`, `103 Early Hints`, trailers, SNI, mTLS, Pre-Rack CORS, and access logs), opt-in full-duplex streaming `rack.input` (`stream_input: true` / `--stream-input` / `Ferrox::StreamInput` with HTTP/1.1 high/low-water pause/resume, HTTP/2 per-stream `WINDOW_UPDATE` withholding/replenishment, Fiber Scheduler wakeup pipe, and `StreamInput#trailers`), HTTP/2 `h2` & `h2c` ALPN, RFC 9110/9113 HTTP/1.1 & HTTP/2 request/response trailers (`rack.trailers`, `rack.response_trailers`, `body.trailers`, `ResponseStream#write_trailers`), per-listener `ssl_bind` & multi-certificate SNI (`sni:`), native Rust async structured access logger (`access_log` `:json`/`:clf`/`:combined`/`:text` + `reopen_logs`/`SIGHUP`), lightweight plugin system & sidecar process supervisor (`plugin :solid_queue`, `plugin :tmp_restart`, custom `Ferrox::Plugin.create`, `supervise` with crash-backoff respawn and clean `SIGTERM` teardown), native Rust HAProxy `proxy_protocol` v1/v2/auto (H1, h2c, TLS, ALPN `h2`, per-listener overrides), `100 Continue` & `103 Early Hints` (`rack.early_hints`), streaming chunked responses with HTTP/1.1 & HTTP/2 backpressure, configurable `max_body_size` with 112 KiB tempfile spill (`Ferrox::FileInput`) and lingering `413` close, zero-copy `to_path` `sendfile`, native Rust RFC 6455 WebSocket (`rack.upgrade`), full/partial `rack.hijack`, per-Ractor GC / `RUBY_TYPED_THREAD_SAFE_FREE` audit (`gc_audit_info` + `GC.compact`), idle `out_of_band` GC hook (`GC.start` after request drain), `nakayoshi_fork` CoW GC compaction and zero-downtime `fork_worker` refork (`POST /refork`, `ferroxctl refork`, `SIGURG`, `before_refork`/`after_refork`), elastic scaling (`scale_workers`, `scale_processes`, `SIGTTIN`/`SIGTTOU`, `POST /scale`), Unix domain sockets, multiple simultaneous `bind` listeners, native `rustls` TLS & mutual TLS (`tls_ca`, `tls_verify_client`, `SSL_CLIENT_VERIFY`), independent `tls_handshake_timeout` (silent close), HTTP/1.1 & multiplexed HTTP/2 per-stream timeouts (`header_timeout`, activity-based `body_timeout`, `request_timeout`, `shutdown_timeout`), RFC 9110 `HEAD` / status reason phrases & CGI security (`REMOTE_ADDR`, underscore header filtering), hung-worker watchdog (`worker_timeout`), RSS worker rotation (`max_worker_rss`), `systemd` socket activation (`LISTEN_FDS` / `LISTEN_PID`), master `exec` hot upgrades (`hot_restart` / `POST /hot-restart`), `tmp/restart.txt` automatic reload (`restart_file` / `tmp_restart`), zero-downtime `phased_restart` (`SIGUSR2`, `POST /phased-restart`, `--no-preload`, `--directory`), non-destructive Ractor diagnostic (`Ferrox::Check` & `ferrox --check`), async batching Ractor-safe `Ferrox::Logger`, non-blocking native control plane (`/live`, `/ready`, `/stats`, `/metrics`, `POST /stop`, `POST /halt`), `ferroxctl` / `ferrox ctl` & `state_path`, shadow-slot `mmap` cluster aggregation, crash-backoff respawn, `lowlevel_error_handler`, post-response `on_error` & composable lifecycle hooks, hybrid multi-process clustering, `ferrox init` / `Ferrox::Railtie` / CLI / Configuration / Rackup ergonomics, mixed-protocol soak/chaos harness (`script/soak.rb` / `rake soak`), HTTP smuggling defense, Fiber Scheduler, CacheStore, graceful shutdown, and native gem packaging.

---

## Project Status

> Ferrox (`0.7.0`) includes full Rack 3 HTTP/1.1 & HTTP/2 (`h2` + `h2c` ALPN), opt-in HTTP/3 over QUIC (`http3: true` / `--http3` / `ssl_bind(..., http3: true)` with RFC 9114 + RFC 9204 QPACK and `Alt-Svc`), opt-in full-duplex streaming `rack.input` (`stream_input: true` with HTTP/1.1 backpressure & HTTP/2 per-stream `WINDOW_UPDATE` flow control), RFC 9110 / 9112 / 9113 HTTP/1.1 & HTTP/2 request/response trailers (`rack.trailers`, `rack.response_trailers`, `ResponseStream#write_trailers`), per-listener `ssl_bind` (`ssl://`) & exact/wildcard multi-certificate SNI (`sni:`), native Rust async structured `access_log` (`:json`/`:clf`/`:combined`/`:text` + `reopen_logs`/`SIGHUP`), lightweight plugin system (`Ferrox::Plugin`, `:solid_queue`, `:tmp_restart`) & sidecar process supervisor (`supervise`), native Rust HAProxy PROXY Protocol v1/v2 (`proxy_protocol` across H1, h2c, TLS, ALPN `h2`), `100 Continue` & `103 Early Hints` (`rack.early_hints`), streaming responses with HTTP/1.1 & HTTP/2 backpressure, configurable `max_body_size` with unlinked tempfile spill, zero-copy `sendfile(2)`, optional native Rust RFC 6455 WebSocket (`rack.upgrade`), full/partial `rack.hijack`, native `rustls` TLS & mTLS (`tls_ca` / `tls_verify_client`), independent `tls_handshake_timeout` & H2 per-stream deadlines, Unix domain sockets, multiple simultaneous `bind` listeners, non-blocking native Control Plane (`/live`, `/ready`, `/stats`, Prometheus `/metrics`, `POST /phased-restart`, `POST /refork`, `POST /hot-restart`, `POST /scale`, `POST /stop`, `POST /halt`), `ferroxctl` / `state_path`, `out_of_band` idle GC, `nakayoshi_fork` & zero-downtime `fork_worker` refork, hung-worker watchdog (`worker_timeout`) & `max_worker_rss` rotation, `systemd` socket activation (`LISTEN_FDS`), master `exec` hot upgrades, `tmp/restart.txt` auto-reload (`restart_file` / `tmp_restart`), zero-downtime phased restarts & elastic worker/process scaling, Ractor shareability checker (`--check`), async Ractor/fork-safe `Ferrox::Logger`, Ruby 4.1+ `RUBY_TYPED_THREAD_SAFE_FREE` GC audit, near-VM-floor cold startup (`~43 ms` default / `~13–14 ms` `--disable-gems`), `ferrox init` / `Ferrox::Railtie` / `rails g ferrox:install`, mixed-protocol soak harness (`rake soak`), CI across Linux & macOS, and precompiled native gem packaging (`release.yml`) across 6 Linux (glibc/musl) and macOS architectures.

---

## License

Released under the [MIT License](LICENSE.txt).
