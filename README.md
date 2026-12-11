# Ferrox

Ractor-native Rack 3 HTTP/1.1 & HTTP/2 server for Ruby 4.0+ backed by Rust (`mio` + `httparse` + `mimalloc`), featuring a built-in per-Ractor Fiber Scheduler, zero-Ruby pre-Rack CORS engine, and native Ractor-shareable in-memory cache.

[![RubyGems Version](https://img.shields.io/gem/v/ferrox?logo=rubygems&color=e9573f)](https://rubygems.org/gems/ferrox)
[![RubyGems Downloads](https://img.shields.io/gem/dt/ferrox?logo=rubygems&color=blue)](https://rubygems.org/gems/ferrox)
[![CI](https://github.com/momiji-rs/ferrox/actions/workflows/ci.yml/badge.svg)](https://github.com/momiji-rs/ferrox/actions/workflows/ci.yml)
[![Ruby](https://img.shields.io/badge/ruby-%3E%3D%204.0-CC342D?logo=ruby&logoColor=white)](https://www.ruby-lang.org/)
[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Rack 3](https://img.shields.io/badge/rack-3.0%2B%20Lint%20passing-brightgreen)](test/rack_lint_test.rb)
[![Rust Coverage](https://img.shields.io/badge/rust%20cov-90.1%25-brightgreen)](#testing--coverage)
[![Ruby Coverage](https://img.shields.io/badge/ruby%20cov-93.4%25-brightgreen)](#testing--coverage)
[![License: MIT](https://img.shields.io/github/license/momiji-rs/ferrox?color=blue)](LICENSE.txt)

---

## Key Features

- **Single-process Ractor parallelism (`:ractor` & `:threaded`)**: True multi-core Ruby parallelism across worker Ractors in one process with a fraction of multi-process cluster RSS memory, plus a `:threaded` mode (with 1 ms GVL fairness yielding) for legacy non-Ractor-safe Rack/Rails apps.
- **High-throughput Rust I/O & Dispatch Architecture**:
  - Dedicated `mio` (`kqueue` / `epoll`) I/O shards handle non-blocking reads/writes and HTTP/1.1 + HTTP/2 framing.
  - Strict FIFO global request queue + LIFO idle-worker wakeup stack to keep L1/L2 caches warm while preventing tail-latency starvation.
  - Lock-free shard-local and worker-local buffer recycling, unboxed inline header storage (`<= 16` headers), and fused `respond_and_take_one` FFI crossing.
- **Built-in Per-Ractor `Fiber::Scheduler`**: Cooperative Fiber concurrency inside each worker Ractor (`io_wait`, `kernel_sleep`, `block` / `unblock`, `fiber`) backed by a reusable Fiber pool and microsecond-precision wakeups.
- **Zero-Ruby Fetch-Spec Pre-Rack CORS Engine**: Handles CORS preflight (`OPTIONS`) directly inside the Rust I/O shard without entering Ruby or allocating Ruby objects. Uses exact `HashSet` + scheme-scoped reversed-label subdomain trie + segment-safe path matchers (zero regex, zero ReDoS), Private Network Access (PNA), and case-insensitive `Vary` header merging.
- **Native 32-Shard Ractor-Shareable Cache**: `Ferrox::Cache` and `Ferrox::CacheStore` (a drop-in `Rails.cache` backend supporting versioning and TTLs) backed by a 32-shard `parking_lot::RwLock` Rust store.
- **Streaming Responses, Zero-Copy `sendfile`, Unix Sockets & Native TLS (`rustls`)**:
  - True incremental Rack 3 response streaming (`#each` enumerables and callable `#call(stream)` SSE bodies) with HTTP/1.1 `Transfer-Encoding: chunked` framing, client disconnect detection (`IOError`), and explicit `Content-Length` passthrough, keeping the `Array` hot path zero-overhead.
  - Zero-copy kernel `sendfile(2)` file serving for `body.to_path` (`Rack::Files`) on macOS & Linux TCP sockets, with non-blocking chunked fallback over TLS and Unix domain sockets.
  - Full & partial `rack.hijack` (`101 Switching Protocols` / WebSockets via `TCPSocket.for_fd` / `UNIXSocket.for_fd` with pipelined leftover preservation, plus `rack.hijack` response header streaming across TCP, UDS, and TLS).
  - Built-in non-blocking TLS termination backed by Rust `rustls` (`ring` crypto provider, PEM cert/key loading, ALPN `["h2", "http/1.1"]` negotiation, `rack.url_scheme = "https"`) and Unix domain sockets (`unix:///path`, `--unix`).
- **HTTP/2 (`h2` + `h2c`) Multiplexed Framing**:
  - RFC 9113 sans-I/O HTTP/2 state machine (`crates/ferrox-core/src/h2.rs`) with `fluke-hpack` HPACK header compression, supporting both `h2` (TLS ALPN) and `h2c` (cleartext prior knowledge).
  - Concurrent multiplexed request streams per connection (`SERVER_PROTOCOL = "HTTP/2"`), per-stream & connection `WINDOW_UPDATE` flow control, streaming response bodies, `SETTINGS` / `PING` / `RST_STREAM` / `GOAWAY` frame handling, and `Rack::Lint` compliance across `:ractor` and `:threaded` modes.
- **Production Hardening, CLI & Observability**:
  - Bounded dispatch queue backpressure (`queue_depth` -> `503 Service Unavailable`), `max_connections` cap (`503`), Slowloris/idle/execution timeouts (`header_timeout` -> `408`, `keepalive_timeout` -> clean close, `request_timeout` -> `504`), safe `pidfile` management, and automatic `mode: :auto` fallback (`:ractor` -> `:threaded`).
  - Live atomic metrics via `Ferrox::Server#stats` and `SIGUSR1`, optional access logging (`log_requests`), `ferrox` CLI (`exe/ferrox`), `Ferrox::Configuration` DSL (`-C`/`config_file`), and `Rackup::Handler::Ferrox`.
- **Hardened HTTP/1.1 Parser & Rack 3 `Rack::Lint` Compliance**:
  - `Transfer-Encoding: chunked` decoding (extensions and trailers), request smuggling rejection (`Content-Length` + `Transfer-Encoding`, conflicting dual `Content-Length`), configurable header/body bounds (`400`, `413`, `431`), and RFC 9110 duplicate request header merging (`Cookie` joined with `"; "`, others with `", "`).
  - Passes `Rack::Lint` across both `:ractor` and `:threaded` modes (with and without Fiber Scheduler).

---

## Architecture

```
                         TCP Listener (non-blocking)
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

### Edge Rails `8.2.0.alpha` + SQLite (`examples/rails-hello/bench.rb`)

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
ferrox -C config/ferrox.rb config.ru

# Or run with Unix domain socket or native rustls TLS:
ferrox -b unix:///tmp/ferrox.sock config.ru
ferrox --tls-cert cert.pem --tls-key key.pem config.ru

# Or run via rackup:
bundle exec rackup -s ferrox -p 9292 config.ru
```

```ruby
# config/ferrox.rb
bind "tcp://127.0.0.1:9292"
# bind "unix:///tmp/ferrox.sock"
# tls cert: "config/cert.pem", key: "config/key.pem"
workers 8
mode :auto
max_connections 1024
queue_depth 1024
header_timeout 5.0
keepalive_timeout 30.0
request_timeout 30.0
pidfile "tmp/pids/ferrox.pid"
log_requests false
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
```

Send `SIGUSR1` to inspect live metrics (`total`, `rejected`, `timed_out`, `in_flight`, `queue`, `conns`), or inspect `server.stats` in Ruby.

### Rails 8.2 Ractor App & `Ferrox::CacheStore`

Ferrox ships an edge Rails 8.2 Ractor example in [`examples/rails-hello`](examples/rails-hello):

```ruby
config.cache_store = Ferrox::CacheStore.new(max_entries: 10_000)
```

Run the Rails example or benchmark:

```sh
cd examples/rails-hello
bundle install
bundle exec ruby --yjit run_ferrox.rb ractor 9299 8 fiber
# Or run the full Ferrox vs Kino vs Puma comparison:
bundle exec ruby bench.rb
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
```

Verified baseline coverage:
- **`ferrox-core` (Rust)**: **90.07% line coverage** (1,760 / 1,954), **96.77% function coverage** (120 / 124), **90.50% region coverage** across 67 tests (including `proptest` property tests).
- **`lib/ferrox` (Ruby)**: **93.4% line coverage** (832 / 891) across 105 test runs and 1,992 assertions (`Rack::Lint`, HTTP/2 `h2` & `h2c` ALPN, streaming chunked responses, zero-copy `to_path` `sendfile`, full/partial `rack.hijack` & WebSockets, Unix domain sockets, native `rustls` TLS, production hardening/timeouts, CLI/Configuration/Rackup, raw TCP pipelining, HTTP smuggling defense, Fiber Scheduler, CacheStore, graceful shutdown, and native gem packaging).

---

## Project Status & Roadmap

> Ferrox (`0.1.0` + `main` HTTP/2 & native packaging) includes full Rack 3 HTTP/1.1 & HTTP/2 (`h2` + `h2c` + ALPN), streaming responses, zero-copy `sendfile`, full/partial `rack.hijack` & WebSockets, native `rustls` TLS, Unix domain sockets, bounded queue/timeout hardening, CLI/Rackup integration, CI across Linux & macOS, and precompiled native gem packaging (`release.yml`) across 6 Linux (glibc/musl) and macOS architectures.

---

## License

Released under the [MIT License](LICENSE.txt).
