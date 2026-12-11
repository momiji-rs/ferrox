# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
