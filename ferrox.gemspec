# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "ferrox"
  spec.version = "0.5.0"
  spec.authors = ["Lawrence Lin"]
  spec.email = ["deduce@gmail.com"]
  spec.homepage = "https://github.com/momiji-rs/ferrox"
  spec.summary = "Thread-per-core Ractor-native Rack 3 server backed by Rust mio and a per-Ractor Fiber Scheduler"
  spec.description = "Ferrox is a Ruby 4.0+ Ractor-native Rack 3 HTTP/1.1 & HTTP/2 (h2/h2c ALPN) web server powered by Rust (mio + httparse + fluke-hpack + rustls + mimalloc), featuring a built-in per-Ractor Fiber Scheduler, incremental chunked response streaming, zero-copy sendfile, full/partial rack.hijack & WebSockets, Unix domain sockets, native TLS termination, bounded queue/timeout hardening, CLI/Configuration DSL, Rackup handler, and a zero-Ruby pre-Rack CORS engine."
  spec.license = "MIT"
  spec.required_ruby_version = ">= 4.0"

  spec.metadata = {
    "source_code_uri" => spec.homepage,
    "bug_tracker_uri" => "#{spec.homepage}/issues",
    "changelog_uri" => "#{spec.homepage}/blob/main/CHANGELOG.md",
    "rubygems_mfa_required" => "true"
  }

  spec.files = Dir[
    "lib/**/*.rb",
    "exe/*",
    "crates/**/*.{rs,toml}",
    "ext/**/*.{rs,rb,toml}",
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "CHANGELOG.md",
    "LICENSE.txt"
  ]
  spec.bindir = "exe"
  spec.executables = ["ferrox", "ferroxctl"]
  spec.require_paths = ["lib"]
  spec.extensions = ["ext/ferrox/extconf.rb"]

  spec.add_dependency "logger", ">= 1.6"
  spec.add_dependency "rack", ">= 3.0"
  spec.add_dependency "rb_sys", "~> 0.9"
end
