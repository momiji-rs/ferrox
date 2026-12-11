# frozen_string_literal: true

require "kino"
require_relative "bench_app"

variant = ARGV[0] || "ractor"
port = Integer(ARGV[1] || "9299")
workers = Integer(ARGV[2] || "8")

app = RactorSafeCors.new(BENCH_APP, LARGE_CORS_RULES)

lanes = variant == "ractor-lanes"

server = Kino::Server.new(
  app,
  bind: "127.0.0.1",
  port: port,
  workers: workers,
  threads: 1,
  mode: :ractor,
  lanes: lanes,
  log_requests: false
)
server.run
