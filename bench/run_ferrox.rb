# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "ferrox"
require_relative "bench_app"

port = Integer(ARGV[0] || "9299")
workers = Integer(ARGV[1] || "8")

server = Ferrox::Server.new(
  BENCH_APP,
  host: "127.0.0.1",
  port: port,
  workers: workers,
  mode: :ractor,
  cors: LARGE_CORS_RULES
)
server.run
