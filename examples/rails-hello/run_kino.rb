# frozen_string_literal: true

require_relative "app"
require "kino"

variant = ARGV[0] || "ractor"
port = Integer(ARGV[1] || "9299")
workers = Integer(ARGV[2] || "8")

case variant
when "ractor", "ractor-lanes"
  HelloApp.ractorize!
  require "i18n/ractorize"
  app = HelloApp.instance
  mode = :ractor
  threads = 1
  lanes = variant == "ractor-lanes"
when "threaded"
  app = HelloApp
  mode = :threaded
  threads = 5
  lanes = false
else
  abort("Unknown variant: #{variant}")
end

server = Kino::Server.new(
  app,
  bind: "127.0.0.1",
  port: port,
  workers: workers,
  threads: threads,
  mode: mode,
  lanes: lanes,
  log_requests: false
)
server.run
