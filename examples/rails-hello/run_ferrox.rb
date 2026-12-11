# frozen_string_literal: true

require_relative "app"
require "ferrox"

mode = (ARGV[0] || "ractor").to_sym
port = Integer(ARGV[1] || "9299")
workers = Integer(ARGV[2] || "8")
sched_arg = ARGV[3] || "fiber"
fiber_scheduler = sched_arg != "direct"

if mode == :ractor
  HelloApp.ractorize!
  require "i18n/ractorize"
  app = HelloApp.instance
else
  app = HelloApp
end

server = Ferrox::Server.new(
  app,
  host: "127.0.0.1",
  port: port,
  workers: workers,
  mode: mode,
  fiber_scheduler: fiber_scheduler
)
server.run
