# frozen_string_literal: true

require_relative "app"
require "ferrox"

HelloApp.ractorize!
require "i18n/ractorize"

port = Integer(ENV.fetch("PORT", "9292"))
workers = Integer(ENV.fetch("WORKERS", "8"))
mode = ENV.fetch("MODE", "ractor").to_sym

server = Ferrox::Server.new(
  HelloApp.instance,
  host: "127.0.0.1",
  port: port,
  workers: workers,
  mode: mode
)
puts "Ferrox serving Rails #{Rails.version} (#{mode}, workers=#{workers}) on http://127.0.0.1:#{port}"
server.run
