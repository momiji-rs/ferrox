# frozen_string_literal: true

require "rack/cors"
require_relative "bench_app"

use Rack::Cors do
  50.times do |i|
    exact = Array.new(5) { |j| "https://exact-#{i}-#{j}.example.com" }
    wildcards = Array.new(5) { |j| /\Ahttps:\/\/(?:[^.]+\.)+tenant-#{i}-#{j}\.example\.com\z/ }
    allow do
      origins(*(exact + wildcards))
      resource "/tenants/t#{i}/*", headers: SMALL_HEADERS, methods: SMALL_METHODS, max_age: 7200
    end
  end
end

run BENCH_APP
