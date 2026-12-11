# frozen_string_literal: true

lib_dir = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)

if ENV["COVERAGE"] == "1"
  require "coverage"
  Coverage.start(lines: true)
end

require "minitest/autorun"
require "ferrox"
require "rack"
require "net/http"
require "socket"
require "stringio"

if ENV["COVERAGE"] == "1"
  Minitest.after_run do
    if defined?(Coverage) && Coverage.respond_to?(:running?) && Coverage.running?
      result = begin
        Coverage.result
      rescue StandardError => e
        warn "Coverage.result unavailable: #{e.class}: #{e.message}"
        nil
      end

      if result.is_a?(Hash)
        root_dir = File.expand_path("..", __dir__)
        lib_prefix = File.join(root_dir, "lib", "ferrox")
        lib_entry = File.join(root_dir, "lib", "ferrox.rb")

        puts "\n=== Line Coverage (lib/ferrox/) ==="
        result.keys.sort.each do |path|
          next unless path.start_with?("#{lib_prefix}/") || path == lib_entry

          data = result[path]
          lines = data.is_a?(Hash) ? data[:lines] : data
          next unless lines.is_a?(Array)

          relevant = lines.count { |count| !count.nil? }
          covered = lines.count { |count| count && count > 0 }
          pct = relevant.zero? ? 100.0 : (covered * 100.0 / relevant)
          rel_path = path.sub("#{root_dir}/", "")
          puts format("  %-32s %4d / %4d (%5.1f%%)", rel_path, covered, relevant, pct)
        end
      end
    end
  end
end
