# frozen_string_literal: true

require "net/http"
require "rbconfig"
require "socket"
require "timeout"

RUBY_BIN = ENV.fetch("RUBY_BIN", RbConfig.ruby)
BUNDLE_BIN = ENV.fetch("BUNDLE_BIN") do
  candidate = File.join(File.dirname(RUBY_BIN), "bundle")
  File.exist?(candidate) ? candidate : "bundle"
end
PORT = 9299
WORKERS = 8
DIR = __dir__

COMMON_ENV = {
  "RAILS_ENV" => "production",
  "RACK_ENV" => "production",
  "RAILS_QUIET" => "1"
}.freeze

SERVERS = [
  {
    name: "Ferrox :ractor (8, direct)",
    env: COMMON_ENV,
    cmd: [BUNDLE_BIN, "exec", RUBY_BIN, "--yjit", File.join(DIR, "run_ferrox.rb"), "ractor", PORT.to_s, WORKERS.to_s, "direct"]
  },
  {
    name: "Ferrox :ractor (8, fiber)",
    env: COMMON_ENV,
    cmd: [BUNDLE_BIN, "exec", RUBY_BIN, "--yjit", File.join(DIR, "run_ferrox.rb"), "ractor", PORT.to_s, WORKERS.to_s, "fiber"]
  },
  {
    name: "Ferrox :ractor + CacheStore",
    env: COMMON_ENV.merge("FERROX_CACHE" => "1"),
    cmd: [BUNDLE_BIN, "exec", RUBY_BIN, "--yjit", File.join(DIR, "run_ferrox.rb"), "ractor", PORT.to_s, WORKERS.to_s, "direct"]
  },
  {
    name: "Kino 0.8 :ractor (8x1)",
    env: COMMON_ENV,
    cmd: [BUNDLE_BIN, "exec", RUBY_BIN, "--yjit", File.join(DIR, "run_kino.rb"), "ractor", PORT.to_s, WORKERS.to_s]
  },
  {
    name: "Ferrox :threaded (8)",
    env: COMMON_ENV.merge("RAILS_RACTOR" => "0"),
    cmd: [BUNDLE_BIN, "exec", RUBY_BIN, "--yjit", File.join(DIR, "run_ferrox.rb"), "threaded", PORT.to_s, WORKERS.to_s, "direct"]
  },
  {
    name: "Kino 0.8 :threaded (8x5)",
    env: COMMON_ENV.merge("RAILS_RACTOR" => "0"),
    cmd: [BUNDLE_BIN, "exec", RUBY_BIN, "--yjit", File.join(DIR, "run_kino.rb"), "threaded", PORT.to_s, WORKERS.to_s]
  },
  {
    name: "Puma 8.2 cluster (8x5)",
    env: COMMON_ENV.merge("RAILS_RACTOR" => "0", "RUBYOPT" => "--yjit"),
    cmd: [BUNDLE_BIN, "exec", "puma", "-q", "-w", WORKERS.to_s, "-t", "5:5", "--preload", "-b", "tcp://127.0.0.1:#{PORT}", File.join(DIR, "config.ru")]
  }
].freeze

ENDPOINTS = [
  { key: :root, label: "GET / (Rails Hello)", url: "http://127.0.0.1:#{PORT}/" },
  { key: :posts, label: "GET /posts (SQLite + JSON)", url: "http://127.0.0.1:#{PORT}/posts" },
  { key: :cached, label: "GET /posts/cached", url: "http://127.0.0.1:#{PORT}/posts/cached" }
].freeze

def port_open?
  TCPSocket.new("127.0.0.1", PORT).close
  true
rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH
  false
end

def wait_for_port_free(timeout: 10)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  while port_open?
    raise "Port #{PORT} still bound!" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

    sleep 0.05
  end
end

def wait_for_ready
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20
  loop do
    begin
      r1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{PORT}/"))
      r2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{PORT}/posts"))
      r3 = Net::HTTP.get_response(URI("http://127.0.0.1:#{PORT}/posts/cached"))
      return if r1.code == "200" && r1.body.include?("Hello from Rails") &&
                r2.code == "200" && r2.body.include?("\"count\"") &&
                r3.code == "200" && r3.body.include?("\"count\"")
    rescue Errno::ECONNREFUSED, Errno::ECONNRESET, EOFError, Net::ReadTimeout
      # retry
    end
    raise "Server failed to become ready within 20s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

    sleep 0.05
  end
end

def measure_tree_rss_mb(root_pid)
  lines = `ps -eo pid=,ppid=,rss=`.lines
  children = Hash.new { |h, k| h[k] = [] }
  rss_map = {}
  lines.each do |l|
    pid, ppid, rss = l.strip.split(/\s+/).map(&:to_i)
    next unless pid && pid.positive?

    children[ppid] << pid
    rss_map[pid] = rss
  end

  total_kb = 0
  queue = [root_pid]
  seen = {}
  until queue.empty?
    p = queue.shift
    next if seen[p]

    seen[p] = true
    total_kb += (rss_map[p] || 0)
    queue.concat(children[p])
  end
  (total_kb / 1024.0).round(1)
end

def run_wrk(url)
  IO.popen(["wrk", "-t", "8", "-c", "64", "-d", "1s", url], &:read)
  out = IO.popen(["wrk", "-t", "8", "-c", "64", "-d", "5s", "--latency", url], &:read)
  req_sec = out[/Requests\/sec:\s+([\d.]+)/, 1]&.to_f || 0.0
  p99 = out[/99%\s+([\d.]+\w+)/, 1] || "-"
  non_2xx = out[/Non-2xx or 3xx responses:\s+(\d+)/, 1].to_i
  sock_errs = out[/Socket errors:\s+(.+)/, 1]
  if non_2xx.positive? || sock_errs
    warn "WARNING wrk errors on #{url}: non_2xx=#{non_2xx} sock_errs=#{sock_errs.inspect}\n#{out}"
  end
  { rps: req_sec, p99: p99, errors: non_2xx > 0 || !sock_errs.nil? }
end

results = {}

SERVERS.each do |srv|
  wait_for_port_free
  puts ">>> Starting #{srv[:name]} ..."
  log_path = "/tmp/rails_bench_v2_#{srv[:name].gsub(/[^a-z0-9]+/i, "_")}.log"
  pid = Process.spawn(srv[:env], *srv[:cmd], chdir: DIR, out: log_path, err: log_path)

  begin
    wait_for_ready
    srv_res = {}
    ENDPOINTS.each do |ep|
      r = run_wrk(ep[:url])
      srv_res[ep[:key]] = r
      puts format("  %-30s %10.1f req/s  (p99: %s)%s", ep[:label], r[:rps], r[:p99], r[:errors] ? " [ERRORS]" : "")
    end
    rss_mb = measure_tree_rss_mb(pid)
    srv_res[:rss_mb] = rss_mb
    puts format("  %-30s %10.1f MB", "Process tree RSS", rss_mb)
    results[srv[:name]] = srv_res
  ensure
    begin
      Process.kill("TERM", pid)
      Timeout.timeout(5) { Process.wait(pid) } rescue begin
        Process.kill("KILL", pid) rescue nil
        Process.wait(pid) rescue nil
      end
    rescue Errno::ESRCH
      nil
    end
    wait_for_port_free
  end
  puts
end

puts "=" * 110
puts "RAILS HELLO-WORLD BENCHMARK v2 (Rails 8.2.0.alpha, Ruby 4.0.10 + YJIT, wrk -t8 -c64 -d5s)"
puts "=" * 110
header = format("%-30s | %10s | %9s | %11s | %9s | %11s | %9s | %8s",
                "Server", "GET /", "/ p99", "/posts", "posts p99", "/cached", "cache p99", "RSS (MB)")
puts header
puts "-" * header.length
SERVERS.each do |srv|
  r = results[srv[:name]]
  puts format(
    "%-30s | %10.0f | %9s | %11.0f | %9s | %11.0f | %9s | %8.1f",
    srv[:name],
    r[:root][:rps], r[:root][:p99],
    r[:posts][:rps], r[:posts][:p99],
    r[:cached][:rps], r[:cached][:p99],
    r[:rss_mb]
  )
end
