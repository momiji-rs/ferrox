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
ROOT = File.expand_path("..", __dir__)

SERVERS = [
  {
    name: "Ferrox :ractor (8)",
    cmd: [RUBY_BIN, "--yjit", File.join(ROOT, "bench/run_ferrox.rb"), PORT.to_s, WORKERS.to_s],
    expected_preflight_status: "204"
  },
  {
    name: "Kino 0.8 :ractor (8x1)",
    cmd: [RUBY_BIN, "--yjit", File.join(ROOT, "bench/run_kino.rb"), "ractor", PORT.to_s, WORKERS.to_s],
    expected_preflight_status: "204"
  },
  {
    name: "Kino 0.8 :ractor+lanes (8x1)",
    cmd: [RUBY_BIN, "--yjit", File.join(ROOT, "bench/run_kino.rb"), "ractor-lanes", PORT.to_s, WORKERS.to_s],
    expected_preflight_status: "204"
  },
  {
    name: "Puma 8.2 cluster (8x3)",
    env: { "RUBYOPT" => "--yjit" },
    cmd: [BUNDLE_BIN, "exec", "puma", "-q", "-w", WORKERS.to_s, "-t", "3:3", "-b", "tcp://127.0.0.1:#{PORT}", File.join(ROOT, "bench/puma.ru")],
    expected_preflight_status: "200"
  }
].freeze

ENDPOINTS = [
  { key: :plaintext, label: "/plaintext", args: ["http://127.0.0.1:#{PORT}/plaintext"] },
  { key: :ten_k, label: "/10k", args: ["http://127.0.0.1:#{PORT}/10k"] },
  { key: :cpu, label: "/cpu (fib 20)", args: ["http://127.0.0.1:#{PORT}/cpu"] },
  { key: :io, label: "/io (sleep 5ms)", args: ["http://127.0.0.1:#{PORT}/io"] },
  { key: :cors, label: "CORS Preflight (500 origins)", args: ["-s", File.join(ROOT, "bench/cors_preflight.lua"), "http://127.0.0.1:#{PORT}/tenants/t48/orders"] }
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

def wait_for_ready(expected_preflight_status)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 15
  loop do
    begin
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{PORT}/plaintext"))
      if res.code == "200" && res.body == "Hello, World!"
        Net::HTTP.start("127.0.0.1", PORT) do |http|
          req = Net::HTTP::Options.new("/tenants/t48/orders")
          req["Origin"] = "https://app.tenant-48-4.example.com"
          req["Access-Control-Request-Method"] = "POST"
          req["Access-Control-Request-Headers"] = "Authorization, Content-Type, X-Request-Id"
          cres = http.request(req)
          raise "Preflight check failed: status=#{cres.code} acao=#{cres["access-control-allow-origin"]}" unless cres.code == expected_preflight_status && cres["access-control-allow-origin"] == "https://app.tenant-48-4.example.com"
        end
        return
      end
    rescue Errno::ECONNREFUSED, Errno::ECONNRESET, EOFError, Net::ReadTimeout
      # retry
    end
    raise "Server failed to become ready within 15s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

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

def run_wrk(args)
  # Warmup 1s
  IO.popen(["wrk", "-t", "8", "-c", "64", "-d", "1s", *args], &:read)
  # Measure 5s
  out = IO.popen(["wrk", "-t", "8", "-c", "64", "-d", "5s", "--latency", *args], &:read)
  req_sec = out[/Requests\/sec:\s+([\d.]+)/, 1]&.to_f || 0.0
  p99 = out[/99%\s+([\d.]+\w+)/, 1] || "-"
  non_2xx = out[/Non-2xx or 3xx responses:\s+(\d+)/, 1].to_i
  sock_errs = out[/Socket errors:\s+(.+)/, 1]
  if non_2xx.positive? || sock_errs
    warn "WARNING wrk errors: non_2xx=#{non_2xx} sock_errs=#{sock_errs.inspect}\n#{out}"
  end
  { rps: req_sec, p99: p99, errors: non_2xx > 0 || !sock_errs.nil? }
end

results = {}

SERVERS.each do |srv|
  wait_for_port_free
  puts ">>> Starting #{srv[:name]} ..."
  log_path = "/tmp/bench_#{srv[:name].gsub(/[^a-z0-9]+/i, "_")}.log"
  pid = Process.spawn(srv[:env] || {}, *srv[:cmd], chdir: ROOT, out: log_path, err: log_path)

  begin
    wait_for_ready(srv[:expected_preflight_status])
    srv_res = {}
    ENDPOINTS.each do |ep|
      r = run_wrk(ep[:args])
      srv_res[ep[:key]] = r
      puts format("  %-32s %10.1f req/s  (p99: %s)%s", ep[:label], r[:rps], r[:p99], r[:errors] ? " [ERRORS]" : "")
    end
    rss_mb = measure_tree_rss_mb(pid)
    srv_res[:rss_mb] = rss_mb
    puts format("  %-32s %10.1f MB", "Process tree RSS", rss_mb)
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

puts "=" * 96
puts "HEAD-TO-HEAD SUMMARY (Ruby 4.0.10 + YJIT, 8 workers, wrk -t8 -c64 -d5s)"
puts "=" * 96
header = format("%-30s | %10s | %10s | %10s | %10s | %12s | %8s",
                "Server", "/plaintext", "/10k", "/cpu", "/io (5ms)", "CORS Option", "RSS (MB)")
puts header
puts "-" * header.length
SERVERS.each do |srv|
  r = results[srv[:name]]
  puts format(
    "%-30s | %10.0f | %10.0f | %10.0f | %10.0f | %12.0f | %8.1f",
    srv[:name],
    r[:plaintext][:rps],
    r[:ten_k][:rps],
    r[:cpu][:rps],
    r[:io][:rps],
    r[:cors][:rps],
    r[:rss_mb]
  )
end
