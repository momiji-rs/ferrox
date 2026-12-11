# frozen_string_literal: true

require "test_helper"
require "ferrox/cli"
require "rack/lint"
require "json"
require "tmpdir"
require "fileutils"
require "open3"

# Make Rack::Lint shareable so Rack::Lint works cleanly inside worker Ractors too.
[Rack, Rack::Utils, Rack::Lint, Rack::Lint::Wrapper, Rack::Lint::Wrapper::StreamWrapper].each do |mod|
  mod.constants(false).each do |const_name|
    next if mod.autoload?(const_name)

    val = mod.const_get(const_name)
    next if val.is_a?(Module) || val.is_a?(Proc)

    Ractor.make_shareable(val) unless Ractor.shareable?(val)
  end
end

class MultiprocessTest < Minitest::Test
  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def test_multiprocess_ractor_serves_concurrent_requests_across_both_children
    app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "text/plain" }, ["pid:#{Process.pid}:#{env["PATH_INFO"]}"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 2,
      mode: :ractor,
      fiber_scheduler: true
    ).start

    child_pids = server.child_pids.dup
    assert_equal 2, child_pids.size
    assert_operator server.port, :>, 0
    assert_equal 2, server.stats[:processes]
    assert_equal 4, server.stats[:total_workers]

    # Open 40 independent TCP connections across threads so accept balancing distributes to both children.
    seen_pids = Queue.new
    threads = 40.times.map do |i|
      Thread.new do
        body = Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/req/#{i}"))
        seen_pids << body.split(":")[1].to_i
      end
    end
    threads.each(&:join)

    pids = []
    pids << seen_pids.pop until seen_pids.empty?
    assert_equal 40, pids.size
    assert_equal child_pids.sort, pids.uniq.sort
  ensure
    server&.stop
    child_pids&.each { |pid| refute process_alive?(pid), "orphan child #{pid} still alive" }
  end

  def test_multiprocess_threaded_fiber_scheduler_and_rack_lint
    inner = lambda do |env|
      sleep 0.04 if env["PATH_INFO"] == "/sleep"
      [200, { "content-type" => "text/plain" }, ["ok:#{Process.pid}"]]
    end
    lint_app = Rack::Lint.new(inner)

    server = Ferrox::Server.new(
      lint_app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :threaded,
      fiber_scheduler: true
    ).start

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    results = Queue.new
    threads = 12.times.map do
      Thread.new do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/sleep"))
        results << [res.code, res.body]
      end
    end
    threads.each(&:join)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0

    assert_operator elapsed, :<, 0.35, "expected Fiber concurrency across 12 sleeps, took #{elapsed}s"
    12.times do
      code, body = results.pop
      assert_equal "200", code
      assert_match(/\Aok:\d+\z/, body)
    end
  ensure
    server&.stop
  end

  def test_multiprocess_unix_socket_unlinks_cleanly_on_stop
    Dir.mktmpdir("ferrox-mp-unix-") do |dir|
      sock_path = File.join(dir, "ferrox.sock")
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["unix:#{Process.pid}"]] }

      server = Ferrox::Server.new(
        app,
        unix: sock_path,
        processes: 2,
        workers: 1,
        mode: :ractor,
        fiber_scheduler: true
      ).start

      assert File.socket?(sock_path)
      seen_pids = Queue.new
      threads = 24.times.map do
        Thread.new do
          sock = UNIXSocket.new(sock_path)
          sock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          resp = sock.read
          sock.close
          assert_includes resp, "200 OK"
          seen_pids << resp[/unix:(\d+)/, 1].to_i
        end
      end
      threads.each(&:join)
      pids = []
      pids << seen_pids.pop until seen_pids.empty?
      assert_equal 2, pids.uniq.size

      server.stop
      refute File.exist?(sock_path), "unix socket file should be unlinked by master on stop"
    end
  end

  def test_multiprocess_tls_http2_alpn
    Dir.mktmpdir("ferrox-mp-tls-") do |dir|
      cert = File.join(dir, "cert.pem")
      key = File.join(dir, "key.pem")
      ok = system(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", cert, "-days", "2",
        "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        out: File::NULL, err: File::NULL
      )
      skip "openssl unavailable" unless ok

      app = Ractor.shareable_proc do |env|
        [200, { "content-type" => "text/plain" }, ["proto=#{env["SERVER_PROTOCOL"]};pid=#{Process.pid}"]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 1,
        mode: :ractor,
        tls_cert: cert,
        tls_key: key
      ).start

      out, status = Open3.capture2("curl", "-sk", "--http2", "-D", "-", "https://127.0.0.1:#{server.port}/")
      assert status.success?, "curl --http2 failed"
      assert_includes out, "HTTP/2 200"
      assert_includes out, "proto=HTTP/2;pid="
    ensure
      server&.stop
    end
  end

  def test_multiprocess_before_and_after_fork_hooks
    Dir.mktmpdir("ferrox-mp-hooks-") do |dir|
      events_file = File.join(dir, "hooks.log")
      app = ->(_env) { [200, { "content-type" => "text/plain" }, ["ok"]] }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 1,
        mode: :threaded,
        before_fork: -> { File.write(events_file, "before:#{Process.pid}\n", mode: "a") },
        after_fork: ->(idx) { File.write(events_file, "after:#{idx}:#{Process.pid}\n", mode: "a") }
      ).start

      child_pids = server.child_pids.dup
      lines = File.readlines(events_file, chomp: true)
      assert_includes lines, "before:#{Process.pid}"
      assert_includes lines, "after:0:#{child_pids[0]}"
      assert_includes lines, "after:1:#{child_pids[1]}"

      server.stop
      child_pids.each { |pid| refute process_alive?(pid) }
    end
  end

  def test_cli_and_configuration_processes_and_hooks
    opts = Ferrox::CLI.parse(["-n", "4", "--processes=6", "config.ru"])
    assert_equal 6, opts[:processes]

    assert_raises(ArgumentError) { Ferrox::CLI.parse(["-n", "0", "config.ru"]) }

    cfg = Ferrox::Configuration.new do
      processes 3
      before_fork { :pre }
      after_fork { |idx| idx }
    end
    h = cfg.to_h
    assert_equal 3, h[:processes]
    assert_equal :pre, h[:before_fork].call
    assert_equal 2, h[:after_fork].call(2)
  end

  def test_multiprocess_survives_gc_of_previous_stopped_server_workers
    3.times do
      prev_app = Ractor.shareable_proc { |_env| [200, {}, ["prev"]] }
      prev = Ferrox::Server.new(prev_app, host: "127.0.0.1", port: 0, workers: 2, mode: :ractor).start
      Net::HTTP.get(URI("http://127.0.0.1:#{prev.port}/"))
      prev.stop
    end

    app = Ractor.shareable_proc do |_env|
      GC.start
      [200, { "content-type" => "text/plain" }, ["ok:#{Process.pid}"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true
    ).start

    child_pids = server.child_pids.dup
    seen_pids = Queue.new
    threads = 20.times.map do
      Thread.new do
        Net::HTTP.start("127.0.0.1", server.port, read_timeout: 5) do |http|
          res = http.get("/")
          assert_equal "200", res.code
          seen_pids << res.body.split(":")[1].to_i
        end
      end
    end
    threads.each(&:join)

    pids = []
    pids << seen_pids.pop until seen_pids.empty?
    assert_equal 20, pids.size
    assert_equal child_pids.sort, pids.uniq.sort
  ensure
    server&.stop
    child_pids&.each { |pid| refute process_alive?(pid), "orphan child #{pid} still alive" }
  end
end
