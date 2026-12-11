# frozen_string_literal: true

require_relative "test_helper"
require "stringio"
require "tmpdir"

class ProductionHardeningTest < Minitest::Test
  def connect_tcp(port)
    sock = TCPSocket.new("127.0.0.1", port)
    sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    sock
  end

  def wait_until(timeout: 2.0, interval: 0.005, message: "Condition not met within #{timeout}s")
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield

      flunk(message) if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep interval
    end
  end

  def read_http_response(sock, timeout: 2.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    buf = +""
    header_end = nil

    until header_end
      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      flunk("Timed out waiting for HTTP response headers") if remaining <= 0
      flunk("Timed out waiting for socket readability") unless sock.wait_readable(remaining)

      chunk = sock.read_nonblock(16_384, exception: false)
      next if chunk == :wait_readable
      flunk("Unexpected EOF while reading headers (buf=#{buf.inspect})") if chunk.nil?

      buf << chunk
      header_end = buf.index("\r\n\r\n")
    end

    head = buf.byteslice(0, header_end)
    rest = buf.byteslice((header_end + 4)..-1) || +""

    lines = head.split("\r\n")
    status_line = lines.shift
    status_code = Integer(status_line.split(" ", 3)[1])

    headers = {}
    lines.each do |line|
      k, v = line.split(":", 2)
      headers[k.strip.downcase] = v.strip
    end

    cl = headers["content-length"]&.to_i
    if cl
      while rest.bytesize < cl
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        flunk("Timed out waiting for response body") if remaining <= 0
        flunk("Timed out waiting for body readability") unless sock.wait_readable(remaining)

        chunk = sock.read_nonblock(16_384, exception: false)
        next if chunk == :wait_readable
        flunk("Unexpected EOF reading body (#{rest.bytesize}/#{cl})") if chunk.nil?

        rest << chunk
      end
      body = rest.byteslice(0, cl)
    else
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break if remaining <= 0 || !sock.wait_readable(remaining)

        chunk = sock.read_nonblock(16_384, exception: false)
        break if chunk.nil?
        next if chunk == :wait_readable

        rest << chunk
      end
      body = rest
    end

    [status_code, status_line, headers, body]
  end

  def test_queue_depth_overload_returns_503
    mutex = Mutex.new
    cv = ConditionVariable.new
    blocked_entered = Queue.new
    release_blocked = false

    app = lambda do |env|
      if env["PATH_INFO"] == "/block"
        mutex.synchronize do
          blocked_entered.push(true)
          cv.wait(mutex) until release_blocked
        end
        [200, { "content-type" => "text/plain" }, ["unblocked"]]
      else
        [200, { "content-type" => "text/plain" }, ["queued-ok"]]
      end
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      fiber_scheduler: false,
      queue_depth: 1,
      max_connections: 64
    )
    server.start

    # Request #1 occupies the single worker
    t1 = Thread.new do
      Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/block"))
    end
    blocked_entered.pop

    # Request #2 fills the single queue slot (queue_depth: 1)
    sock2 = connect_tcp(server.port)
    sock2.write("GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    sock2.flush

    wait_until(message: "Expected queued request to fill queue_depth=1") do
      server.stats[:queue_depth] == 1
    end

    # Request #3 overflows queue_depth -> immediate 503
    sock3 = connect_tcp(server.port)
    sock3.write("GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    sock3.flush

    code3, line3, _headers3, _body3 = read_http_response(sock3)
    assert_equal 503, code3, "Expected 503 on queue overflow, got #{line3}"
    assert_operator server.stats[:requests_rejected], :>=, 1

    # Unblock worker and verify in-flight + queued requests complete with 200
    mutex.synchronize do
      release_blocked = true
      cv.broadcast
    end

    res1 = t1.value
    assert_equal "200", res1.code
    assert_equal "unblocked", res1.body

    code2, _line2, _headers2, body2 = read_http_response(sock2)
    assert_equal 200, code2
    assert_equal "queued-ok", body2
  ensure
    if mutex && cv && !release_blocked
      mutex.synchronize do
        release_blocked = true
        cv.broadcast
      end
    end
    sock2&.close unless sock2&.closed?
    sock3&.close unless sock3&.closed?
    server&.stop
  end

  def test_max_connections_cap_returns_503
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      max_connections: 2
    )
    server.start

    # Establish 2 active keep-alive connections
    sockets = 2.times.map do
      sock = connect_tcp(server.port)
      sock.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
      sock.flush
      code, _line, _headers, body = read_http_response(sock)
      assert_equal 200, code
      assert_equal "ok", body
      sock
    end

    wait_until(message: "Expected active_connections == 2") do
      server.stats[:active_connections] == 2
    end

    # 3rd connection exceeds max_connections: 2
    sock3 = connect_tcp(server.port)
    sock3.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock3.flush

    code3, line3, _headers3, _body3 = read_http_response(sock3)
    assert_equal 503, code3, "Expected 503 when max_connections exceeded, got #{line3}"
    assert_operator server.stats[:requests_rejected], :>=, 1
  ensure
    sockets&.each { |s| s&.close unless s&.closed? }
    sock3&.close unless sock3&.closed?
    server&.stop
  end

  def test_header_timeout_returns_408
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      header_timeout: 0.15,
      keepalive_timeout: 5.0
    )
    server.start

    sock = connect_tcp(server.port)
    sock.write("GET / HTTP/1.1\r\n")
    sock.flush

    code, line, _headers, _body = read_http_response(sock, timeout: 2.0)
    assert_equal 408, code
    assert_includes line, "408"
    assert_operator server.stats[:requests_timed_out], :>=, 1
  ensure
    sock&.close unless sock&.closed?
    server&.stop
  end

  def test_keepalive_timeout_closes_idle_connection_without_408
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      header_timeout: 5.0,
      keepalive_timeout: 0.15
    )
    server.start

    sock = connect_tcp(server.port)
    sock.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code, _line, _headers, body = read_http_response(sock)
    assert_equal 200, code
    assert_equal "ok", body

    # Wait for idle keep-alive timeout to close the socket cleanly with EOF
    assert sock.wait_readable(2.0), "Expected server to close idle keep-alive connection"
    eof_data = begin
      sock.read(16)
    rescue Errno::ECONNRESET
      nil
    end
    assert_nil eof_data, "Expected clean EOF without 408 response, got #{eof_data.inspect}"
    assert_equal 0, server.stats[:requests_timed_out]
  ensure
    sock&.close unless sock&.closed?
    server&.stop
  end

  def test_request_timeout_returns_504_and_recovers
    slow_done = Queue.new
    app = lambda do |env|
      if env["PATH_INFO"] == "/slow"
        sleep 0.35
        slow_done.push(true)
        [200, { "content-type" => "text/plain" }, ["late"]]
      else
        [200, { "content-type" => "text/plain" }, ["fast-ok"]]
      end
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      request_timeout: 0.15
    )
    server.start

    sock1 = connect_tcp(server.port)
    sock1.write("GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock1.flush

    code1, line1, _headers1, _body1 = read_http_response(sock1, timeout: 2.0)
    assert_equal 504, code1, "Expected 504 Gateway Timeout, got #{line1}"
    assert_operator server.stats[:requests_timed_out], :>=, 1

    # Wait for the slow worker execution to finish before verifying recovery
    slow_done.pop
    wait_until(message: "Expected in_flight_requests to return to 0") do
      server.stats[:in_flight_requests] == 0
    end

    res2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/fast"))
    assert_equal "200", res2.code
    assert_equal "fast-ok", res2.body
    assert_equal 0, server.stats[:in_flight_requests]
  ensure
    sock1&.close unless sock1&.closed?
    server&.stop
  end

  def test_mode_auto_fallback_and_explicit_ractor_isolation
    captured = []
    non_shareable_app = ->(_env) { captured << 1; [200, { "content-type" => "text/plain" }, ["threaded-ok"]] }

    auto_threaded = Ferrox::Server.new(non_shareable_app, host: "127.0.0.1", port: 0, workers: 1, mode: :auto)
    assert_equal :threaded, auto_threaded.mode
    auto_threaded.start
    res_threaded = Net::HTTP.get_response(URI("http://127.0.0.1:#{auto_threaded.port}/"))
    assert_equal "200", res_threaded.code
    assert_equal "threaded-ok", res_threaded.body
    auto_threaded.stop

    shareable_app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ractor-ok"]] }
    auto_ractor = Ferrox::Server.new(shareable_app, host: "127.0.0.1", port: 0, workers: 1, mode: :auto)
    assert_equal :ractor, auto_ractor.mode
    auto_ractor.start
    res_ractor = Net::HTTP.get_response(URI("http://127.0.0.1:#{auto_ractor.port}/"))
    assert_equal "200", res_ractor.code
    assert_equal "ractor-ok", res_ractor.body
    auto_ractor.stop

    assert_raises(Ractor::IsolationError) do
      Ferrox::Server.new(non_shareable_app, host: "127.0.0.1", port: 0, workers: 1, mode: :ractor)
    end
  ensure
    auto_threaded&.stop
    auto_ractor&.stop
  end

  def test_stats_and_format_stats_line
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["stats-ok"]]
    end

    server = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 2, mode: :ractor)
    pre_stats = server.stats
    expected_keys = %i[
      requests_total
      requests_rejected
      requests_timed_out
      in_flight_requests
      queue_depth
      active_connections
      workers
      ready_workers
      port
      mode
      uptime
    ]
    expected_keys.each do |key|
      assert pre_stats.key?(key), "Missing stats key #{key.inspect}"
    end

    server.start
    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
    assert_equal "200", res.code

    live_stats = server.stats
    expected_keys.each do |key|
      assert live_stats.key?(key), "Missing live stats key #{key.inspect}"
    end
    assert_equal server.port, live_stats[:port]
    assert_equal :ractor, live_stats[:mode]
    assert_equal 2, live_stats[:workers]
    assert_equal 2, live_stats[:ready_workers]
    assert_operator live_stats[:requests_total], :>=, 1
    assert_operator live_stats[:uptime], :>=, 0.0

    line = server.format_stats_line
    assert_includes line, "[ferrox]"
    assert_includes line, "pid=#{Process.pid}"
    assert_includes line, "mode=ractor"
    assert_includes line, "workers=2/2"
    assert_includes line, "total=#{live_stats[:requests_total]}"
  ensure
    server&.stop
  end

  def test_log_requests_emits_access_logs_to_stderr
    app = ->(_env) { [200, { "content-type" => "text/plain" }, ["logged"]] }

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      log_requests: true
    )
    server.start

    captured_err = StringIO.new
    orig_stderr = $stderr
    begin
      $stderr = captured_err
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/hello"))
      assert_equal "200", res.code
      assert_equal "logged", res.body
    ensure
      $stderr = orig_stderr
    end

    log_output = captured_err.string
    assert_includes log_output, "[ferrox] GET /hello -> 200"
    assert_match(/\(\d+(\.\d+)?ms\)/, log_output)
  ensure
    server&.stop
  end

  def test_pidfile_lifecycle
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["pid-ok"]]
    end

    server1 = server2 = server3 = nil
    Dir.mktmpdir do |dir|
      pidfile = File.join(dir, "nested", "ferrox.pid")

      # 1) Created on start with Process.pid, deleted on stop
      server1 = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 1, pidfile: pidfile)
      refute File.exist?(pidfile)
      server1.start
      assert File.exist?(pidfile)
      assert_equal Process.pid, File.read(pidfile).strip.to_i
      server1.stop
      refute File.exist?(pidfile)

      # 2) Existing live PID raises Errno::EEXIST and leaves pidfile intact
      File.write(pidfile, "#{Process.pid}\n")
      server2 = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 1, pidfile: pidfile)
      assert_raises(Errno::EEXIST) { server2.start }
      assert File.exist?(pidfile)
      assert_equal Process.pid, File.read(pidfile).strip.to_i

      # 3) Stale PID is reclaimed on start and cleaned up on stop
      File.write(pidfile, "99999999\n")
      server3 = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 1, pidfile: pidfile)
      server3.start
      assert File.exist?(pidfile)
      assert_equal Process.pid, File.read(pidfile).strip.to_i
      server3.stop
      refute File.exist?(pidfile)
    end
  ensure
    server1&.stop
    server2&.stop
    server3&.stop
  end
end
