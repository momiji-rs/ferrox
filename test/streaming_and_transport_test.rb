# frozen_string_literal: true

require "test_helper"
require "rack/lint"
require "openssl"
require "fileutils"
require "tmpdir"

# Pre-initialize IO::Buffer once on the main thread so Ruby 4.0's one-time
# experimental warning does not fire inside IO#write on a non-blocking Fiber
# (which holds $stderr's lock and would raise recursive locking ThreadError).
if defined?(IO::Buffer)
  begin
    prev_exp = Warning[:experimental]
    Warning[:experimental] = false
    IO::Buffer.new(0)
  ensure
    Warning[:experimental] = prev_exp
  end
end

# Rack 3's Rack::Utils and Rack::Lint define several unfrozen constant Hashes/Arrays/Regexps.
# Make them Ractor-shareable so Rack::Lint can run directly inside worker Ractors.
[Rack, Rack::Utils, Rack::Lint, Rack::Lint::Wrapper, Rack::Lint::Wrapper::StreamWrapper].each do |mod|
  mod.constants(false).each do |const_name|
    next if mod.autoload?(const_name)

    val = mod.const_get(const_name)
    next if val.is_a?(Module) || val.is_a?(Proc)

    Ractor.make_shareable(val) unless Ractor.shareable?(val)
  end
end

class StreamingAndTransportTest < Minitest::Test
  class IncrementalEnumerableBody
    def initialize(gate, closed_q)
      @gate = gate
      @closed_q = closed_q
    end

    def each
      yield "chunk-1\n"
      @gate.pop
      yield "chunk-2\n"
    end

    def close
      @closed_q << true
    end
  end

  class CallableSseBody
    def initialize(catch_lint_errors: true)
      @catch_lint_errors = catch_lint_errors
    end

    def call(stream)
      closed_before = stream.closed?
      initial_read = stream.read(16)
      empty_read = stream.read
      stream.close_read
      read_after_close = begin
        stream.read(1)
        :no_error
      rescue IOError
        :io_error
      end

      stream.write("closed_before=#{closed_before}\n")
      stream << "initial_read=#{initial_read.inspect}\n"
      stream << "empty_read=#{empty_read.inspect}\n"
      stream.write("read_after_close=#{read_after_close}\n")
      stream.write("data: event-1\n")
      stream << "data: event-2\n"
      stream.write("data: event-3\n\n")
      stream.flush
      stream.close_write
      raise "expected stream.closed? to be true after close_write" unless stream.closed?
    rescue Rack::Lint::LintError => e
      raise unless @catch_lint_errors

      stream.write("LINT_ERROR: #{e.class}: #{e.message}\n") unless stream.closed?
    end

    def close
      nil
    end
  end

  class CallablePutsBody
    def call(stream)
      stream.write("start\n")
      stream << "mid\n"
      stream.puts("line-1", "line-2\n")
      stream.puts
      stream.flush
      stream.close
    end

    def close
      nil
    end
  end

  class CallableFixedLengthBody
    def call(stream)
      stream.write("12345")
      stream << "67890"
    end

    def close
      nil
    end
  end

  class CallableHttp10Body
    def call(stream)
      stream.write("alpha-")
      stream << "beta"
    end

    def close
      nil
    end
  end

  class CallableTlsStreamBody
    def call(stream)
      stream.write("tls-1\n")
      stream << "tls-2\n"
      stream.puts("tls-3")
      stream.flush
    end

    def close
      nil
    end
  end

  class CallableLintApp
    def call(_env)
      body = CallableSseBody.new
      raise "CallableSseBody must not respond to :each" if body.respond_to?(:each)

      [200, { "content-type" => "text/event-stream" }, body]
    end
  end

  class CallablePutsApp
    def call(_env)
      body = CallablePutsBody.new
      raise "CallablePutsBody must not respond to :each" if body.respond_to?(:each)

      [200, { "content-type" => "text/event-stream" }, body]
    end
  end

  class FixedAndHttp10App
    def call(env)
      case env["PATH_INFO"]
      when "/fixed"
        [200, { "content-type" => "text/plain", "content-length" => "10" }, CallableFixedLengthBody.new]
      when "/http10"
        [200, { "content-type" => "text/plain" }, CallableHttp10Body.new]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["ok"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class UdsApp
    def call(env)
      case env["PATH_INFO"]
      when "/one"
        [200, { "content-type" => "text/plain" }, ["resp-1"]]
      when "/two"
        [200, { "content-type" => "text/plain" }, ["resp-2"]]
      when "/stream"
        [200, { "content-type" => "text/plain" }, CallableTlsStreamBody.new]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class TlsApp
    def call(env)
      case env["PATH_INFO"]
      when "/info"
        [200, { "content-type" => "text/plain" }, ["scheme=#{env['rack.url_scheme']}"]]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      when "/stream"
        [200, { "content-type" => "text/plain" }, CallableTlsStreamBody.new]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class OkApp
    def call(_env)
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end
  end

  class LintGuardMiddleware
    def initialize(app)
      @app = app
    end

    def call(env)
      @app.call(env)
    rescue Rack::Lint::LintError => e
      [599, { "content-type" => "text/plain" }, ["LINT_ERROR: #{e.class}: #{e.message}"]]
    end
  end

  class DisconnectDetectBody
    def initialize(client_closed_q, result_q)
      @client_closed_q = client_closed_q
      @result_q = result_q
    end

    def call(stream)
      stream.write("first-chunk\n")
      @client_closed_q.pop

      raised = nil
      500.times do
        stream.write("more-data-#{'x' * 512}\n")
        sleep 0.005
      end
      @result_q << (raised || :no_error)
    rescue IOError => e
      @result_q << e
    end

    def close
      nil
    end
  end

  class AbortExceptionBody
    def initialize(closed_q)
      @closed_q = closed_q
    end

    def each
      yield "part1"
      raise RuntimeError, "boom mid-stream"
    end

    def close
      @closed_q << :closed
    end
  end

  def read_until(sock, buf: (+"").b, timeout: 5.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return buf if yield(buf)

      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out waiting on socket; buffer=#{buf.inspect}" if remaining <= 0

      ready = IO.select([sock], nil, nil, [remaining, 0.05].min)
      next unless ready

      chunk = sock.read_nonblock(4096, exception: false)
      next if chunk == :wait_readable
      return buf if chunk.nil?

      buf << chunk
    end
  end

  def read_http_response_from_buffer!(buf)
    header_end = buf.index("\r\n\r\n")
    return nil unless header_end

    raw_headers = buf.byteslice(0, header_end)
    rest = buf.byteslice(header_end + 4, buf.bytesize - header_end - 4)
    lines = raw_headers.split("\r\n")
    status_line = lines.shift
    headers = {}
    lines.each do |line|
      k, v = line.split(":", 2)
      headers[k.downcase] = v.strip if k && v
    end

    if headers["content-length"]
      len = Integer(headers["content-length"])
      return nil if rest.bytesize < len

      body = rest.byteslice(0, len)
      remaining = rest.byteslice(len, rest.bytesize - len)
      buf.replace(remaining)
      [status_line, headers, body]
    elsif headers["transfer-encoding"]&.downcase&.include?("chunked")
      end_idx = rest.index("\r\n0\r\n\r\n")
      if rest.start_with?("0\r\n\r\n")
        body = rest.byteslice(0, 5)
        remaining = rest.byteslice(5, rest.bytesize - 5)
        buf.replace(remaining)
        [status_line, headers, body]
      elsif end_idx
        raw_body = rest.byteslice(0, end_idx + 7)
        remaining = rest.byteslice(end_idx + 7, rest.bytesize - end_idx - 7)
        buf.replace(remaining)
        [status_line, headers, raw_body]
      end
    end
  end

  def parse_headers(raw_header_block)
    lines = raw_header_block.split("\r\n")
    status_line = lines.shift
    headers = {}
    lines.each do |line|
      k, v = line.split(":", 2)
      headers[k.downcase] = v.strip if k && v
    end
    [status_line, headers]
  end

  def wait_for_zero_in_flight(server, timeout: 2.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return if server.stats[:in_flight_requests] == 0
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.01
    end
    assert_equal 0, server.stats[:in_flight_requests]
  end

  def generate_self_signed_cert(dir)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    name = OpenSSL::X509::Name.parse("/CN=127.0.0.1")
    cert.subject = name
    cert.issuer = name
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    cert.add_extension(ef.create_extension("keyUsage", "keyCertSign,digitalSignature,keyEncipherment", true))
    cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1,DNS:localhost", false))

    cert.sign(key, OpenSSL::Digest.new("SHA256"))

    cert_path = File.join(dir, "cert.pem")
    key_path = File.join(dir, "key.pem")
    File.write(cert_path, cert.to_pem)
    File.write(key_path, key.to_pem)
    [cert_path, key_path]
  end

  def test_incremental_enumerable_chunked_streaming_and_keepalive
    gate = Queue.new
    closed_q = Queue.new

    app = lambda do |env|
      case env["PATH_INFO"]
      when "/stream"
        [200, { "content-type" => "text/plain" }, IncrementalEnumerableBody.new(gate, closed_q)]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end

    server = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded, fiber_scheduler: false).start
    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

    sock.write("GET /stream HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")

    # Wait for headers + first chunk BEFORE unblocking the server's `each`
    partial = read_until(sock) { |b| b.include?("8\r\nchunk-1\n\r\n") }
    header_part, body_part = partial.split("\r\n\r\n", 2)
    status_line, headers = parse_headers(header_part)

    assert_match(/\AHTTP\/1\.1 200 OK\z/, status_line)
    assert_equal "chunked", headers["transfer-encoding"]&.downcase
    assert_nil headers["content-length"]
    assert_equal "8\r\nchunk-1\n\r\n", body_part
    refute_includes partial, "chunk-2"
    assert closed_q.empty?, "body.close must not run while server is blocked mid-stream"

    # Unblock server to emit chunk-2 and close
    gate.push(:go)

    rest = read_until(sock) { |b| b.include?("0\r\n\r\n") }
    full_body = body_part + rest
    assert_equal "8\r\nchunk-1\n\r\n8\r\nchunk-2\n\r\n0\r\n\r\n", full_body
    assert_equal true, closed_q.pop(timeout: 2)

    # Reuse the same keep-alive socket for a second request
    sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\nConnection: close\r\n\r\n")
    ping_raw = sock.read
    ping_header_part, ping_body = ping_raw.split("\r\n\r\n", 2)
    ping_status, ping_headers = parse_headers(ping_header_part)

    assert_match(/\AHTTP\/1\.1 200 OK\z/, ping_status)
    assert_equal "4", ping_headers["content-length"]
    assert_equal "pong", ping_body
  ensure
    sock&.close unless sock&.closed?
    server&.stop
  end

  def test_rack3_callable_streaming_body_and_rack_lint_compliance
    linted_app = LintGuardMiddleware.new(Rack::Lint.new(CallableLintApp.new))

    [
      [:ractor, true],
      [:threaded, false]
    ].each do |mode, use_sched|
      server = Ferrox::Server.new(
        linted_app,
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: use_sched
      ).start

      begin
        Net::HTTP.start("127.0.0.1", server.port) do |http|
          res = http.get("/events")
          assert_equal "200", res.code, "mode=#{mode} scheduler=#{use_sched} body=#{res.body.inspect}"
          assert_equal "chunked", res["transfer-encoding"]&.downcase
          assert_nil res["content-length"]

          expected = +"closed_before=false\n"
          expected << "initial_read=nil\n"
          expected << "empty_read=\"\"\n"
          expected << "read_after_close=io_error\n"
          expected << "data: event-1\n"
          expected << "data: event-2\n"
          expected << "data: event-3\n\n"

          refute_includes res.body, "LINT_ERROR"
          assert_equal expected, res.body
        end
      ensure
        server.stop
      end

      puts_server = Ferrox::Server.new(
        CallablePutsApp.new,
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: use_sched
      ).start

      begin
        Net::HTTP.start("127.0.0.1", puts_server.port) do |http|
          res = http.get("/puts")
          assert_equal "200", res.code
          assert_equal "chunked", res["transfer-encoding"]&.downcase
          assert_equal "start\nmid\nline-1\nline-2\n\n", res.body
        end
      ensure
        puts_server.stop
      end
    end
  end

  def test_explicit_content_length_streaming_and_http10_streaming
    server = Ferrox::Server.new(FixedAndHttp10App.new, port: 0, workers: 1, mode: :ractor, fiber_scheduler: true).start

    # 1) Explicit Content-Length with callable streaming body emits raw unchunked body + supports keep-alive
    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("GET /fixed HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")
    buf = (+"").b
    parsed = nil
    read_until(sock) do |b|
      buf = b
      parsed = read_http_response_from_buffer!(buf)
      !parsed.nil?
    end
    status_line, headers, raw_body = parsed
    assert_match(/\AHTTP\/1\.1 200 OK\z/, status_line)
    assert_equal "10", headers["content-length"]
    assert_nil headers["transfer-encoding"]
    assert_equal "1234567890", raw_body

    sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\nConnection: close\r\n\r\n")
    ping_raw = buf + sock.read
    ping_hdrs_raw, ping_body = ping_raw.split("\r\n\r\n", 2)
    ping_status, ping_hdrs = parse_headers(ping_hdrs_raw)
    assert_match(/\AHTTP\/1\.1 200 OK\z/, ping_status)
    assert_equal "2", ping_hdrs["content-length"]
    assert_equal "ok", ping_body
    sock.close

    # 2) HTTP/1.0 streaming without Content-Length emits unchunked raw body, connection: close, closes at EOF
    sock10 = TCPSocket.new("127.0.0.1", server.port)
    sock10.write("GET /http10 HTTP/1.0\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")
    raw10 = sock10.read
    hdr10_raw, body10 = raw10.split("\r\n\r\n", 2)
    status10, hdr10 = parse_headers(hdr10_raw)

    assert_match(/\AHTTP\/1\.[01] 200 OK\z/, status10)
    assert_equal "close", hdr10["connection"]&.downcase
    assert_nil hdr10["transfer-encoding"]
    assert_nil hdr10["content-length"]
    assert_equal "alpha-beta", body10
    sock10.close
  ensure
    sock&.close unless sock&.closed?
    sock10&.close unless sock10&.closed?
    server&.stop
  end

  def test_mid_stream_client_disconnect_raises_ioerror_and_resets_in_flight
    client_closed_q = Queue.new
    result_q = Queue.new

    app = lambda do |_env|
      [200, { "content-type" => "text/plain" }, DisconnectDetectBody.new(client_closed_q, result_q)]
    end

    server = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded, fiber_scheduler: false).start
    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("GET /disconnect HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")

    partial = read_until(sock) { |b| b.include?("first-chunk\n") }
    assert_includes partial, "first-chunk\n"

    sock.close
    client_closed_q.push(:closed)

    err = result_q.pop(timeout: 5)
    assert_instance_of IOError, err
    wait_for_zero_in_flight(server)
  ensure
    sock&.close unless sock&.closed?
    server&.stop
  end

  def test_mid_stream_exception_runs_close_truncates_stream_and_resets_in_flight
    closed_q = Queue.new

    app = lambda do |_env|
      [200, { "content-type" => "text/plain" }, AbortExceptionBody.new(closed_q)]
    end

    server = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded, fiber_scheduler: false).start
    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("GET /abort HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")

    raw = sock.read
    header_part, body_part = raw.split("\r\n\r\n", 2)
    status_line, headers = parse_headers(header_part)

    assert_match(/\AHTTP\/1\.1 200 OK\z/, status_line)
    assert_equal "chunked", headers["transfer-encoding"]&.downcase
    assert_equal "5\r\npart1\r\n", body_part
    refute_includes raw, "0\r\n\r\n"

    assert_equal :closed, closed_q.pop(timeout: 2)
    wait_for_zero_in_flight(server)
  ensure
    sock&.close unless sock&.closed?
    server&.stop
  end

  def test_unix_domain_socket_stale_replacement_keepalive_streaming_and_cleanup
    dir = Dir.mktmpdir("fx", "/tmp")
    sock_path = File.join(dir, "ferrox.sock")

    # Create a stale socket file left behind on disk
    UNIXServer.new(sock_path).close
    assert File.exist?(sock_path)

    server = Ferrox::Server.new(UdsApp.new, unix: sock_path, workers: 1, mode: :ractor, fiber_scheduler: true).start
    assert_equal sock_path, server.unix
    assert File.socket?(sock_path)

    unix_sock = UNIXSocket.new(sock_path)
    buf = (+"").b

    # Send 2 pipelined HTTP/1.1 keep-alive requests
    unix_sock.write(
      "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n" \
      "GET /two HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )

    resp1 = nil
    read_until(unix_sock, buf: buf) do |b|
      resp1 = read_http_response_from_buffer!(b)
      !resp1.nil?
    end
    assert_match(/\AHTTP\/1\.1 200 OK\z/, resp1[0])
    assert_equal "resp-1", resp1[2]

    resp2 = read_http_response_from_buffer!(buf)
    if resp2.nil?
      read_until(unix_sock, buf: buf) do |b|
        resp2 = read_http_response_from_buffer!(b)
        !resp2.nil?
      end
    end
    assert_match(/\AHTTP\/1\.1 200 OK\z/, resp2[0])
    assert_equal "resp-2", resp2[2]

    # Send a 3rd request (chunked streaming) on the same keep-alive UDS connection
    unix_sock.write("GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    rest = buf + unix_sock.read
    hdr3_raw, body3_raw = rest.split("\r\n\r\n", 2)
    status3, hdr3 = parse_headers(hdr3_raw)

    assert_match(/\AHTTP\/1\.1 200 OK\z/, status3)
    assert_equal "chunked", hdr3["transfer-encoding"]&.downcase
    assert_equal "6\r\ntls-1\n\r\n6\r\ntls-2\n\r\n6\r\ntls-3\n\r\n0\r\n\r\n", body3_raw
    assert_equal 3, server.stats[:requests_total]

    unix_sock.close
    server.stop
    refute File.exist?(sock_path), "socket file must be removed on server.stop"
  ensure
    unix_sock&.close unless unix_sock&.closed?
    server&.stop
    FileUtils.rm_rf(dir) if dir
  end

  def test_native_rustls_tls_requests_cors_keepalive_streaming_and_validation
    dir = Dir.mktmpdir("fx-tls")
    cert_path, key_path = generate_self_signed_cert(dir)

    assert_raises(ArgumentError) do
      Ferrox::Server.new(OkApp.new, tls_cert: cert_path)
    end
    assert_raises(ArgumentError) do
      Ferrox::Server.new(OkApp.new, tls_key: key_path)
    end

    server = Ferrox::Server.new(
      TlsApp.new,
      port: 0,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true,
      tls_cert: cert_path,
      tls_key: key_path,
      cors: [{ origins: ["https://app.example.com"], methods: %i[get post], expose: ["X-Custom"] }]
    ).start

    assert_equal true, server.tls?

    http = Net::HTTP.new("127.0.0.1", server.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE

    http.start do |conn|
      res1 = conn.get("/info", { "Origin" => "https://app.example.com" })
      assert_equal "200", res1.code
      assert_equal "scheme=https", res1.body
      assert_equal "https://app.example.com", res1["access-control-allow-origin"]

      res2 = conn.get("/ping")
      assert_equal "200", res2.code
      assert_equal "pong", res2.body

      res3 = conn.get("/stream")
      assert_equal "200", res3.code
      assert_equal "chunked", res3["transfer-encoding"]&.downcase
      assert_equal "tls-1\ntls-2\ntls-3\n", res3.body
    end

    assert_equal 3, server.stats[:requests_total]
  ensure
    server&.stop
    FileUtils.rm_rf(dir) if dir
  end
end
