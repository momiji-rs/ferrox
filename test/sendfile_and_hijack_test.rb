# frozen_string_literal: true

require "test_helper"
require "rack/lint"
require "rack/files"
require "openssl"
require "digest"
require "fileutils"
require "tmpdir"

# Pre-initialize IO::Buffer once on the main thread so Ruby 4.0's one-time
# experimental warning does not fire inside IO#write on a non-blocking Fiber.
if defined?(IO::Buffer)
  begin
    prev_exp = Warning[:experimental]
    Warning[:experimental] = false
    IO::Buffer.new(0)
  ensure
    Warning[:experimental] = prev_exp
  end
end

# Make Rack::Lint and Rack constants Ractor-shareable so Rack::Lint runs inside worker Ractors.
[Rack, Rack::Utils, Rack::Lint, Rack::Lint::Wrapper, Rack::Lint::Wrapper::StreamWrapper].each do |mod|
  mod.constants(false).each do |const_name|
    next if mod.autoload?(const_name)

    val = mod.const_get(const_name)
    next if val.is_a?(Module) || val.is_a?(Proc)

    Ractor.make_shareable(val) unless Ractor.shareable?(val)
  end
end

class SendfileAndHijackTest < Minitest::Test
  WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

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

  class QueueTrackedSendfileBody
    def initialize(path, events_q)
      @path = path
      @events_q = events_q
    end

    def to_path
      @path
    end

    def each
      @events_q << :each
      yield File.binread(@path)
    end

    def close
      @events_q << :close
    end
  end

  class MarkerTrackedFileBody
    def initialize(path, marker_path, record_each: true)
      @path = path
      @marker_path = marker_path
      @record_each = record_each
    end

    def to_path
      @path
    end

    def each
      File.open(@marker_path, "a") { |f| f.write("each\n") } if @record_each
      yield File.binread(@path)
    end

    def close
      File.open(@marker_path, "a") { |f| f.write("close\n") }
    end
  end

  class PartialRangeToPathBody
    def initialize(path, slice)
      @path = path
      @slice = slice
    end

    def to_path
      @path
    end

    def each
      yield @slice
    end

    def close
      nil
    end
  end

  class NilToPathBody
    def initialize(content)
      @content = content
    end

    def to_path
      nil
    end

    def each
      yield @content
    end

    def close
      nil
    end
  end

  class FallbackLintApp
    def initialize(normal_path, empty_path, range_path, marker_path, normal_bytesize)
      @normal_path = normal_path
      @empty_path = empty_path
      @range_path = range_path
      @marker_path = marker_path
      @normal_bytesize = normal_bytesize
    end

    def call(env)
      case env["PATH_INFO"]
      when "/normal"
        [
          200,
          { "content-type" => "application/octet-stream", "content-length" => @normal_bytesize.to_s },
          MarkerTrackedFileBody.new(@normal_path, @marker_path)
        ]
      when "/empty"
        [
          200,
          { "content-type" => "text/plain" },
          MarkerTrackedFileBody.new(@empty_path, "#{@marker_path}.empty", record_each: false)
        ]
      when "/partial"
        [
          206,
          {
            "content-type" => "text/plain",
            "content-range" => "bytes 4-7/16",
            "content-length" => "4"
          },
          PartialRangeToPathBody.new(@range_path, "4567")
        ]
      when "/nil-path"
        payload = "nil-to-path-body-ok"
        [
          200,
          { "content-type" => "text/plain", "content-length" => payload.bytesize.to_s },
          NilToPathBody.new(payload)
        ]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class StaticFileApp
    class SendfileOnlyBody
      def initialize(path)
        @path = path
      end

      def to_path
        @path
      end

      def each
        raise "expected sendfile to handle to_path instead of calling each"
      end

      def close
        nil
      end
    end

    def initialize(path, size_str)
      @path = path
      @size_str = size_str
    end

    def call(env)
      case env["PATH_INFO"]
      when "/file"
        [
          200,
          { "content-type" => "application/octet-stream", "content-length" => @size_str },
          SendfileOnlyBody.new(@path)
        ]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class WsEchoApp
    def call(env)
      return [200, { "content-type" => "text/plain" }, ["pong"]] if env["PATH_INFO"] == "/ping"
      return [404, { "content-type" => "text/plain" }, ["not found"]] unless env["PATH_INFO"] == "/ws"

      hijack = env["rack.hijack"]
      raise "missing rack.hijack" unless hijack

      io = hijack.call
      raise "expected IO from rack.hijack" unless io.is_a?(IO)
      raise "expected rack.hijack_io to equal io" unless env["rack.hijack_io"].equal?(io)

      ws_key = env["HTTP_SEC_WEBSOCKET_KEY"] || ""
      accept = [Digest::SHA1.digest("#{ws_key}#{WS_GUID}")].pack("m0")

      begin
        io.write(
          "HTTP/1.1 101 Switching Protocols\r\n" \
          "Upgrade: websocket\r\n" \
          "Connection: Upgrade\r\n" \
          "Sec-WebSocket-Accept: #{accept}\r\n" \
          "\r\n"
        )

        while (frame = SendfileAndHijackTest.read_ws_frame_from_io(io))
          opcode, payload, masked = frame
          raise "expected masked client WebSocket frame" unless masked

          if opcode == 0x8
            io.write(SendfileAndHijackTest.encode_ws_frame("", opcode: 0x8, masked: false))
            break
          elsif opcode == 0x1
            io.write(SendfileAndHijackTest.encode_ws_frame(payload, opcode: 0x1, masked: false))
          elsif opcode == 0x9
            io.write(SendfileAndHijackTest.encode_ws_frame(payload, opcode: 0xA, masked: false))
          end
        end
      ensure
        io.close unless io.closed?
      end

      [101, {}, []]
    end
  end

  class PartialHijackApp
    def initialize(ignore_body: false)
      @ignore_body = ignore_body
    end

    def call(env)
      case env["PATH_INFO"]
      when "/partial"
        cb = proc do |stream|
          stream.write("hi-")
          stream << "partial"
          stream.close
        end
        [
          200,
          { "content-type" => "text/plain", "rack.hijack" => cb },
          @ignore_body ? ["ignored"] : []
        ]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  def self.read_exact_io(io, n)
    buf = (+"").b
    while buf.bytesize < n
      chunk = io.read(n - buf.bytesize)
      return nil if chunk.nil? || chunk.empty?

      buf << chunk
    end
    buf
  end

  def self.read_ws_frame_from_io(io)
    hdr = read_exact_io(io, 2)
    return nil unless hdr

    b0 = hdr.getbyte(0)
    b1 = hdr.getbyte(1)
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    len = b1 & 0x7F

    if len == 126
      ext = read_exact_io(io, 2)
      return nil unless ext

      len = ext.unpack1("n")
    elsif len == 127
      ext = read_exact_io(io, 8)
      return nil unless ext

      len = ext.unpack1("Q>")
    end

    mask_key = nil
    if masked
      mask_key = read_exact_io(io, 4)
      return nil unless mask_key
    end

    payload = len.zero? ? (+"").b : read_exact_io(io, len)
    return nil if payload.nil?

    if masked && !payload.empty?
      unmasked = (+"").b
      i = 0
      while i < payload.bytesize
        unmasked << (payload.getbyte(i) ^ mask_key.getbyte(i & 3))
        i += 1
      end
      payload = unmasked
    end

    [opcode, payload, masked]
  end

  def self.encode_ws_frame(payload, opcode: 0x1, masked: true)
    data = payload.b
    len = data.bytesize
    frame = (+"").b
    frame << (0x80 | (opcode & 0x0F))
    mask_bit = masked ? 0x80 : 0x00

    if len < 126
      frame << (mask_bit | len)
    elsif len <= 0xFFFF
      frame << (mask_bit | 126)
      frame << [len].pack("n")
    else
      frame << (mask_bit | 127)
      frame << [len].pack("Q>")
    end

    if masked
      mask_key = "\x37\xFA\x21\x3D".b
      frame << mask_key
      i = 0
      while i < len
        frame << (data.getbyte(i) ^ mask_key.getbyte(i & 3))
        i += 1
      end
    else
      frame << data
    end

    frame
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

  def read_until(sock, buf: (+"").b, timeout: 5.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return buf if yield(buf)

      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out waiting on socket; buffer=#{buf.byteslice(0, 256).inspect}" if remaining <= 0

      ready = IO.select([sock], nil, nil, [remaining, 0.05].min)
      next unless ready

      chunk = sock.read_nonblock(16_384, exception: false)
      next if chunk == :wait_readable
      return buf if chunk.nil?

      buf << chunk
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

  def decode_chunked_from_buffer!(buf)
    pos = 0
    out = (+"").b
    loop do
      line_end = buf.index("\r\n", pos)
      return nil unless line_end

      size_hex = buf.byteslice(pos, line_end - pos).split(";", 2).first.strip
      chunk_size = size_hex.to_i(16)
      pos = line_end + 2

      if chunk_size.zero?
        return nil unless buf.bytesize >= pos + 2
        return nil unless buf.byteslice(pos, 2) == "\r\n"

        buf.replace(buf.byteslice(pos + 2, buf.bytesize - pos - 2))
        return out
      end

      return nil unless buf.bytesize >= pos + chunk_size + 2

      out << buf.byteslice(pos, chunk_size)
      pos += chunk_size + 2
    end
  end

  def read_http_response!(sock, buf)
    resp = nil
    read_until(sock, buf: buf) do |b|
      resp = extract_http_response_from_buffer!(b)
      !resp.nil?
    end
    resp
  end

  def extract_http_response_from_buffer!(buf)
    header_end = buf.index("\r\n\r\n")
    return nil unless header_end

    raw_headers = buf.byteslice(0, header_end)
    rest = buf.byteslice(header_end + 4, buf.bytesize - header_end - 4)
    status_line, headers = parse_headers(raw_headers)

    if headers["content-length"]
      len = Integer(headers["content-length"])
      return nil if rest.bytesize < len

      body = rest.byteslice(0, len)
      buf.replace(rest.byteslice(len, rest.bytesize - len))
      [status_line, headers, body]
    elsif headers["transfer-encoding"]&.downcase&.include?("chunked")
      rest_copy = rest.dup
      decoded = decode_chunked_from_buffer!(rest_copy)
      return nil unless decoded

      buf.replace(rest_copy)
      [status_line, headers, decoded]
    end
  end

  def read_ws_frame_buffered!(sock, buf)
    frame = nil
    read_until(sock, buf: buf) do |b|
      frame = extract_ws_frame_from_buffer!(b)
      !frame.nil?
    end
    frame
  end

  def extract_ws_frame_from_buffer!(buf)
    return nil if buf.bytesize < 2

    pos = 2
    b0 = buf.getbyte(0)
    b1 = buf.getbyte(1)
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    len = b1 & 0x7F

    if len == 126
      return nil if buf.bytesize < pos + 2

      len = buf.byteslice(pos, 2).unpack1("n")
      pos += 2
    elsif len == 127
      return nil if buf.bytesize < pos + 8

      len = buf.byteslice(pos, 8).unpack1("Q>")
      pos += 8
    end

    pos += 4 if masked
    return nil if buf.bytesize < pos + len

    payload = buf.byteslice(pos, len)
    buf.replace(buf.byteslice(pos + len, buf.bytesize - pos - len))
    [fin, opcode, masked, payload]
  end

  def wait_for_file_content(path, expected, timeout: 1.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      content = File.exist?(path) ? File.read(path) : nil
      return if content == expected
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.005
    end
    assert_equal expected, (File.exist?(path) ? File.read(path) : nil)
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

  def wait_for_idle_stats(server, timeout: 2.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      s = server.stats
      return if s[:active_connections] == 0 && s[:in_flight_requests] == 0
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.01
    end
    s = server.stats
    assert_equal 0, s[:active_connections], "expected active_connections == 0, got #{s.inspect}"
    assert_equal 0, s[:in_flight_requests], "expected in_flight_requests == 0, got #{s.inspect}"
  end

  def verify_ws_session(sock, path: "/ws")
    ws_key = ["ferrox-ws-nonce!"].pack("m0")
    expected_accept = [Digest::SHA1.digest("#{ws_key}#{WS_GUID}")].pack("m0")

    upgrade_req =
      "GET #{path} HTTP/1.1\r\n" \
      "Host: localhost\r\n" \
      "Upgrade: websocket\r\n" \
      "Connection: Upgrade\r\n" \
      "Sec-WebSocket-Key: #{ws_key}\r\n" \
      "Sec-WebSocket-Version: 13\r\n" \
      "\r\n"
    first_frame = self.class.encode_ws_frame("pipelined-hello", opcode: 0x1, masked: true)

    # Write upgrade request + first masked WS frame together so leftover bytes
    # after the HTTP headers exercise io.ungetbyte(leftover) on hijack.
    sock.write(upgrade_req + first_frame)

    buf = (+"").b
    read_until(sock, buf: buf) { |b| b.include?("\r\n\r\n") }
    header_end = buf.index("\r\n\r\n")
    raw_headers = buf.byteslice(0, header_end)
    buf.replace(buf.byteslice(header_end + 4, buf.bytesize - header_end - 4))
    status_line, headers = parse_headers(raw_headers)

    assert_match(/\AHTTP\/1\.1 101 Switching Protocols\z/, status_line)
    assert_equal "websocket", headers["upgrade"]&.downcase
    assert_equal "upgrade", headers["connection"]&.downcase
    assert_equal expected_accept, headers["sec-websocket-accept"]

    fin1, op1, masked1, pay1 = read_ws_frame_buffered!(sock, buf)
    assert_equal true, fin1
    assert_equal 0x1, op1
    assert_equal false, masked1
    assert_equal "pipelined-hello", pay1

    large_msg = "ws-extended-#{"Z" * 300}"
    sock.write(self.class.encode_ws_frame(large_msg, opcode: 0x1, masked: true))
    fin2, op2, masked2, pay2 = read_ws_frame_buffered!(sock, buf)
    assert_equal true, fin2
    assert_equal 0x1, op2
    assert_equal false, masked2
    assert_equal large_msg, pay2

    sock.write(self.class.encode_ws_frame("", opcode: 0x8, masked: true))
    fin3, op3, masked3, _pay3 = read_ws_frame_buffered!(sock, buf)
    assert_equal true, fin3
    assert_equal 0x8, op3
    assert_equal false, masked3
  end

  def test_to_path_sendfile_512kib_rack_files_keepalive_and_body_close
    dir = Dir.mktmpdir("fx-sendfile")
    payload = Random.new(42).bytes(512 * 1024)
    expected_sha256 = Digest::SHA256.hexdigest(payload)
    expected_size = payload.bytesize
    file_path = File.join(dir, "blob.bin")
    File.binwrite(file_path, payload)

    events_q = Queue.new
    files_app = Rack::Files.new(dir)

    app = lambda do |env|
      case env["PATH_INFO"]
      when "/custom"
        [
          200,
          { "content-type" => "application/octet-stream", "content-length" => expected_size.to_s },
          QueueTrackedSendfileBody.new(file_path, events_q)
        ]
      when "/blob.bin"
        files_app.call(env)
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end

    server = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded, fiber_scheduler: true).start

    Net::HTTP.start("127.0.0.1", server.port) do |conn|
      res1 = conn.get("/custom")
      assert_equal "200", res1.code
      assert_equal expected_size.to_s, res1["content-length"]
      assert_equal expected_size, res1.body.bytesize
      assert_equal expected_sha256, Digest::SHA256.hexdigest(res1.body)

      events = []
      events << events_q.pop until events_q.empty?
      assert_equal [:close], events, "expected body.close to be called and body.each NOT to be called"

      res2 = conn.get("/blob.bin")
      assert_equal "200", res2.code
      assert_equal expected_size.to_s, res2["content-length"]
      assert_equal expected_size, res2.body.bytesize
      assert_equal expected_sha256, Digest::SHA256.hexdigest(res2.body)

      res3 = conn.get("/ping")
      assert_equal "200", res3.code
      assert_equal "pong", res3.body
      assert_equal 1, server.stats[:active_connections]
    end

    assert_operator server.stats[:requests_total], :>=, 3
    wait_for_zero_in_flight(server)
  ensure
    server&.stop
    FileUtils.rm_rf(dir) if dir
  end

  def test_to_path_lint_and_fallbacks_in_ractor_and_threaded_modes
    dir = Dir.mktmpdir("fx-fallback")
    normal_payload = Random.new(7).bytes(16 * 1024)
    normal_sha256 = Digest::SHA256.hexdigest(normal_payload)
    normal_path = File.join(dir, "normal.bin")
    empty_path = File.join(dir, "empty.bin")
    range_path = File.join(dir, "range.txt")
    File.binwrite(normal_path, normal_payload)
    File.binwrite(empty_path, "")
    File.binwrite(range_path, "0123456789abcdef")

    [[:ractor, true], [:threaded, true], [:threaded, false]].each do |mode, use_sched|
      marker_path = File.join(dir, "marker_#{mode}_#{use_sched}.log")
      app = LintGuardMiddleware.new(
        Rack::Lint.new(
          FallbackLintApp.new(normal_path, empty_path, range_path, marker_path, normal_payload.bytesize)
        )
      )

      server = Ferrox::Server.new(app, port: 0, workers: 1, mode: mode, fiber_scheduler: use_sched).start
      begin
        Net::HTTP.start("127.0.0.1", server.port) do |conn|
          res_normal = conn.get("/normal")
          assert_equal "200", res_normal.code, "unexpected response in #{mode}: #{res_normal.body}"
          assert_equal normal_payload.bytesize.to_s, res_normal["content-length"]
          assert_equal normal_sha256, Digest::SHA256.hexdigest(res_normal.body)
          wait_for_file_content(marker_path, "close\n")

          res_empty = conn.get("/empty")
          assert_equal "200", res_empty.code, "unexpected response in #{mode}: #{res_empty.body}"
          assert_equal "0", res_empty["content-length"]
          assert_equal "", res_empty.body
          wait_for_file_content("#{marker_path}.empty", "close\n")

          res_ping = conn.get("/ping")
          assert_equal "200", res_ping.code
          assert_equal "pong", res_ping.body

          res_partial = conn.get("/partial")
          assert_equal "206", res_partial.code, "unexpected response in #{mode}: #{res_partial.body}"
          assert_equal "bytes 4-7/16", res_partial["content-range"]
          assert_equal "4", res_partial["content-length"]
          assert_equal "4567", res_partial.body

          res_nil = conn.get("/nil-path")
          assert_equal "200", res_nil.code, "unexpected response in #{mode}: #{res_nil.body}"
          assert_equal "nil-to-path-body-ok", res_nil.body
        end

        assert_operator server.stats[:requests_total], :>=, 5
        wait_for_zero_in_flight(server)
      ensure
        server&.stop
      end
    end
  ensure
    FileUtils.rm_rf(dir) if dir
  end

  def test_to_path_over_native_rustls_tls_and_unix_domain_socket
    tls_dir = Dir.mktmpdir("fx-tls")
    uds_dir = Dir.mktmpdir("fx", "/tmp")
    sock_path = File.join(uds_dir, "sendfile.sock")

    payload = Random.new(123).bytes(256 * 1024)
    expected_sha256 = Digest::SHA256.hexdigest(payload)
    expected_size = payload.bytesize
    file_path = File.join(tls_dir, "blob256.bin")
    File.binwrite(file_path, payload)

    cert_path, key_path = generate_self_signed_cert(tls_dir)
    app = StaticFileApp.new(file_path, expected_size.to_s)

    tls_server = Ferrox::Server.new(
      app,
      port: 0,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true,
      tls_cert: cert_path,
      tls_key: key_path
    ).start

    http = Net::HTTP.new("127.0.0.1", tls_server.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http.start do |conn|
      res = conn.get("/file")
      assert_equal "200", res.code
      assert_equal expected_size.to_s, res["content-length"]
      assert_equal expected_size, res.body.bytesize
      assert_equal expected_sha256, Digest::SHA256.hexdigest(res.body)

      ping = conn.get("/ping")
      assert_equal "200", ping.code
      assert_equal "pong", ping.body
    end
    wait_for_zero_in_flight(tls_server)
    tls_server.stop
    tls_server = nil

    uds_server = Ferrox::Server.new(app, unix: sock_path, workers: 1, mode: :ractor, fiber_scheduler: true).start
    unix_sock = UNIXSocket.new(sock_path)
    buf = (+"").b

    unix_sock.write("GET /file HTTP/1.1\r\nHost: localhost\r\n\r\n")
    status1, hdr1, body1 = read_http_response!(unix_sock, buf)
    assert_match(/\AHTTP\/1\.1 200 OK\z/, status1)
    assert_equal expected_size.to_s, hdr1["content-length"]
    assert_equal expected_size, body1.bytesize
    assert_equal expected_sha256, Digest::SHA256.hexdigest(body1)

    unix_sock.write("GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    status2, _hdr2, body2 = read_http_response!(unix_sock, buf)
    assert_match(/\AHTTP\/1\.1 200 OK\z/, status2)
    assert_equal "pong", body2

    unix_sock.close
    wait_for_idle_stats(uds_server)
  ensure
    unix_sock&.close unless unix_sock&.closed?
    tls_server&.stop
    uds_server&.stop
    FileUtils.rm_rf(tls_dir) if tls_dir
    FileUtils.rm_rf(uds_dir) if uds_dir
  end

  def test_full_rack_hijack_rfc6455_websocket_pipelined_leftover_and_uds
    app = LintGuardMiddleware.new(Rack::Lint.new(WsEchoApp.new))

    [[:ractor, true], [:threaded, true], [:threaded, false]].each do |mode, use_sched|
      server = Ferrox::Server.new(app, port: 0, workers: 1, mode: mode, fiber_scheduler: use_sched).start
      sock = nil
      begin
        sock = TCPSocket.new("127.0.0.1", server.port)
        verify_ws_session(sock, path: "/ws")
        sock.close
        wait_for_idle_stats(server)
      ensure
        sock&.close unless sock&.closed?
        server&.stop
      end
    end

    uds_dir = Dir.mktmpdir("fx", "/tmp")
    sock_path = File.join(uds_dir, "ws.sock")
    uds_server = Ferrox::Server.new(app, unix: sock_path, workers: 1, mode: :ractor, fiber_scheduler: true).start
    unix_sock = UNIXSocket.new(sock_path)
    verify_ws_session(unix_sock, path: "/ws")
    unix_sock.close
    wait_for_idle_stats(uds_server)
  ensure
    unix_sock&.close unless unix_sock&.closed?
    uds_server&.stop
    FileUtils.rm_rf(uds_dir) if uds_dir
  end

  def test_partial_rack_hijack_plain_tcp_lint_and_native_rustls_tls
    # Non-linted with non-empty unused body ["ignored"] to verify body is ignored.
    raw_app = PartialHijackApp.new(ignore_body: true)
    raw_server = Ferrox::Server.new(raw_app, port: 0, workers: 1, mode: :ractor, fiber_scheduler: true).start
    raw_sock = nil
    begin
      raw_sock = TCPSocket.new("127.0.0.1", raw_server.port)
      raw_sock.write("GET /partial HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
      buf = (+"").b
      status_line, headers, body = read_http_response!(raw_sock, buf)
      assert_match(/\AHTTP\/1\.1 200 OK\z/, status_line)
      refute headers.key?("rack.hijack"), "rack.hijack header must not be emitted on wire"
      assert_equal "hi-partial", body
      raw_sock.close
      wait_for_idle_stats(raw_server)
    ensure
      raw_sock&.close unless raw_sock&.closed?
      raw_server&.stop
    end

    # Linted across :ractor and :threaded over plain TCP + keep-alive.
    lint_app = LintGuardMiddleware.new(Rack::Lint.new(PartialHijackApp.new(ignore_body: false)))
    [[:ractor, true], [:threaded, true], [:threaded, false]].each do |mode, use_sched|
      server = Ferrox::Server.new(lint_app, port: 0, workers: 1, mode: mode, fiber_scheduler: use_sched).start
      sock = nil
      begin
        sock = TCPSocket.new("127.0.0.1", server.port)
        buf = (+"").b

        sock.write("GET /partial HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        status1, hdr1, body1 = read_http_response!(sock, buf)
        assert_match(/\AHTTP\/1\.1 200 OK\z/, status1)
        refute hdr1.key?("rack.hijack")
        assert_equal "hi-partial", body1

        sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        status2, _hdr2, body2 = read_http_response!(sock, buf)
        assert_match(/\AHTTP\/1\.1 200 OK\z/, status2)
        assert_equal "pong", body2

        sock.close
        wait_for_idle_stats(server)
      ensure
        sock&.close unless sock&.closed?
        server&.stop
      end
    end

    # Linted over native rustls TLS.
    tls_dir = Dir.mktmpdir("fx-tls-hijack")
    cert_path, key_path = generate_self_signed_cert(tls_dir)
    tls_server = Ferrox::Server.new(
      lint_app,
      port: 0,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true,
      tls_cert: cert_path,
      tls_key: key_path
    ).start

    http = Net::HTTP.new("127.0.0.1", tls_server.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    http.start do |conn|
      res1 = conn.get("/partial")
      assert_equal "200", res1.code, "unexpected TLS response: #{res1.body}"
      assert_nil res1["rack.hijack"], "rack.hijack header must not be emitted on wire"
      assert_equal "hi-partial", res1.body

      res2 = conn.get("/ping")
      assert_equal "200", res2.code
      assert_equal "pong", res2.body
    end
    wait_for_zero_in_flight(tls_server)
  ensure
    tls_server&.stop
    FileUtils.rm_rf(tls_dir) if tls_dir
  end
end
