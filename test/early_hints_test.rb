# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "rack/lint"
require "socket"
require "tmpdir"

class EarlyHintsTest < Minitest::Test
  def read_until_exact(sock, needle, timeout: 3.0)
    buf = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until buf.include?(needle)
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out waiting for #{needle.inspect}, got: #{buf.inspect}" if rem <= 0
      next unless IO.select([sock], nil, nil, rem)

      chunk = sock.read_nonblock(4096)
      buf << chunk
    end
    buf
  rescue IO::WaitReadable
    retry
  end

  def h2_frame(ftype, flags, stream_id, payload = "".b)
    len = payload.bytesize
    [len >> 16, (len >> 8) & 0xff, len & 0xff, ftype, flags, stream_id & 0x7fffffff].pack("CCCcCN").b + payload.b
  end

  def encode_h2_str(str)
    b = str.b
    raise "string too long" if b.bytesize >= 127

    [b.bytesize].pack("C") + b
  end

  def read_h2_frame(sock, timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    hdr = (+"").b
    while hdr.bytesize < 9
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 header" if rem <= 0
      IO.select([sock], nil, nil, rem)
      chunk = sock.read_nonblock(9 - hdr.bytesize)
      hdr << chunk
    end
    b0, b1, b2, ftype, flags, sid = hdr.unpack("CCCCCN")
    len = (b0 << 16) | (b1 << 8) | b2
    sid &= 0x7fffffff
    payload = (+"").b
    while payload.bytesize < len
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 payload" if rem <= 0
      IO.select([sock], nil, nil, rem)
      payload << sock.read_nonblock(len - payload.bytesize)
    end
    [ftype, flags, sid, payload]
  rescue IO::WaitReadable
    retry
  end

  def test_configuration_and_cli_flags
    cfg = Ferrox::Configuration.new { early_hints true }
    assert_equal true, cfg.to_h[:early_hints]

    parsed_on = Ferrox::CLI.parse(%w[--early-hints config.ru], {})
    assert_equal true, parsed_on[:early_hints]

    parsed_off = Ferrox::CLI.parse(%w[--no-early-hints config.ru], {})
    assert_equal false, parsed_off[:early_hints]
  end

  def test_http11_keepalive_and_http10_and_connection_close
    app = Ractor.shareable_proc do |env|
      sent = env["rack.early_hints"]&.call(
        "link" => ["</style.css>; rel=preload; as=style", "</app.js>; rel=preload; as=script"]
      )
      body = "hints=#{sent}:#{env['PATH_INFO']}"
      hdrs = { "content-type" => "text/plain" }
      hdrs["connection"] = "close" if env["PATH_INFO"] == "/close"
      [200, hdrs, [body]]
    end

    [[ :ractor, false ], [ :ractor, true ], [ :threaded, false ]].each do |mode, use_fiber|
      srv = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: mode,
        fiber_scheduler: use_fiber,
        early_hints: true
      ).start

      begin
        TCPSocket.open("127.0.0.1", srv.port) do |sock|
          # Request 1 on keep-alive connection: receives 103 + 200
          sock.write("GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n")
          raw1 = read_until_exact(sock, "hints=true:/one")
          assert_includes raw1, "HTTP/1.1 103 Early Hints\r\n"
          assert_includes raw1, "link: </style.css>; rel=preload; as=style\r\n"
          assert_includes raw1, "link: </app.js>; rel=preload; as=script\r\n"
          assert_includes raw1, "HTTP/1.1 200 OK\r\n"

          # Request 2 on exact same keep-alive connection: receives 103 + 200 and closes cleanly
          sock.write("GET /close HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          raw2 = sock.read
          assert_includes raw2, "HTTP/1.1 103 Early Hints\r\n"
          assert_includes raw2, "HTTP/1.1 200 OK\r\n"
          assert_includes raw2, "hints=true:/close"
        end

        # HTTP/1.0 must skip 103 Early Hints and return 200 only
        TCPSocket.open("127.0.0.1", srv.port) do |sock|
          sock.write("GET /legacy HTTP/1.0\r\n\r\n")
          raw10 = sock.read
          refute_includes raw10, "103 Early Hints"
          assert_includes raw10, "HTTP/1.1 200 OK\r\n"
          assert_includes raw10, "hints=false:/legacy"
        end
      ensure
        srv&.stop
      end
    end
  end

  def test_early_hints_with_to_path_file_fallback_and_rack_lint
    Dir.mktmpdir("ferrox_eh_file") do |dir|
      file_path = File.join(dir, "hello.txt")
      File.write(file_path, "file-payload-103")

      raw_app = lambda do |env|
        env["rack.early_hints"].call("link" => "</pre.css>; rel=preload")
        if env["PATH_INFO"] == "/file"
          [200, { "content-type" => "text/plain", "content-length" => File.size(file_path).to_s }, File.open(file_path, "rb")]
        else
          [200, { "content-type" => "text/plain" }, ["lint-ok"]]
        end
      end
      linted = Rack::Lint.new(raw_app)

      srv = Ferrox::Server.new(
        linted,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :threaded,
        early_hints: true
      ).start

      begin
        TCPSocket.open("127.0.0.1", srv.port) do |sock|
          sock.write("GET /file HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          raw = sock.read
          assert_includes raw, "HTTP/1.1 103 Early Hints\r\n"
          assert_includes raw, "HTTP/1.1 200 OK\r\n"
          assert_includes raw, "file-payload-103"
        end

        TCPSocket.open("127.0.0.1", srv.port) do |sock|
          sock.write("GET /lint HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          raw = sock.read
          assert_includes raw, "HTTP/1.1 103 Early Hints\r\n"
          assert_includes raw, "HTTP/1.1 200 OK\r\n"
          assert_includes raw, "lint-ok"
        end
      ensure
        srv&.stop
      end
    end
  end

  def test_http2_h2c_early_hints
    app = Ractor.shareable_proc do |env|
      sent = env["rack.early_hints"]&.call("link" => "</h2.css>; rel=preload; as=style")
      [200, { "content-type" => "text/plain" }, ["h2:#{sent}"]]
    end

    srv = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :ractor,
      early_hints: true
    ).start

    begin
      TCPSocket.open("127.0.0.1", srv.port) do |sock|
        sock.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        sock.write(h2_frame(0x4, 0x0, 0, "".b)) # client SETTINGS

        # Uncompressed HPACK literal without indexing:
        # :method=GET (index 2 => 0x82), :path=/ (index 4 => 0x84), :scheme=http (index 6 => 0x86),
        # :authority=localhost (index 1: 0x01 + str)
        hdr_block = [0x82, 0x84, 0x86, 0x01].pack("C*") + encode_h2_str("localhost")
        sock.write(h2_frame(0x1, 0x04 | 0x01, 1, hdr_block)) # HEADERS + END_HEADERS + END_STREAM on stream 1

        frames = []
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
        loop do
          break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

          ftype, flags, sid, payload = read_h2_frame(sock)
          # Ack server SETTINGS automatically
          sock.write(h2_frame(0x4, 0x1, 0, "".b)) if ftype == 0x4 && (flags & 0x1).zero?
          frames << [ftype, flags, sid, payload] if sid == 1
          break if frames.any? { |f| f[0] == 0x1 && f[3].include?("h2:true") == false } &&
                   frames.any? { |f| f[0] == 0x0 && (f[1] & 0x1) != 0 }
        end

        h_frames = frames.select { |f| f[0] == 0x1 }
        d_frames = frames.select { |f| f[0] == 0x0 }
        assert_equal 2, h_frames.size, "expected 103 HEADERS + 200 HEADERS frames, got #{frames.inspect}"
        assert_equal 0, h_frames[0][1] & 0x1, "103 HEADERS must not set END_STREAM"
        assert_includes h_frames[0][3], "</h2.css>; rel=preload; as=style"
        assert_equal "h2:true", d_frames.map { |f| f[3] }.join
      end
    ensure
      srv&.stop
    end
  end
end
