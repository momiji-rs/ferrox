# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "rackup/handler/ferrox"
require "socket"

class BodyTimeoutTest < Minitest::Test
  H2_PREFACE = ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").b

  def self.echo_size_app
    Ractor.shareable_proc do |env|
      size = env["rack.input"].read.bytesize
      [200, { "content-type" => "text/plain" }, [size.to_s]]
    end
  end

  def read_raw_response(sock, timeout: 10.0)
    raw = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timeout reading HTTP response (got #{raw.bytesize} bytes)" if rem <= 0

      unless IO.select([sock], nil, nil, rem)
        raise "Timeout waiting for socket readable"
      end

      chunk = sock.read_nonblock(16_384)
      raw << chunk
      idx = raw.index("\r\n\r\n")
      next unless idx

      head = raw.byteslice(0, idx)
      body_start = idx + 4
      cl = head[/^content-length:\s*(\d+)/i, 1]&.to_i
      if cl
        if raw.bytesize >= body_start + cl
          status_line = head.split("\r\n", 2).first
          code = status_line.split(" ")[1].to_i
          return [code, status_line, raw.byteslice(body_start, cl)]
        end
      elsif head =~ /^connection:\s*close/i
        # Drain until EOF
        next
      end
    rescue IO::WaitReadable
      next
    rescue EOFError
      break
    end
    idx = raw.index("\r\n\r\n")
    raise "No complete response headers received: #{raw.inspect}" unless idx

    head = raw.byteslice(0, idx)
    status_line = head.split("\r\n", 2).first
    code = status_line.split(" ")[1].to_i
    [code, status_line, raw.byteslice(idx + 4, raw.bytesize - idx - 4)]
  end

  def h2_frame(ftype, flags, stream_id, payload)
    len = payload.bytesize
    [
      (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff,
      ftype, flags, stream_id & 0x7fff_ffff
    ].pack("C5N") + payload.b
  end

  def h2_read_frame(io, timeout: 10.0)
    raise "Timeout waiting for H2 frame" unless IO.select([io], nil, nil, timeout)

    hdr = io.read(9)
    return nil if hdr.nil? || hdr.bytesize < 9

    b0, b1, b2, ftype, flags, sid = hdr.unpack("C5N")
    len = (b0 << 16) | (b1 << 8) | b2
    payload = len.positive? ? io.read(len) : "".b
    [ftype, flags, sid & 0x7fff_ffff, payload]
  end

  def test_configuration_cli_and_rackup_body_timeout_options
    cfg = Ferrox::Configuration.new do
      header_timeout 2.0
      body_timeout 15.0
    end
    assert_in_delta 2.0, cfg.to_h[:header_timeout], 0.001
    assert_in_delta 15.0, cfg.to_h[:body_timeout], 0.001

    assert_raises(ArgumentError) do
      Ferrox::Configuration.validate_non_negative_float("body_timeout", -0.5)
    end

    parsed = Ferrox::CLI.parse(%w[--body-timeout 12.5 app.ru], {})
    assert_in_delta 12.5, parsed[:body_timeout], 0.001

    help_out = StringIO.new
    Ferrox::CLI.run(["--help"], {}, stdout: help_out, stderr: StringIO.new)
    assert_includes help_out.string, "--body-timeout"

    mapped = Rackup::Handler::Ferrox.send(:map_options, body_timeout: "9.5")
    assert_in_delta 9.5, mapped[:body_timeout], 0.001
    assert_includes Rackup::Handler::Ferrox.valid_options.keys, "body_timeout=SEC"
  end

  %i[threaded ractor].each do |mode|
    define_method("test_active_slow_content_length_upload_succeeds_in_#{mode}") do
      server = Ferrox::Server.new(
        self.class.echo_size_app,
        port: 0,
        workers: 1,
        mode: mode,
        header_timeout: 0.3,
        body_timeout: 1.0
      )
      server.start

      sock = TCPSocket.new("127.0.0.1", server.port)
      total = 65_536
      chunk = "A" * 4_096
      sock.write("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: #{total}\r\nConnection: close\r\n\r\n")
      sock.flush

      # Total duration ~0.8s > header_timeout (0.3s), each gap 0.05s < body_timeout (1.0s)
      16.times do
        sock.write(chunk)
        sock.flush
        sleep 0.05
      end

      code, _line, body = read_raw_response(sock)
      assert_equal 200, code
      assert_equal "65536", body
    ensure
      sock&.close
      server&.stop
    end

    define_method("test_active_slow_chunked_upload_succeeds_in_#{mode}") do
      server = Ferrox::Server.new(
        self.class.echo_size_app,
        port: 0,
        workers: 1,
        mode: mode,
        header_timeout: 0.3,
        body_timeout: 1.0
      )
      server.start

      sock = TCPSocket.new("127.0.0.1", server.port)
      chunk = "B" * 4_096
      frame = format("%x\r\n%s\r\n", chunk.bytesize, chunk)
      sock.write("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
      sock.flush

      16.times do
        sock.write(frame)
        sock.flush
        sleep 0.05
      end
      sock.write("0\r\n\r\n")
      sock.flush

      code, _line, body = read_raw_response(sock)
      assert_equal 200, code
      assert_equal "65536", body
    ensure
      sock&.close
      server&.stop
    end
  end

  def test_h2c_active_slow_data_upload_succeeds_beyond_header_timeout
    server = Ferrox::Server.new(
      self.class.echo_size_app,
      port: 0,
      workers: 1,
      mode: :ractor,
      header_timeout: 0.3,
      body_timeout: 1.0
    )
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write(H2_PREFACE)
    sock.write(h2_frame(0x4, 0, 0, ""))

    hpack = (+"").b
    hpack << 0x83 # :method POST
    hpack << 0x84 # :path /
    hpack << 0x86 # :scheme http
    sock.write(h2_frame(0x1, 0x4, 1, hpack)) # END_HEADERS (body follows)
    sock.flush

    chunk = "C" * 4_096
    16.times do |i|
      flags = i == 15 ? 0x1 : 0x0 # END_STREAM on last DATA
      sock.write(h2_frame(0x0, flags, 1, chunk))
      sock.flush
      sleep 0.05
    end

    body = (+"").b
    loop do
      ftype, flags, sid, payload = h2_read_frame(sock, timeout: 10.0)
      break if ftype.nil?

      if ftype == 0x4 && (flags & 0x1).zero?
        sock.write(h2_frame(0x4, 0x1, 0, ""))
        sock.flush
      elsif sid == 1 && ftype == 0x0
        body << payload
        break if (flags & 0x1) != 0
      elsif sid == 1 && ftype == 0x1 && (flags & 0x1) != 0
        break
      end
    end

    assert_equal "65536", body
  ensure
    sock&.close
    server&.stop
  end

  def test_stalled_body_returns_408_after_body_timeout
    server = Ferrox::Server.new(
      self.class.echo_size_app,
      port: 0,
      workers: 1,
      mode: :threaded,
      header_timeout: 5.0,
      body_timeout: 0.25
    )
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1024\r\n\r\npartial")
    sock.flush

    code, line, = read_raw_response(sock, timeout: 5.0)
    assert_equal 408, code
    assert_includes line, "408"
  ensure
    sock&.close
    server&.stop
  end

  def test_slowloris_trickle_headers_still_returns_408_on_header_timeout
    server = Ferrox::Server.new(
      self.class.echo_size_app,
      port: 0,
      workers: 1,
      mode: :threaded,
      header_timeout: 0.25,
      body_timeout: 5.0
    )
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
    sock.flush

    5.times do |i|
      sleep 0.08
      begin
        sock.write("X-Slow-#{i}: val\r\n")
        sock.flush
      rescue Errno::EPIPE, Errno::ECONNRESET
        break
      end
    end

    code, line, = read_raw_response(sock, timeout: 5.0)
    assert_equal 408, code
    assert_includes line, "408"
  ensure
    sock&.close
    server&.stop
  end
end
