# frozen_string_literal: true

require_relative "test_helper"
require "socket"

class ExpectContinueTest < Minitest::Test
  H2_PREFACE = ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").b

  def self.echo_app
    Ractor.shareable_proc do |env|
      body = env["rack.input"].read
      [200, { "content-type" => "text/plain" }, [body]]
    end
  end

  def read_until_double_crlf(sock, timeout: 5.0)
    buf = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      idx = buf.index("\r\n\r\n")
      return [buf.byteslice(0, idx + 4), buf.byteslice(idx + 4, buf.bytesize - idx - 4)] if idx

      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timeout waiting for headers (got #{buf.inspect})" if rem <= 0
      raise "Timeout selecting socket" unless IO.select([sock], nil, nil, rem)

      chunk = sock.read_nonblock(16_384)
      buf << chunk
    rescue IO::WaitReadable
      next
    rescue EOFError
      return [buf, "".b]
    end
  end

  def read_full_http_response(sock, initial_leftover = "".b, timeout: 5.0)
    raw = initial_leftover.b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      if (idx = raw.index("\r\n\r\n"))
        head = raw.byteslice(0, idx)
        body_start = idx + 4
        if (cl = head[/^content-length:\s*(\d+)/i, 1]&.to_i)
          if raw.bytesize >= body_start + cl
            status_line = head.split("\r\n", 2).first
            code = status_line.split(" ")[1].to_i
            return [code, status_line, raw.byteslice(body_start, cl), raw.byteslice(body_start + cl, raw.bytesize - body_start - cl)]
          end
        end
      end
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timeout reading response (got #{raw.inspect})" if rem <= 0
      raise "Timeout selecting socket" unless IO.select([sock], nil, nil, rem)

      raw << sock.read_nonblock(16_384)
    rescue IO::WaitReadable
      next
    rescue EOFError
      break
    end
    idx = raw.index("\r\n\r\n")
    raise "Incomplete HTTP response: #{raw.inspect}" unless idx

    head = raw.byteslice(0, idx)
    status_line = head.split("\r\n", 2).first
    code = status_line.split(" ")[1].to_i
    [code, status_line, raw.byteslice(idx + 4, raw.bytesize - idx - 4), "".b]
  end

  def h2_frame(ftype, flags, stream_id, payload)
    len = payload.bytesize
    [
      (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff,
      ftype, flags, stream_id & 0x7fff_ffff
    ].pack("C5N") + payload.b
  end

  def h2_read_frame(io, timeout: 5.0)
    raise "Timeout waiting for H2 frame" unless IO.select([io], nil, nil, timeout)

    hdr = io.read(9)
    return nil if hdr.nil? || hdr.bytesize < 9

    b0, b1, b2, ftype, flags, sid = hdr.unpack("C5N")
    len = (b0 << 16) | (b1 << 8) | b2
    payload = len.positive? ? io.read(len) : "".b
    [ftype, flags, sid & 0x7fff_ffff, payload]
  end

  def encode_h2_str(str)
    b = str.b
    raise "String too long" if b.bytesize >= 127

    [b.bytesize].pack("C") + b
  end

  def encode_h2_headers(pairs)
    out = (+"").b
    pairs.each do |k, v|
      out << 0x00
      out << encode_h2_str(k)
      out << encode_h2_str(v)
    end
    out
  end

  %i[threaded ractor].each do |mode|
    define_method("test_expect_100_continue_content_length_and_keepalive_in_#{mode}") do
      server = Ferrox::Server.new(
        self.class.echo_app,
        port: 0,
        workers: 1,
        mode: mode,
        header_timeout: 1.5,
        body_timeout: 2.0
      )
      server.start

      sock = TCPSocket.new("127.0.0.1", server.port)
      sock.write("POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n")
      sock.flush

      interim, leftover = read_until_double_crlf(sock, timeout: 1.0)
      assert_equal "HTTP/1.1 100 Continue\r\n\r\n", interim

      sock.write("hello")
      sock.flush
      code, _line, body, leftover = read_full_http_response(sock, leftover)
      assert_equal 200, code
      assert_equal "hello", body

      # Second keep-alive request with Expect: 100-continue
      sock.write("POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-CONTINUE\r\nContent-Length: 6\r\nConnection: close\r\n\r\n")
      sock.flush

      interim2, leftover2 = read_until_double_crlf(sock, timeout: 1.0)
      assert_equal "HTTP/1.1 100 Continue\r\n\r\n", interim2

      sock.write("world!")
      sock.flush
      code2, _line2, body2, = read_full_http_response(sock, leftover2)
      assert_equal 200, code2
      assert_equal "world!", body2
    ensure
      sock&.close
      server&.stop
    end

    define_method("test_expect_100_continue_chunked_in_#{mode}") do
      server = Ferrox::Server.new(
        self.class.echo_app,
        port: 0,
        workers: 1,
        mode: mode,
        header_timeout: 1.5,
        body_timeout: 2.0
      )
      server.start

      sock = TCPSocket.new("127.0.0.1", server.port)
      sock.write("POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
      sock.flush

      interim, leftover = read_until_double_crlf(sock, timeout: 1.0)
      assert_equal "HTTP/1.1 100 Continue\r\n\r\n", interim

      sock.write("5\r\nchunk\r\n0\r\n\r\n")
      sock.flush
      code, _line, body, = read_full_http_response(sock, leftover)
      assert_equal 200, code
      assert_equal "chunk", body
    ensure
      sock&.close
      server&.stop
    end
  end

  def test_expect_100_continue_oversized_cl_returns_413_without_100
    server = Ferrox::Server.new(self.class.echo_app, port: 0, workers: 1, mode: :threaded, max_body_size: 1_048_576)
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 2097152\r\n\r\n")
    sock.flush

    code, line, body, = read_full_http_response(sock)
    assert_equal 413, code
    assert_includes line, "413"
    refute_includes line, "100 Continue"
    assert_equal "", body
  ensure
    sock&.close
    server&.stop
  end

  def test_expect_100_continue_with_body_already_present_skips_100
    server = Ferrox::Server.new(self.class.echo_app, port: 0, workers: 1, mode: :ractor)
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
    sock.flush

    code, line, body, = read_full_http_response(sock)
    assert_equal 200, code
    assert_includes line, "200 OK"
    assert_equal "hello", body
  ensure
    sock&.close
    server&.stop
  end

  def test_unsupported_expect_token_returns_417
    server = Ferrox::Server.new(self.class.echo_app, port: 0, workers: 1, mode: :threaded)
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("POST / HTTP/1.1\r\nHost: t\r\nExpect: unknown-token\r\nContent-Length: 5\r\n\r\n")
    sock.flush

    code, line, = read_full_http_response(sock)
    assert_equal 417, code
    assert_includes line, "417"
  ensure
    sock&.close
    server&.stop
  end

  def test_h2c_expect_100_continue_and_oversized_413
    server = Ferrox::Server.new(self.class.echo_app, port: 0, workers: 1, mode: :ractor, max_body_size: 1_048_576)
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write(H2_PREFACE)
    sock.write(h2_frame(0x4, 0, 0, ""))

    # Stream 1: Expect: 100-continue (no END_STREAM) -> receives :status 100, then sends DATA -> receives 200 "hello"
    h1 = encode_h2_headers([
      [":method", "POST"],
      [":path", "/"],
      [":scheme", "http"],
      ["expect", "100-continue"],
      ["content-length", "5"]
    ])
    sock.write(h2_frame(0x1, 0x4, 1, h1))
    sock.flush

    got_100 = false
    until got_100
      ftype, flags, sid, _payload = h2_read_frame(sock)
      if ftype == 0x4 && (flags & 0x1).zero?
        sock.write(h2_frame(0x4, 0x1, 0, ""))
        sock.flush
      elsif sid == 1 && ftype == 0x1
        assert_equal 0, flags & 0x1, "100 Continue HEADERS must not set END_STREAM"
        got_100 = true
      end
    end

    sock.write(h2_frame(0x0, 0x1, 1, "hello"))
    sock.flush

    resp_headers_count = 0
    body = (+"").b
    loop do
      ftype, flags, sid, payload = h2_read_frame(sock)
      break if ftype.nil?

      if sid == 1 && ftype == 0x1
        resp_headers_count += 1
      elsif sid == 1 && ftype == 0x0
        body << payload
        break if (flags & 0x1) != 0
      end
    end
    assert_equal 1, resp_headers_count
    assert_equal "hello", body

    # Stream 3: Expect: 100-continue with oversized Content-Length -> immediate END_STREAM response (413), no DATA sent
    h3 = encode_h2_headers([
      [":method", "POST"],
      [":path", "/"],
      [":scheme", "http"],
      ["expect", "100-continue"],
      ["content-length", "2097152"]
    ])
    sock.write(h2_frame(0x1, 0x4, 3, h3))
    sock.flush

    ftype, flags, sid, payload = h2_read_frame(sock)
    assert_equal 0x1, ftype
    assert_equal 3, sid
    refute_equal 0, flags & 0x1, "Expected END_STREAM on immediate 413 response"
    # Encoded :status 413 (literal header field 0x08/0x48/0x00 with "413")
    assert_includes payload, "413"
  ensure
    sock&.close
    server&.stop
  end
end
