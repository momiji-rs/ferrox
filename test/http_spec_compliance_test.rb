# frozen_string_literal: true

require_relative "test_helper"
require "socket"

class HttpSpecComplianceTest < Minitest::Test
  def self.compliance_app
    lambda do |env|
      case env["PATH_INFO"]
      when "/hello"
        [200, { "content-type" => "text/plain" }, ["hello"]]
      when "/multi"
        [200, { "content-type" => "text/plain" }, ["he", "llo!"]]
      when "/stream"
        [200, { "content-type" => "text/plain" }, Enumerator.new { |y| y << "streamed" }]
      when "/empty"
        [200, { "content-type" => "text/plain" }, []]
      when "/explicit_cl"
        [200, { "content-type" => "text/plain", "content-length" => "1234" }, []]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      when %r{\A/status/(\d+)\z}
        [Integer(Regexp.last_match(1), 10), { "content-type" => "text/plain" }, ["s"]]
      else
        [404, { "content-type" => "text/plain" }, ["nf"]]
      end
    end
  end

  def read_h1_raw(sock, expect_body: true, timeout: 3.0)
    buf = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until buf.include?("\r\n\r\n")
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out waiting for headers" if rem <= 0
      IO.select([sock], nil, nil, rem)
      buf << sock.read_nonblock(8192)
    end
    idx = buf.index("\r\n\r\n")
    head = buf.byteslice(0, idx)
    rest = buf.byteslice((idx + 4)..-1) || (+"").b
    lines = head.split("\r\n")
    status_line = lines.shift
    hdrs = {}
    lines.each do |l|
      k, v = l.split(":", 2)
      hdrs[k.downcase] = v.strip
    end
    if expect_body && hdrs["content-length"]
      need = Integer(hdrs["content-length"], 10)
      while rest.bytesize < need
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "Timed out waiting for body" if rem <= 0
        IO.select([sock], nil, nil, rem)
        rest << sock.read_nonblock(need - rest.bytesize)
      end
    end
    [status_line, hdrs, rest]
  rescue IO::WaitReadable
    retry
  end

  def h2_frame(ftype, flags, stream_id, payload = "".b)
    len = payload.bytesize
    [len >> 16, (len >> 8) & 0xff, len & 0xff, ftype, flags, stream_id & 0x7fffffff].pack("CCCcCN").b + payload.b
  end

  def encode_h2_str(str)
    b = str.b
    [b.bytesize].pack("C") + b
  end

  def read_h2_frame(sock, timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    hdr = (+"").b
    while hdr.bytesize < 9
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 hdr" if rem <= 0
      IO.select([sock], nil, nil, rem)
      hdr << sock.read_nonblock(9 - hdr.bytesize)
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

  def read_hpack_int(buf, pos, prefix_bits)
    max_prefix = (1 << prefix_bits) - 1
    val = buf.getbyte(pos) & max_prefix
    pos += 1
    if val == max_prefix
      m = 0
      loop do
        b = buf.getbyte(pos)
        pos += 1
        val += (b & 0x7f) << m
        break if (b & 0x80).zero?

        m += 7
      end
    end
    [val, pos]
  end

  def read_hpack_str(buf, pos)
    len, pos = read_hpack_int(buf, pos, 7)
    s = buf.byteslice(pos, len)
    [s, pos + len]
  end

  def decode_h2_headers_simple(payload)
    pos = 0
    hdrs = {}
    static_names = { 8 => ":status", 28 => "content-length", 31 => "content-type", 33 => "date" }
    while pos < payload.bytesize
      b = payload.getbyte(pos)
      if (b & 0x80) != 0
        idx, pos = read_hpack_int(payload, pos, 7)
        hdrs[":status"] = "200" if idx == 8
      elsif (b & 0x40) != 0
        idx, pos = read_hpack_int(payload, pos, 6)
        name, pos = idx.zero? ? read_hpack_str(payload, pos) : [static_names[idx] || "idx-#{idx}", pos]
        val, pos = read_hpack_str(payload, pos)
        hdrs[name] = val
      elsif (b & 0xe0) == 0x20
        _sz, pos = read_hpack_int(payload, pos, 5)
      else
        idx, pos = read_hpack_int(payload, pos, 4)
        name, pos = idx.zero? ? read_hpack_str(payload, pos) : [static_names[idx] || "idx-#{idx}", pos]
        val, pos = read_hpack_str(payload, pos)
        hdrs[name] = val
      end
    end
    hdrs
  end

  def h2c_head_headers(port, path)
    TCPSocket.open("127.0.0.1", port) do |sock|
      sock.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
      sock.write(h2_frame(0x4, 0x0, 0))
      block = (+"").b
      block << "\x10".b + encode_h2_str(":method") + encode_h2_str("HEAD")
      block << "\x10".b + encode_h2_str(":path") + encode_h2_str(path)
      block << "\x10".b + encode_h2_str(":scheme") + encode_h2_str("http")
      block << "\x10".b + encode_h2_str(":authority") + encode_h2_str("127.0.0.1:#{port}")
      sock.write(h2_frame(0x1, 0x5, 1, block))

      hdrs = nil
      data_bytes = 0
      loop do
        ftype, flags, sid, payload = read_h2_frame(sock)
        if ftype == 0x4 && (flags & 0x1).zero?
          sock.write(h2_frame(0x4, 0x1, 0))
        elsif ftype == 0x1 && sid == 1
          hdrs = decode_h2_headers_simple(payload)
          break if (flags & 0x1) != 0
        elsif ftype == 0x0 && sid == 1
          data_bytes += payload.bytesize
          break if (flags & 0x1) != 0
        end
      end
      [hdrs, data_bytes]
    end
  end

  def test_head_content_length_compliance_across_h1_h2_and_modes
    %i[ractor threaded].each do |mode|
      server = Ferrox::Server.new(self.class.compliance_app, host: "127.0.0.1", port: 0, workers: 2, mode: mode).start
      port = server.port

      begin
        # HTTP/1.1 keep-alive session across all HEAD shapes followed by a GET
        TCPSocket.open("127.0.0.1", port) do |sock|
          sock.write("HEAD /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          line, hdrs, body = read_h1_raw(sock, expect_body: false)
          assert_equal "HTTP/1.1 200 OK", line
          assert_equal "5", hdrs["content-length"]
          assert_equal "", body

          sock.write("HEAD /multi HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          _l2, h2, b2 = read_h1_raw(sock, expect_body: false)
          assert_equal "6", h2["content-length"]
          assert_equal "", b2

          sock.write("HEAD /stream HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          _l3, h3, b3 = read_h1_raw(sock, expect_body: false)
          assert_nil h3["content-length"], "HEAD with unknown stream length must omit content-length, not send 0"
          assert_equal "", b3

          sock.write("HEAD /empty HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          _l4, h4, b4 = read_h1_raw(sock, expect_body: false)
          assert_nil h4["content-length"], "HEAD with empty array must omit content-length unless explicitly set"
          assert_equal "", b4

          sock.write("HEAD /explicit_cl HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          _l5, h5, b5 = read_h1_raw(sock, expect_body: false)
          assert_equal "1234", h5["content-length"]
          assert_equal "", b5

          # Subsequent GET on same keep-alive socket proves framing remained synchronized
          sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
          l6, _h6, b6 = read_h1_raw(sock)
          assert_equal "HTTP/1.1 200 OK", l6
          assert_equal "pong", b6
        end

        # HTTP/2 (h2c)
        h2_hello, d_hello = h2c_head_headers(port, "/hello")
        assert_equal "200", h2_hello[":status"]
        assert_equal "5", h2_hello["content-length"]
        assert_equal 0, d_hello

        h2_stream, d_stream = h2c_head_headers(port, "/stream")
        assert_equal "200", h2_stream[":status"]
        assert_nil h2_stream["content-length"]
        assert_equal 0, d_stream

        h2_explicit, d_explicit = h2c_head_headers(port, "/explicit_cl")
        assert_equal "200", h2_explicit[":status"]
        assert_equal "1234", h2_explicit["content-length"]
        assert_equal 0, d_explicit
      ensure
        server.stop
      end
    end
  end

  def test_http11_status_lines_use_rfc_reason_phrases_and_empty_unknown
    expected = {
      301 => "HTTP/1.1 301 Moved Permanently",
      302 => "HTTP/1.1 302 Found",
      422 => "HTTP/1.1 422 Unprocessable Content",
      429 => "HTTP/1.1 429 Too Many Requests",
      502 => "HTTP/1.1 502 Bad Gateway",
      503 => "HTTP/1.1 503 Service Unavailable",
      599 => "HTTP/1.1 599 "
    }

    %i[ractor threaded].each do |mode|
      server = Ferrox::Server.new(self.class.compliance_app, host: "127.0.0.1", port: 0, workers: 1, mode: mode).start
      begin
        expected.each do |code, expected_line|
          TCPSocket.open("127.0.0.1", server.port) do |sock|
            sock.write("GET /status/#{code} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            line, _hdrs, body = read_h1_raw(sock)
            assert_equal expected_line, line
            assert_equal "s", body
          end
        end
      ensure
        server.stop
      end
    end
  end
end
