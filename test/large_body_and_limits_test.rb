# frozen_string_literal: true

require_relative "test_helper"
require "digest"
require "ferrox/cli"
require "rack/lint"
require "rackup/handler/ferrox"
require "socket"
require "tmpdir"

if defined?(IO::Buffer)
  begin
    prev_exp = Warning[:experimental]
    Warning[:experimental] = false
    IO::Buffer.new(0)
  ensure
    Warning[:experimental] = prev_exp
  end
end

[Rack, Rack::Utils, Rack::Lint, Rack::Lint::Wrapper, Rack::Lint::Wrapper::StreamWrapper].each do |mod|
  mod.constants(false).each do |const_name|
    next if mod.autoload?(const_name)

    val = mod.const_get(const_name)
    next if val.is_a?(Module) || val.is_a?(Proc)

    Ractor.make_shareable(val) unless Ractor.shareable?(val)
  end
end

class LargeBodyAndLimitsTest < Minitest::Test
  H2_PREFACE = ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").b
  TWO_MIB = 2_000_000

  def self.large_body_rack_app(lint: true)
    core = Ractor.shareable_proc do |env|
      input = env["rack.input"]
      if env["PATH_INFO"] == "/exercise_io"
        first_len = input.gets.bytesize
        out = (+"").b
        second = input.read(64, out)
        second_len = second.bytesize
        zero = input.read(0, (+"").b)
        raise "expected empty read(0)" unless zero == ""

        rest_lines = []
        input.each { |line| rest_lines << line }
        raise "after eof read(5) must be nil" unless input.read(5).nil?
        raise "after eof read() must be empty string" unless input.read == ""

        [200, { "content-type" => "text/plain" }, ["#{first_len}:#{second_len}:#{rest_lines.size}"]]
      elsif env["PATH_INFO"] == "/exercise_raw"
        first = input.gets
        out = (+"").b
        second = input.read(64, out)
        input.rewind
        lines = []
        input.each { |line| lines << line }
        raise "eof? mismatch" unless input.eof?

        input.rewind
        full = input.read
        digest = Digest::SHA256.hexdigest(full)
        payload = "#{first.bytesize}:#{second.bytesize}:#{lines.size}:#{input.size}:#{full.bytesize}:#{digest}"
        [200, { "content-type" => "text/plain" }, [payload]]
      else
        data = input.read
        digest = Digest::SHA256.hexdigest(data)
        [200, { "content-type" => "text/plain" }, ["#{data.bytesize}:#{digest}"]]
      end
    end
    lint ? Ractor.make_shareable(Rack::Lint.new(core)) : core
  end

  def read_raw_response(sock, timeout: 10.0)
    raw = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      if (idx = raw.index("\r\n\r\n"))
        head = raw.byteslice(0, idx)
        body_start = idx + 4
        if (cl = head[/^content-length:\s*(\d+)/i, 1]&.to_i)
          if raw.bytesize >= body_start + cl
            status_line = head.split("\r\n", 2).first
            code = status_line.split(" ")[1].to_i
            return [code, status_line, raw.byteslice(body_start, cl)]
          end
        end
      end
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timeout waiting for HTTP response (got #{raw.bytesize} bytes)" if rem <= 0
      raise "Timeout selecting socket" unless IO.select([sock], nil, nil, rem)

      raw << sock.read_nonblock(16_384)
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

  def test_configuration_cli_and_rackup_max_body_size_options
    cfg = Ferrox::Configuration.new { max_body_size "12MB" }
    assert_equal 12 * 1024 * 1024, cfg.to_h[:max_body_size]

    cfg_unlim = Ferrox::Configuration.new { max_body_size "unlimited" }
    assert_nil cfg_unlim.to_h[:max_body_size]

    assert_raises(ArgumentError) do
      Ferrox::Configuration.validate_optional_byte_size("max_body_size", -5)
    end

    parsed = Ferrox::CLI.parse(%w[--max-body-size 8MB app.ru], {})
    assert_equal 8 * 1024 * 1024, parsed[:max_body_size]

    parsed_zero = Ferrox::CLI.parse(%w[--max-body-size 0 app.ru], {})
    assert_nil parsed_zero[:max_body_size]

    help_out = StringIO.new
    Ferrox::CLI.run(["--help"], {}, stdout: help_out, stderr: StringIO.new)
    assert_includes help_out.string, "--max-body-size"

    mapped = Rackup::Handler::Ferrox.send(:map_options, max_body_size: "4MB")
    assert_equal 4 * 1024 * 1024, mapped[:max_body_size]
    assert_includes Rackup::Handler::Ferrox.valid_options.keys, "max_body_size=SIZE"

    srv_default = Ferrox::Server.new(self.class.large_body_rack_app, port: 0, workers: 1)
    assert_nil srv_default.max_body_size
  end

  %i[threaded ractor].each do |mode|
    define_method("test_2mb_content_length_and_chunked_and_h2_under_rack_lint_in_#{mode}") do
      before_tmp = Dir.glob(File.join(Dir.tmpdir, "ferrox-body-*"))
      server = Ferrox::Server.new(
        self.class.large_body_rack_app,
        port: 0,
        workers: 2,
        mode: mode
      )
      server.start

      # 1. Exact issue #5 repro: 2 MB POST with Content-Length (spills to unlinked tempfile)
      payload_line = "#{'0123456789abcdef' * 63}\n".b # 1009 bytes per line
      payload = (payload_line * (TWO_MIB / payload_line.bytesize + 1)).byteslice(0, TWO_MIB)
      expected_digest = Digest::SHA256.hexdigest(payload)

      res = Net::HTTP.start("127.0.0.1", server.port, read_timeout: 20) do |http|
        req = Net::HTTP::Post.new("/")
        req.body = payload
        req["content-type"] = "application/octet-stream"
        http.request(req)
      end
      assert_equal "200", res.code
      assert_equal "#{TWO_MIB}:#{expected_digest}", res.body

      # 2. Exercise Rack::Lint-wrapped InputWrapper methods (gets, read(n, outbuf), read(0, outbuf), each, EOF)
      res_io = Net::HTTP.start("127.0.0.1", server.port, read_timeout: 20) do |http|
        req = Net::HTTP::Post.new("/exercise_io")
        req.body = payload
        http.request(req)
      end
      assert_equal "200", res_io.code
      parts = res_io.body.split(":")
      assert_equal [payload_line.bytesize.to_s, "64"], parts[0, 2]
      assert_operator parts[2].to_i, :>=, payload.lines.size - 2

      # Also exercise raw FileInput rewind/size/eof? without Rack::Lint wrapper
      raw_srv = Ferrox::Server.new(
        self.class.large_body_rack_app(lint: false),
        port: 0,
        workers: 1,
        mode: mode
      ).start
      begin
        res_raw = Net::HTTP.start("127.0.0.1", raw_srv.port, read_timeout: 20) do |http|
          req = Net::HTTP::Post.new("/exercise_raw")
          req.body = payload
          http.request(req)
        end
        assert_equal "200", res_raw.code
        raw_parts = res_raw.body.split(":")
        assert_equal [payload_line.bytesize.to_s, "64", payload.lines.size.to_s, TWO_MIB.to_s, TWO_MIB.to_s, expected_digest], raw_parts
      ensure
        raw_srv.stop
      end

      # 3. 2 MB chunked upload over raw TCP
      sock = TCPSocket.new("127.0.0.1", server.port)
      sock.write("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
      offset = 0
      while offset < payload.bytesize
        slice = payload.byteslice(offset, 32_768)
        sock.write(format("%x\r\n", slice.bytesize))
        sock.write(slice)
        sock.write("\r\n")
        offset += slice.bytesize
      end
      sock.write("0\r\n\r\n")
      sock.flush
      code, _line, body = read_raw_response(sock, timeout: 15.0)
      sock.close
      assert_equal 200, code
      assert_equal "#{TWO_MIB}:#{expected_digest}", body

      # 4. 2 MB HTTP/2 (h2c) upload
      h2 = TCPSocket.new("127.0.0.1", server.port)
      h2.write(H2_PREFACE)
      h2.write(h2_frame(0x4, 0, 0, ""))
      hdrs = encode_h2_headers([
        [":method", "POST"],
        [":path", "/"],
        [":scheme", "http"],
        ["content-length", TWO_MIB.to_s]
      ])
      h2.write(h2_frame(0x1, 0x4, 1, hdrs))
      h2.flush

      h2_off = 0
      # Server sends INITIAL_WINDOW_SIZE=262144 and connection WINDOW_UPDATE + replenishes on DATA
      # Write in 16KB frames while draining WINDOW_UPDATEs so neither side stalls on TCP/H2 flow control.
      writer_done = false
      h2_body = (+"").b
      reader = Thread.new do
        loop do
          ftype, flags, sid, pl = h2_read_frame(h2, timeout: 15.0)
          break if ftype.nil?

          if ftype == 0x4 && (flags & 0x1).zero?
            h2.write(h2_frame(0x4, 0x1, 0, ""))
            h2.flush
          elsif sid == 1 && ftype == 0x0
            h2_body << pl
            break if (flags & 0x1) != 0
          elsif sid == 1 && ftype == 0x1 && (flags & 0x1) != 0
            break
          end
        end
      end

      while h2_off < payload.bytesize
        chunk = payload.byteslice(h2_off, 16_384)
        h2_off += chunk.bytesize
        flags = h2_off >= payload.bytesize ? 0x1 : 0x0
        h2.write(h2_frame(0x0, flags, 1, chunk))
        h2.flush if (h2_off % 65_536).zero? || flags == 0x1
      end
      writer_done = true
      reader.join
      h2.close
      assert writer_done
      assert_equal "#{TWO_MIB}:#{expected_digest}", h2_body

      # Tempfiles must be unlinked immediately on creation (no files left in tmpdir)
      after_tmp = Dir.glob(File.join(Dir.tmpdir, "ferrox-body-*"))
      assert_equal [], after_tmp - before_tmp
    ensure
      sock&.close rescue nil
      h2&.close rescue nil
      server&.stop
    end
  end

  def test_configured_max_body_size_allows_under_and_lingers_413_cleanly
    server = Ferrox::Server.new(
      self.class.large_body_rack_app,
      port: 0,
      workers: 1,
      mode: :threaded,
      max_body_size: "256KB"
    )
    server.start

    # 200 KB succeeds (spills above 112 KB, stays under 256 KB)
    ok_payload = "k" * 200_000
    res = Net::HTTP.start("127.0.0.1", server.port) do |http|
      req = Net::HTTP::Post.new("/")
      req.body = ok_payload
      http.request(req)
    end
    assert_equal "200", res.code
    assert_equal "200000:#{Digest::SHA256.hexdigest(ok_payload)}", res.body

    # 1 MB Content-Length: client writes the whole 1 MB BEFORE reading; lingering close ensures 413 is readable!
    big_payload = "x" * 1_048_576
    sock1 = TCPSocket.new("127.0.0.1", server.port)
    sock1.write("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: #{big_payload.bytesize}\r\n\r\n")
    begin
      # Write in chunks without reading first (reproduces plain Ruby socket client from issue #5)
      offset = 0
      while offset < big_payload.bytesize
        sock1.write(big_payload.byteslice(offset, 65_536))
        offset += 65_536
      end
      sock1.flush
    rescue Errno::EPIPE, Errno::ECONNRESET
      # Even if partial write fails once peer completes lingering close, response MUST still be readable
    end
    code1, line1, = read_raw_response(sock1, timeout: 5.0)
    assert_equal 413, code1
    assert_includes line1, "413"
    sock1.close

    # 1 MB chunked upload over 256 KB limit -> 413
    sock2 = TCPSocket.new("127.0.0.1", server.port)
    sock2.write("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n")
    begin
      chunk = "y" * 65_536
      frame = format("%x\r\n%s\r\n", chunk.bytesize, chunk)
      16.times { sock2.write(frame) }
      sock2.write("0\r\n\r\n")
      sock2.flush
    rescue Errno::EPIPE, Errno::ECONNRESET
      nil
    end
    code2, line2, = read_raw_response(sock2, timeout: 5.0)
    assert_equal 413, code2
    assert_includes line2, "413"
    sock2.close

    # HTTP/2 upload over 256 KB without Content-Length header -> 413 frame
    h2 = TCPSocket.new("127.0.0.1", server.port)
    h2.write(H2_PREFACE)
    h2.write(h2_frame(0x4, 0, 0, ""))
    hdrs = encode_h2_headers([[":method", "POST"], [":path", "/"], [":scheme", "http"]])
    h2.write(h2_frame(0x1, 0x4, 1, hdrs))
    data_frame = h2_frame(0x0, 0x0, 1, "z" * 16_384)
    # 18 * 16 KB = 288 KB > 256 KB
    18.times { h2.write(data_frame) }
    h2.flush

    saw_413 = false
    loop do
      ftype, flags, sid, pl = h2_read_frame(h2, timeout: 5.0)
      break if ftype.nil?

      if ftype == 0x4 && (flags & 0x1).zero?
        h2.write(h2_frame(0x4, 0x1, 0, ""))
        h2.flush
      elsif sid == 1 && ftype == 0x1 && (flags & 0x1) != 0
        assert_includes pl, "413"
        saw_413 = true
        break
      end
    end
    assert saw_413, "Expected H2 413 response on oversized DATA stream"
  ensure
    sock1&.close rescue nil
    sock2&.close rescue nil
    h2&.close rescue nil
    server&.stop
  end

  def test_oversized_headers_return_431
    server = Ferrox::Server.new(self.class.large_body_rack_app, port: 0, workers: 1, mode: :threaded)
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    huge_header = "X-Huge: #{'a' * 70_000}\r\n"
    begin
      sock.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n#{huge_header}\r\n")
      sock.flush
    rescue Errno::EPIPE, Errno::ECONNRESET
      nil
    end
    code, line, = read_raw_response(sock, timeout: 5.0)
    assert_equal 431, code
    assert_includes line, "431"
  ensure
    sock&.close
    server&.stop
  end
end
