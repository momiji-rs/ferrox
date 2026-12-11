# frozen_string_literal: true

require "test_helper"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

class TlsAndH2TimeoutsTest < Minitest::Test
  def generate_self_signed_cert(dir)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = SecureRandom.random_number(1..2**62)
    cert.subject = OpenSSL::X509::Name.parse("/CN=127.0.0.1")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 86_400

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1,DNS:localhost", false))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))

    cert_path = File.join(dir, "cert.pem")
    key_path = File.join(dir, "key.pem")
    File.write(cert_path, cert.to_pem)
    File.write(key_path, key.to_pem)
    [cert_path, key_path]
  end

  def test_tls_handshake_timeout_closes_silently_without_408_or_timeout_counter
    Dir.mktmpdir("ferrox-tls-hs") do |dir|
      cert_path, key_path = generate_self_signed_cert(dir)
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["tls ok"]] }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        tls_cert: cert_path,
        tls_key: key_path,
        tls_handshake_timeout: 0.25,
        header_timeout: 5.0
      ).start

      # Idle TCP client sending no ClientHello bytes
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      sock1 = TCPSocket.new("127.0.0.1", server.port)
      ready = IO.select([sock1], nil, nil, 1.8)
      refute_nil ready, "expected server to close idle TLS handshake socket promptly"
      data1 = sock1.read
      elapsed1 = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      assert_equal "", data1
      assert_operator elapsed1, :<, 1.5

      # Client sending partial TLS ClientHello record header and stalling
      sock2 = TCPSocket.new("127.0.0.1", server.port)
      sock2.write("\x16\x03\x01\x00\x40")
      sock2.flush
      ready2 = IO.select([sock2], nil, nil, 1.8)
      refute_nil ready2, "expected server to close partial ClientHello socket promptly"
      data2 = sock2.read
      assert_equal "", data2

      assert_equal 0, server.stats[:requests_timed_out]
    ensure
      sock1&.close rescue nil
      sock2&.close rescue nil
      server&.stop
    end
  end

  def test_tls_handshake_timeout_does_not_starve_post_handshake_header_timeout
    Dir.mktmpdir("ferrox-tls-hs-ok") do |dir|
      cert_path, key_path = generate_self_signed_cert(dir)
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["post-hs ok"]] }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        tls_cert: cert_path,
        tls_key: key_path,
        tls_handshake_timeout: 0.25,
        header_timeout: 1.5
      ).start

      tcp = TCPSocket.new("127.0.0.1", server.port)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
      ssl.sync_close = true
      ssl.connect

      # Sleep longer than tls_handshake_timeout (0.25s), shorter than header_timeout (1.5s)
      sleep 0.45
      ssl.write("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
      ssl.flush
      resp = +""
      begin
        loop do
          resp << ssl.readpartial(4096)
          break if resp.include?("post-hs ok")
        end
      rescue EOFError, OpenSSL::SSL::SSLError
        nil
      end
      assert_includes resp, "HTTP/1.1 200 OK"
      assert_includes resp, "post-hs ok"
    ensure
      ssl&.close rescue nil
      tcp&.close rescue nil
      server&.stop
    end
  end

  # Minimal self-contained HTTP/2 frame & HPACK test client for multiplexed timeout E2E checks.
  class MiniH2Client
    PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    FRAME_DATA = 0x0
    FRAME_HEADERS = 0x1
    FRAME_RST_STREAM = 0x3
    FRAME_SETTINGS = 0x4
    FRAME_PING = 0x6
    FRAME_GOAWAY = 0x7
    FRAME_CONTINUATION = 0x9

    FLAG_END_STREAM = 0x1
    FLAG_ACK = 0x1
    FLAG_END_HEADERS = 0x4

    STATIC_TABLE = [
      nil,
      [":authority", ""],
      [":method", "GET"],
      [":method", "POST"],
      [":path", "/"],
      [":path", "/index.html"],
      [":scheme", "http"],
      [":scheme", "https"],
      [":status", "200"],
      [":status", "204"],
      [":status", "206"],
      [":status", "304"],
      [":status", "400"],
      [":status", "404"],
      [":status", "500"]
    ].freeze

    def self.connect_h2c(host, port)
      sock = TCPSocket.new(host, port)
      sock.binmode
      sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      client = new(sock)
      client.handshake!
      client
    end

    def self.connect_tls_h2(host, port)
      tcp = TCPSocket.new(host, port)
      tcp.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ctx.alpn_protocols = ["h2", "http/1.1"]
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
      ssl.sync_close = true
      ssl.connect
      raise "expected ALPN h2, got #{ssl.alpn_protocol.inspect}" unless ssl.alpn_protocol == "h2"

      client = new(ssl)
      client.handshake!
      client
    end

    def initialize(io)
      @io = io
      @dynamic = []
      @max_table = 4096
      @dyn_size = 0
    end

    def handshake!
      @io.write(PREFACE)
      send_frame(FRAME_SETTINGS, 0, 0)
      got_settings = false
      until got_settings
        f = read_frame(timeout: 3.0)
        raise "EOF during H2 handshake" unless f

        if f[:type] == FRAME_SETTINGS && (f[:flags] & FLAG_ACK).zero?
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0)
          got_settings = true
        end
      end
    end

    def encode_headers(pairs)
      out = +"".b
      pairs.each do |name, val|
        n = name.b
        v = val.b
        out << 0x00
        out << encode_int(n.bytesize, 7, 0x00) << n
        out << encode_int(v.bytesize, 7, 0x00) << v
      end
      out
    end

    def send_frame(type, flags, stream_id, payload = "")
      data = payload.b
      hdr = [data.bytesize >> 16, (data.bytesize >> 8) & 0xff, data.bytesize & 0xff, type, flags, stream_id & 0x7fff_ffff].pack("CCCcCN")
      @io.write(hdr)
      @io.write(data) unless data.empty?
      @io.flush
    end

    def read_frame(timeout: 3.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      hdr = read_exact(9, deadline)
      return nil unless hdr

      b0, b1, b2, type, flags, sid = hdr.unpack("CCCcCN")
      len = (b0 << 16) | (b1 << 8) | b2
      payload = len.zero? ? +"".b : read_exact(len, deadline)
      return nil unless payload

      { type: type, flags: flags, stream_id: sid & 0x7fff_ffff, payload: payload }
    end

    def collect_responses(target_streams, timeout: 4.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      results = Hash.new { |h, k| h[k] = { headers: [], body: +"".b, closed: false, rst: nil } }

      loop do
        break if target_streams.all? { |sid| results[sid][:closed] }

        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break if rem <= 0

        f = read_frame(timeout: rem)
        break unless f

        case f[:type]
        when FRAME_SETTINGS
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0) if (f[:flags] & FLAG_ACK).zero?
        when FRAME_PING
          send_frame(FRAME_PING, FLAG_ACK, 0, f[:payload]) if (f[:flags] & FLAG_ACK).zero?
        when FRAME_HEADERS
          st = results[f[:stream_id]]
          st[:headers].concat(decode_headers(f[:payload]))
          st[:closed] = true if (f[:flags] & FLAG_END_STREAM) != 0
        when FRAME_DATA
          st = results[f[:stream_id]]
          st[:body] << f[:payload]
          st[:closed] = true if (f[:flags] & FLAG_END_STREAM) != 0
        when FRAME_RST_STREAM
          st = results[f[:stream_id]]
          st[:rst] = f[:payload].unpack1("N")
          st[:closed] = true
        end
      end
      results
    end

    def close
      @io.close rescue nil
    end

    private

    def read_exact(len, deadline)
      buf = +"".b
      while buf.bytesize < len
        if @io.respond_to?(:pending) && @io.pending > 0
          buf << @io.sysread(len - buf.bytesize)
          next
        end
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return nil if rem <= 0

        raw_io = @io.respond_to?(:to_io) ? @io.to_io : @io
        return nil unless IO.select([raw_io], nil, nil, rem)

        chunk = @io.read_nonblock(len - buf.bytesize, exception: false)
        return nil if chunk.nil?
        next if chunk == :wait_readable || chunk == :wait_writable

        buf << chunk
      end
      buf
    end

    def encode_int(val, prefix_bits, mask)
      max_prefix = (1 << prefix_bits) - 1
      return [mask | val].pack("C") if val < max_prefix

      out = [mask | max_prefix].pack("C")
      rem = val - max_prefix
      while rem >= 128
        out << ((rem & 0x7f) | 0x80)
        rem >>= 7
      end
      out << rem
      out
    end

    def decode_int(bytes, pos, prefix_bits)
      max_prefix = (1 << prefix_bits) - 1
      val = bytes.getbyte(pos) & max_prefix
      pos += 1
      return [val, pos] if val < max_prefix

      shift = 0
      loop do
        b = bytes.getbyte(pos)
        pos += 1
        val += (b & 0x7f) << shift
        break if (b & 0x80).zero?

        shift += 7
      end
      [val, pos]
    end

    def decode_str(bytes, pos)
      huff = (bytes.getbyte(pos) & 0x80) != 0
      len, pos = decode_int(bytes, pos, 7)
      raw = bytes.byteslice(pos, len)
      raise "unexpected Huffman string in test HPACK decoder" if huff

      [raw.force_encoding(Encoding::UTF_8), pos + len]
    end

    def lookup_index(idx)
      return STATIC_TABLE[idx] if idx < STATIC_TABLE.length

      @dynamic[idx - STATIC_TABLE.length] || ["", ""]
    end

    def decode_headers(block)
      bytes = block.b
      pos = 0
      out = []
      while pos < bytes.bytesize
        b = bytes.getbyte(pos)
        if (b & 0x80) != 0
          idx, pos = decode_int(bytes, pos, 7)
          out << lookup_index(idx)
        elsif (b & 0x40) != 0
          name_idx, pos = decode_int(bytes, pos, 6)
          name, pos = name_idx.zero? ? decode_str(bytes, pos) : [lookup_index(name_idx)[0], pos]
          val, pos = decode_str(bytes, pos)
          @dynamic.unshift([name, val])
          out << [name, val]
        elsif (b & 0x20) != 0
          @max_table, pos = decode_int(bytes, pos, 5)
        else
          name_idx, pos = decode_int(bytes, pos, 4)
          name, pos = name_idx.zero? ? decode_str(bytes, pos) : [lookup_index(name_idx)[0], pos]
          val, pos = decode_str(bytes, pos)
          out << [name, val]
        end
      end
      out
    end
  end

  def test_h2_multiplexed_body_timeout_and_slow_active_upload
    app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "text/plain" }, ["path=#{env['PATH_INFO']}:body=#{env['rack.input'].read}"]]
    end
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :ractor,
      header_timeout: 5.0,
      body_timeout: 0.25,
      request_timeout: 5.0
    ).start

    h2 = MiniH2Client.connect_h2c("127.0.0.1", server.port)

    # Stream 1 stalls mid-body; Stream 3 stays active via chunks shorter than 0.25s totaling > 0.35s
    h1 = h2.encode_headers([[":method", "POST"], [":path", "/stalled"], [":scheme", "http"], [":authority", "localhost"]])
    h3 = h2.encode_headers([[":method", "POST"], [":path", "/active"], [":scheme", "http"], [":authority", "localhost"]])
    h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_HEADERS, 1, h1)
    h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_HEADERS, 3, h3)

    5.times do |i|
      sleep 0.08
      flags = (i == 4) ? MiniH2Client::FLAG_END_STREAM : 0
      h2.send_frame(MiniH2Client::FRAME_DATA, flags, 3, "p#{i}")
    end

    res = h2.collect_responses([1, 3], timeout: 3.0)
    assert_equal "408", res[1][:headers].to_h[":status"]
    assert_equal "200", res[3][:headers].to_h[":status"]
    assert_equal "path=/active:body=p0p1p2p3p4", res[3][:body]
    assert_operator server.stats[:requests_timed_out], :>=, 1
  ensure
    h2&.close
    server&.stop
  end

  def test_h2_multiplexed_request_timeout_pre_header_and_mid_stream
    entered = Queue.new
    app = lambda do |env|
      case env["PATH_INFO"]
      when "/slow-pre"
        entered << :pre
        sleep 1.2
        [200, { "content-type" => "text/plain" }, ["late"]]
      when "/slow-stream"
        body = proc do |stream|
          stream.write("chunk1")
          entered << :stream
          sleep 1.2
          stream.write("chunk2")
        rescue IOError
          nil
        ensure
          stream.close rescue nil
        end
        [200, { "content-type" => "text/plain" }, body]
      else
        [200, { "content-type" => "text/plain" }, ["fast:#{env['PATH_INFO']}"]]
      end
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 4,
      mode: :threaded,
      header_timeout: 5.0,
      body_timeout: 5.0,
      request_timeout: 0.30
    ).start

    h2 = MiniH2Client.connect_h2c("127.0.0.1", server.port)
    h1 = h2.encode_headers([[":method", "GET"], [":path", "/slow-pre"], [":scheme", "http"], [":authority", "localhost"]])
    h3 = h2.encode_headers([[":method", "GET"], [":path", "/slow-stream"], [":scheme", "http"], [":authority", "localhost"]])
    h5 = h2.encode_headers([[":method", "GET"], [":path", "/fast"], [":scheme", "http"], [":authority", "localhost"]])

    h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_HEADERS | MiniH2Client::FLAG_END_STREAM, 1, h1)
    h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_HEADERS | MiniH2Client::FLAG_END_STREAM, 3, h3)
    h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_HEADERS | MiniH2Client::FLAG_END_STREAM, 5, h5)

    res = h2.collect_responses([1, 3, 5], timeout: 3.0)
    assert_equal "200", res[5][:headers].to_h[":status"]
    assert_equal "fast:/fast", res[5][:body]
    assert_equal "504", res[1][:headers].to_h[":status"]
    assert_equal "200", res[3][:headers].to_h[":status"]
    assert_equal "chunk1", res[3][:body]
    assert_equal 8, res[3][:rst], "expected ERR_CANCEL (8) RST_STREAM on stalled stream"

    assert_equal 0, server.stats[:in_flight_requests]
    # Wait for slow threads to finish and ensure in_flight_requests does not underflow or drift
    sleep 1.3
    assert_equal 0, server.stats[:in_flight_requests]
  ensure
    h2&.close
    server&.stop
  end

  def test_h2_incomplete_continuation_triggers_header_timeout_goaway_and_tls_h2_works
    Dir.mktmpdir("ferrox-h2-tls-to") do |dir|
      cert_path, key_path = generate_self_signed_cert(dir)
      app = lambda do |env|
        if env["PATH_INFO"] == "/slow"
          sleep 0.9
        end
        [200, { "content-type" => "text/plain" }, ["ok:#{env['rack.url_scheme']}"]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :threaded,
        tls_cert: cert_path,
        tls_key: key_path,
        tls_handshake_timeout: 2.0,
        header_timeout: 0.25,
        body_timeout: 2.0,
        request_timeout: 0.25
      ).start

      # 1) ALPN h2 request_timeout -> 504
      tls_h2 = MiniH2Client.connect_tls_h2("127.0.0.1", server.port)
      hdr_slow = tls_h2.encode_headers([[":method", "GET"], [":path", "/slow"], [":scheme", "https"], [":authority", "localhost"]])
      tls_h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_HEADERS | MiniH2Client::FLAG_END_STREAM, 1, hdr_slow)
      res = tls_h2.collect_responses([1], timeout: 2.0)
      assert_equal "504", res[1][:headers].to_h[":status"]

      # 2) Incomplete CONTINUATION -> GOAWAY(PROTOCOL_ERROR) and connection closed
      hdr_cont = tls_h2.encode_headers([[":method", "GET"], [":path", "/fast"], [":scheme", "https"], [":authority", "localhost"]])
      tls_h2.send_frame(MiniH2Client::FRAME_HEADERS, MiniH2Client::FLAG_END_STREAM, 3, hdr_cont)

      saw_goaway = false
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
      while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        f = tls_h2.read_frame(timeout: 0.5)
        break if f.nil?

        if f[:type] == MiniH2Client::FRAME_GOAWAY
          saw_goaway = true
          break
        end
      end
      assert saw_goaway, "expected GOAWAY after incomplete CONTINUATION header_timeout"
      sleep 0.95 # allow slow worker thread to exit cleanly before server.stop
    ensure
      tls_h2&.close
      server&.stop
    end
  end
end
