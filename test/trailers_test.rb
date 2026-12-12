# frozen_string_literal: true

require "test_helper"
require "digest"
require "fileutils"
require "json"
require "openssl"
require "rack/lint"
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

class TrailersTest < Minitest::Test
  class DigestEnumerableBody
    def initialize(chunks)
      @chunks = chunks
      @digest = Digest::SHA256.new
    end

    def each
      @chunks.each do |chunk|
        @digest.update(chunk)
        yield chunk
      end
    end

    def trailers
      {
        "x-sha256" => @digest.hexdigest,
        "server-timing" => "stream;dur=9",
        "transfer-encoding" => "chunked",
        "host" => "blocked.example"
      }
    end
  end

  class TrailersApp
    def call(env)
      case env["PATH_INFO"]
      when "/req-trailers"
        body = env["rack.input"].read
        payload = {
          body: body,
          trailers: env["rack.trailers"],
          http_x_checksum: env["HTTP_X_CHECKSUM"],
          http_x_trace_id: env["HTTP_X_TRACE_ID"],
          has_http_x_bad: env.key?("HTTP_X_BAD"),
          http_host: env["HTTP_HOST"],
          has_http_cookie: env.key?("HTTP_COOKIE"),
          content_length: env["CONTENT_LENGTH"],
          proto: env["SERVER_PROTOCOL"],
          scheme: env["rack.url_scheme"]
        }
        [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
      when "/resp-buffered"
        env["rack.response_trailers"] = {
          "X-Digest" => "sha256=deadbeef",
          "Server-Timing" => "db;dur=4",
          "Host" => "forbidden.example",
          "Content-Length" => "999"
        }
        [200, { "content-type" => "text/plain", "content-length" => "5" }, ["hello"]]
      when "/resp-204"
        env["rack.response_trailers"] = { "X-Should-Omit" => "1" }
        [204, {}, []]
      when "/resp-enum"
        [200, { "content-type" => "text/plain" }, DigestEnumerableBody.new(["chunk-1|", "chunk-2"])]
      when "/resp-callable"
        callable_body = lambda do |stream|
          stream.write("part-a|")
          stream.write("part-b")
          stream.write_trailers("x-callable" => "done", "cookie" => "blocked=1")
          stream.close
        end
        [200, { "content-type" => "text/plain" }, callable_body]
      when "/resp-partial-hijack"
        hijack_cb = lambda do |stream|
          stream.write("hijack-body")
          stream.write_trailers("x-step" => "one")
          stream.close(trailers: { "x-hijack-sig" => "ok", "host" => "ignored" })
        end
        [200, { "content-type" => "text/plain", "rack.hijack" => hijack_cb }, []]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class MiniHpack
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
      [":status", "500"],
      ["accept-charset", ""],
      ["accept-encoding", "gzip, deflate"],
      ["accept-language", ""],
      ["accept-ranges", ""],
      ["accept", ""],
      ["access-control-allow-origin", ""],
      ["age", ""],
      ["allow", ""],
      ["authorization", ""],
      ["cache-control", ""],
      ["content-disposition", ""],
      ["content-encoding", ""],
      ["content-language", ""],
      ["content-length", ""],
      ["content-location", ""],
      ["content-range", ""],
      ["content-type", ""],
      ["cookie", ""],
      ["date", ""],
      ["etag", ""],
      ["expect", ""],
      ["expires", ""],
      ["from", ""],
      ["host", ""],
      ["if-match", ""],
      ["if-modified-since", ""],
      ["if-none-match", ""],
      ["if-range", ""],
      ["if-unmodified-since", ""],
      ["last-modified", ""],
      ["link", ""],
      ["location", ""],
      ["max-forwards", ""],
      ["proxy-authenticate", ""],
      ["proxy-authorization", ""],
      ["range", ""],
      ["referer", ""],
      ["refresh", ""],
      ["retry-after", ""],
      ["server", ""],
      ["set-cookie", ""],
      ["strict-transport-security", ""],
      ["transfer-encoding", ""],
      ["user-agent", ""],
      ["vary", ""],
      ["via", ""],
      ["www-authenticate", ""]
    ].freeze

    STATIC_NAME_INDEX = STATIC_TABLE.each_with_index.with_object({}) do |(pair, idx), map|
      next unless pair

      map[pair[0]] ||= idx
    end.freeze

    def initialize(max_table_size: 4096)
      @max_table_size = max_table_size
      @dynamic_table = []
      @dynamic_size = 0
    end

    def encode_headers(pairs)
      out = (+"").b
      pairs.each do |name, value|
        n = name.to_s
        v = value.to_s
        if n == ":method" && v == "GET"
          out << 0x82
        elsif n == ":method" && v == "POST"
          out << 0x83
        elsif n == ":path" && v == "/"
          out << 0x84
        elsif n == ":scheme" && v == "http"
          out << 0x86
        elsif n == ":scheme" && v == "https"
          out << 0x87
        elsif (idx = STATIC_NAME_INDEX[n])
          out << encode_int(idx, 4, 0x00)
          out << encode_str(v)
        else
          out << 0x00
          out << encode_str(n)
          out << encode_str(v)
        end
      end
      out
    end

    def decode_headers(block)
      bytes = block.b
      pos = 0
      headers = []

      while pos < bytes.bytesize
        b = bytes.getbyte(pos)
        if (b & 0x80) != 0
          idx, pos = decode_int(bytes, pos, 7)
          headers << lookup_index(idx)
        elsif (b & 0x40) != 0
          name_idx, pos = decode_int(bytes, pos, 6)
          name, pos = name_idx.zero? ? decode_str(bytes, pos) : [lookup_index(name_idx)[0], pos]
          value, pos = decode_str(bytes, pos)
          entry_size = name.bytesize + value.bytesize + 32
          @dynamic_table.unshift([name, value])
          @dynamic_size += entry_size
          evict_dynamic!
          headers << [name, value]
        elsif (b & 0x20) != 0
          @max_table_size, pos = decode_int(bytes, pos, 5)
          evict_dynamic!
        else
          name_idx, pos = decode_int(bytes, pos, 4)
          name, pos = name_idx.zero? ? decode_str(bytes, pos) : [lookup_index(name_idx)[0], pos]
          value, pos = decode_str(bytes, pos)
          headers << [name, value]
        end
      end

      headers
    end

    private

    def encode_int(value, prefix_bits, prefix_mask)
      max_prefix = (1 << prefix_bits) - 1
      if value < max_prefix
        [prefix_mask | value].pack("C")
      else
        out = [prefix_mask | max_prefix].pack("C")
        rem = value - max_prefix
        while rem >= 128
          out << ((rem & 0x7f) | 0x80)
          rem >>= 7
        end
        out << rem
        out
      end
    end

    def encode_str(str)
      raw = str.b
      encode_int(raw.bytesize, 7, 0x00) + raw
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
      len, pos = decode_int(bytes, pos, 7)
      raw = bytes.byteslice(pos, len)
      [raw.force_encoding(Encoding::UTF_8), pos + len]
    end

    def lookup_index(idx)
      if idx < STATIC_TABLE.length
        STATIC_TABLE[idx]
      else
        @dynamic_table[idx - STATIC_TABLE.length]
      end
    end

    def evict_dynamic!
      while @dynamic_size > @max_table_size && !@dynamic_table.empty?
        old_name, old_val = @dynamic_table.pop
        @dynamic_size -= (old_name.bytesize + old_val.bytesize + 32)
      end
    end
  end

  class MiniH2Client
    PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    FRAME_DATA = 0x0
    FRAME_HEADERS = 0x1
    FRAME_SETTINGS = 0x4
    FRAME_PING = 0x6
    FRAME_GOAWAY = 0x7
    FRAME_WINDOW_UPDATE = 0x8
    FRAME_CONTINUATION = 0x9

    FLAG_END_STREAM = 0x1
    FLAG_ACK = 0x1
    FLAG_END_HEADERS = 0x4

    def self.connect(host, port, tls: false, timeout: 5.0)
      raw_sock = TCPSocket.new(host, port)
      raw_sock.binmode
      raw_sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

      sock = if tls
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
        ctx.alpn_protocols = ["h2"]
        ssl = OpenSSL::SSL::SSLSocket.new(raw_sock, ctx)
        ssl.sync_close = true
        ssl.connect
        raise "ALPN did not negotiate h2 (got #{ssl.alpn_protocol.inspect})" unless ssl.alpn_protocol == "h2"

        ssl
      else
        raw_sock
      end

      client = new(sock)
      client.handshake!(timeout: timeout)
      client
    rescue StandardError
      (sock || raw_sock)&.close
      raise
    end

    def initialize(sock)
      @sock = sock
      @hpack = MiniHpack.new
      @closed = false
    end

    def handshake!(timeout: 5.0)
      @sock.write(PREFACE)
      send_frame(FRAME_SETTINGS, 0, 0)
      deadline = now + timeout
      loop do
        frame = read_frame(timeout: deadline - now)
        raise "EOF during H2 handshake" unless frame

        if frame[:type] == FRAME_SETTINGS && (frame[:flags] & FLAG_ACK).zero?
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0)
          return
        elsif frame[:type] == FRAME_PING && (frame[:flags] & FLAG_ACK).zero?
          send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload])
        end
      end
    end

    def send_frame(type, flags, stream_id, payload = "".b)
      raw = payload.b
      hdr = [raw.bytesize].pack("N").byteslice(1, 3) + [type, flags, stream_id & 0x7fffffff].pack("CCN")
      @sock.write(hdr + raw)
      @sock.flush
    end

    def read_frame(timeout: 5.0)
      hdr = read_exact(9, timeout: timeout)
      return nil unless hdr

      len = ("\x00".b + hdr.byteslice(0, 3)).unpack1("N")
      type, flags, raw_sid = hdr.byteslice(3, 6).unpack("CCN")
      payload = len.positive? ? read_exact(len, timeout: timeout) : "".b
      raise "EOF reading H2 payload" unless payload

      { type: type, flags: flags, stream_id: raw_sid & 0x7fffffff, payload: payload }
    end

    def send_request_with_trailers(stream_id, method:, path:, scheme:, trailers:, body: nil, headers: {},
                                   trailer_end_stream: true, split_continuation: false)
      head_pairs = [
        [":method", method],
        [":path", path],
        [":scheme", scheme],
        [":authority", "127.0.0.1"]
      ]
      headers.each { |k, v| head_pairs << [k.to_s.downcase, v.to_s] }
      send_frame(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, @hpack.encode_headers(head_pairs))

      send_frame(FRAME_DATA, 0, stream_id, body.b) unless body.nil?

      tr_block = @hpack.encode_headers(trailers)
      tr_flags = trailer_end_stream ? FLAG_END_STREAM : 0
      if split_continuation && tr_block.bytesize >= 2
        split = tr_block.bytesize / 2
        send_frame(FRAME_HEADERS, tr_flags, stream_id, tr_block.byteslice(0, split))
        send_frame(FRAME_CONTINUATION, FLAG_END_HEADERS, stream_id, tr_block.byteslice(split, tr_block.bytesize - split))
      else
        send_frame(FRAME_HEADERS, tr_flags | FLAG_END_HEADERS, stream_id, tr_block)
      end
    end

    def send_get(stream_id, path, scheme: "http")
      head_pairs = [
        [":method", "GET"],
        [":path", path],
        [":scheme", scheme],
        [":authority", "127.0.0.1"]
      ]
      send_frame(FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, stream_id, @hpack.encode_headers(head_pairs))
    end

    def read_stream_with_trailers(stream_id, timeout: 5.0)
      result = {
        status: nil,
        headers: [],
        trailers: [],
        body: (+"").b,
        frame_order: [],
        end_stream: false
      }
      pending_hdr = nil
      saw_initial_headers = false
      deadline = now + timeout

      until result[:end_stream]
        frame = read_frame(timeout: deadline - now)
        raise "EOF waiting for H2 stream #{stream_id}" unless frame

        case frame[:type]
        when FRAME_SETTINGS
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0) if (frame[:flags] & FLAG_ACK).zero?
        when FRAME_PING
          send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload]) if (frame[:flags] & FLAG_ACK).zero?
        when FRAME_GOAWAY
          last_sid, err = frame[:payload].unpack("NN")
          raise "unexpected GOAWAY sid=#{last_sid} err=#{err}"
        when FRAME_HEADERS
          next unless frame[:stream_id] == stream_id

          pending_hdr = (+"").b << frame[:payload]
          if (frame[:flags] & FLAG_END_HEADERS) != 0
            decoded = @hpack.decode_headers(pending_hdr)
            pending_hdr = nil
            if saw_initial_headers
              result[:frame_order] << :trailers
              result[:trailers].concat(decoded)
            else
              saw_initial_headers = true
              result[:frame_order] << :headers
              decoded.each do |k, v|
                result[:status] = v if k == ":status"
                result[:headers] << [k, v]
              end
            end
          end
          result[:end_stream] = true if (frame[:flags] & FLAG_END_STREAM) != 0
        when FRAME_CONTINUATION
          next unless frame[:stream_id] == stream_id && pending_hdr

          pending_hdr << frame[:payload]
          if (frame[:flags] & FLAG_END_HEADERS) != 0
            decoded = @hpack.decode_headers(pending_hdr)
            pending_hdr = nil
            if saw_initial_headers
              result[:frame_order] << :trailers
              result[:trailers].concat(decoded)
            else
              saw_initial_headers = true
              result[:frame_order] << :headers
              decoded.each do |k, v|
                result[:status] = v if k == ":status"
                result[:headers] << [k, v]
              end
            end
          end
        when FRAME_DATA
          next unless frame[:stream_id] == stream_id

          result[:frame_order] << :data
          result[:body] << frame[:payload]
          unless frame[:payload].empty?
            send_frame(FRAME_WINDOW_UPDATE, 0, 0, [frame[:payload].bytesize].pack("N"))
            send_frame(FRAME_WINDOW_UPDATE, 0, stream_id, [frame[:payload].bytesize].pack("N"))
          end
          result[:end_stream] = true if (frame[:flags] & FLAG_END_STREAM) != 0
        end
      end

      result
    end

    def wait_for_goaway(timeout: 5.0)
      deadline = now + timeout
      loop do
        frame = read_frame(timeout: deadline - now)
        return nil unless frame

        if frame[:type] == FRAME_GOAWAY
          last_sid, err_code = frame[:payload].unpack("NN")
          return { last_stream_id: last_sid & 0x7fffffff, error_code: err_code }
        end
      end
    end

    def close
      return if @closed

      @closed = true
      send_frame(FRAME_GOAWAY, 0, 0, [0, 0].pack("NN")) rescue nil
      @sock.close unless @sock.closed?
    end

    private

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def read_exact(n, timeout:)
      buf = (+"").b
      deadline = now + timeout
      while buf.bytesize < n
        rem = deadline - now
        raise "read timeout waiting for #{n} bytes" if rem <= 0

        chunk = @sock.read_nonblock(n - buf.bytesize, exception: false)
        return nil if chunk.nil?

        if chunk == :wait_readable
          IO.select([@sock], nil, nil, rem)
          next
        elsif chunk == :wait_writable
          IO.select(nil, [@sock], nil, rem)
          next
        end
        buf << chunk
      end
      buf
    end
  end

  def generate_self_signed_cert(dir)
    key = OpenSSL::PKey::EC.generate("prime256v1")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.parse("/CN=127.0.0.1")
    cert.issuer = cert.subject
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1,DNS:localhost"))
    cert.sign(key, OpenSSL::Digest::SHA256.new)

    cert_path = File.join(dir, "cert.pem")
    key_path = File.join(dir, "key.pem")
    File.write(cert_path, cert.to_pem)
    File.write(key_path, key.to_pem)
    [cert_path, key_path]
  end

  def read_h1_chunked_response(sock)
    raw = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
    until raw.include?("\r\n\r\n")
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "timeout reading headers" if rem <= 0
      IO.select([sock], nil, nil, rem)
      chunk = sock.read_nonblock(4096, exception: false)
      next if chunk == :wait_readable
      raise "EOF before headers" if chunk.nil?
      raw << chunk
    end

    head_raw, rest = raw.split("\r\n\r\n", 2)
    head_lines = head_raw.split("\r\n")
    status_line = head_lines.shift
    headers = head_lines.each_with_object({}) do |line, h|
      k, v = line.split(":", 2)
      h[k.downcase] = v.strip
    end

    if headers["transfer-encoding"]&.downcase == "chunked"
      buf = rest.b
      body = (+"").b
      loop do
        until buf.include?("\r\n")
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise "timeout reading chunk size" if rem <= 0
          IO.select([sock], nil, nil, rem)
          more = sock.read_nonblock(4096, exception: false)
          next if more == :wait_readable
          raise "EOF reading chunk size" if more.nil?
          buf << more
        end
        size_line, after_size = buf.split("\r\n", 2)
        chunk_len = size_line.split(";", 2).first.strip.to_i(16)
        buf = after_size
        break if chunk_len.zero?

        while buf.bytesize < chunk_len + 2
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise "timeout reading chunk data" if rem <= 0
          IO.select([sock], nil, nil, rem)
          more = sock.read_nonblock(4096, exception: false)
          next if more == :wait_readable
          raise "EOF reading chunk data" if more.nil?
          buf << more
        end
        body << buf.byteslice(0, chunk_len)
        buf = buf.byteslice(chunk_len + 2, buf.bytesize - chunk_len - 2)
      end

      trailers = {}
      loop do
        until buf.include?("\r\n")
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise "timeout reading trailer line" if rem <= 0
          IO.select([sock], nil, nil, rem)
          more = sock.read_nonblock(4096, exception: false)
          next if more == :wait_readable
          raise "EOF reading trailer line" if more.nil?
          buf << more
        end
        line, after = buf.split("\r\n", 2)
        buf = after
        break if line.empty?

        k, v = line.split(":", 2)
        trailers[k.downcase] = trailers.key?(k.downcase) ? "#{trailers[k.downcase]}, #{v.strip}" : v.strip
      end
      return { status_line: status_line, headers: headers, body: body, trailers: trailers }
    end

    cl = Integer(headers.fetch("content-length", "0"))
    buf = rest.b
    while buf.bytesize < cl
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "timeout reading fixed body" if rem <= 0
      IO.select([sock], nil, nil, rem)
      more = sock.read_nonblock(4096, exception: false)
      next if more == :wait_readable
      raise "EOF reading fixed body" if more.nil?
      buf << more
    end
    { status_line: status_line, headers: headers, body: buf.byteslice(0, cl), trailers: {} }
  end

  def test_http11_request_and_response_trailers_under_rack_lint_and_streaming
    %i[ractor threaded].each do |mode|
      lint_app = Rack::Lint.new(TrailersApp.new)
      server = Ferrox::Server.new(lint_app, port: 0, workers: 2, mode: mode).start
      begin
        TCPSocket.open("127.0.0.1", server.port) do |sock|
          sock.binmode
          # 1. Chunked POST with trailers (including duplicates, forbidden fields, underscore key)
          req1 = [
            "POST /req-trailers HTTP/1.1",
            "Host: 127.0.0.1:#{server.port}",
            "Trailer: X-Checksum, X-Trace-Id",
            "Transfer-Encoding: chunked",
            "",
            "6",
            "hello-",
            "5",
            "world",
            "0",
            "X-Checksum: sha256=1234",
            "X-Trace-Id: t-1",
            "X-Trace-Id: t-2",
            "Host: evil.example",
            "Cookie: injected=1",
            "Content-Length: 999",
            "X_Bad: underscore",
            "",
            ""
          ].join("\r\n")
          sock.write(req1)

          res1 = read_h1_chunked_response(sock)
          assert_match(/\AHTTP\/1\.1 200\b/, res1[:status_line])
          parsed = JSON.parse(res1[:body])
          assert_equal "hello-world", parsed["body"]
          assert_equal(
            { "x-checksum" => "sha256=1234", "x-trace-id" => "t-1, t-2", "x_bad" => "underscore" },
            parsed["trailers"],
            "mode=#{mode}"
          )
          assert_equal "sha256=1234", parsed["http_x_checksum"]
          assert_equal "t-1, t-2", parsed["http_x_trace_id"]
          refute parsed["has_http_x_bad"], "underscore trailer must not map to HTTP_*"
          assert_equal "127.0.0.1:#{server.port}", parsed["http_host"]
          refute parsed["has_http_cookie"]
          assert_nil parsed["content_length"]

          # 2. Same keep-alive socket: buffered response trailers via env["rack.response_trailers"]
          sock.write("GET /resp-buffered HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")
          res2 = read_h1_chunked_response(sock)
          assert_match(/\AHTTP\/1\.1 200\b/, res2[:status_line])
          assert_equal "chunked", res2[:headers]["transfer-encoding"]
          refute res2[:headers].key?("content-length"), "must strip content-length when sending trailers"
          assert_equal "hello", res2[:body]
          assert_equal(
            { "x-digest" => "sha256=deadbeef", "server-timing" => "db;dur=4" },
            res2[:trailers]
          )

          # 3. Same socket: HEAD request & 204 No Content cleanly omit trailers
          sock.write("HEAD /resp-buffered HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")
          head_raw = (+"").b
          until head_raw.include?("\r\n\r\n")
            IO.select([sock], nil, nil, 5.0)
            c = sock.read_nonblock(4096, exception: false)
            next if c == :wait_readable
            head_raw << c
          end
          assert_match(/\AHTTP\/1\.1 200\b/, head_raw)
          assert_match(/content-length: 5/i, head_raw)
          refute_match(/transfer-encoding: chunked/i, head_raw)

          sock.write("GET /resp-204 HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\n\r\n")
          raw_204 = (+"").b
          until raw_204.include?("\r\n\r\n")
            IO.select([sock], nil, nil, 5.0)
            c = sock.read_nonblock(4096, exception: false)
            next if c == :wait_readable
            raw_204 << c
          end
          assert_match(/\AHTTP\/1\.1 204\b/, raw_204)
          refute_match(/transfer-encoding/i, raw_204)
        end

        # 4. HTTP/1.0 client does not receive chunked transfer-encoding / trailers
        TCPSocket.open("127.0.0.1", server.port) do |sock|
          sock.write("GET /resp-buffered HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
          raw_10 = sock.read
          assert_match(/\AHTTP\/1\.1 200\b/, raw_10)
          refute_match(/transfer-encoding/i, raw_10)
          assert raw_10.end_with?("\r\n\r\nhello")
        end
      ensure
        server.stop
      end

      # 5. Streaming response trailers: body.trailers, callable ResponseStream#write_trailers, partial hijack close(trailers:)
      stream_server = Ferrox::Server.new(TrailersApp.new, port: 0, workers: 2, mode: mode).start
      begin
        TCPSocket.open("127.0.0.1", stream_server.port) do |sock|
          sock.binmode

          sock.write("GET /resp-enum HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          enum_res = read_h1_chunked_response(sock)
          assert_equal "chunk-1|chunk-2", enum_res[:body]
          expected_sha = Digest::SHA256.hexdigest("chunk-1|chunk-2")
          assert_equal(
            { "x-sha256" => expected_sha, "server-timing" => "stream;dur=9" },
            enum_res[:trailers],
            "mode=#{mode}"
          )

          sock.write("GET /resp-callable HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          call_res = read_h1_chunked_response(sock)
          assert_equal "part-a|part-b", call_res[:body]
          assert_equal({ "x-callable" => "done" }, call_res[:trailers], "mode=#{mode}")

          sock.write("GET /resp-partial-hijack HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
          hijack_res = read_h1_chunked_response(sock)
          assert_equal "hijack-body", hijack_res[:body]
          assert_equal(
            { "x-step" => "one", "x-hijack-sig" => "ok" },
            hijack_res[:trailers],
            "mode=#{mode}"
          )
        end
      ensure
        stream_server.stop
      end
    end
  end

  def test_http2_h2c_and_tls_alpn_request_and_response_trailers
    dir = Dir.mktmpdir("ferrox-h2-trailers")
    cert_path, key_path = generate_self_signed_cert(dir)

    %i[ractor threaded].each do |mode|
      lint_app = Rack::Lint.new(TrailersApp.new)
      h2c_server = Ferrox::Server.new(lint_app, port: 0, workers: 2, mode: mode).start
      tls_server = Ferrox::Server.new(
        TrailersApp.new,
        port: 0,
        workers: 2,
        mode: mode,
        tls_cert: cert_path,
        tls_key: key_path
      ).start

      begin
        # A. Cleartext h2c with Rack::Lint (incoming request trailers + buffered outgoing trailers)
        h2c = MiniH2Client.connect("127.0.0.1", h2c_server.port, tls: false)
        h2c.send_request_with_trailers(
          1,
          method: "POST",
          path: "/req-trailers",
          scheme: "http",
          headers: { "trailer" => "x-checksum, x-trace-id" },
          body: "h2-body",
          trailers: [["x-checksum", "sha256=h2"], ["host", "blocked"], ["x-trace-id", "tr-1"], ["x-trace-id", "tr-2"]],
          split_continuation: true
        )
        r1 = h2c.read_stream_with_trailers(1)
        assert_equal "200", r1[:status]
        p1 = JSON.parse(r1[:body])
        assert_equal "h2-body", p1["body"]
        assert_equal "HTTP/2", p1["proto"]
        assert_equal "http", p1["scheme"]
        assert_equal({ "x-checksum" => "sha256=h2", "x-trace-id" => "tr-1, tr-2" }, p1["trailers"])
        assert_equal "sha256=h2", p1["http_x_checksum"]
        assert_equal "tr-1, tr-2", p1["http_x_trace_id"]

        h2c.send_get(3, "/resp-buffered", scheme: "http")
        r3 = h2c.read_stream_with_trailers(3)
        assert_equal "200", r3[:status]
        assert_equal "hello", r3[:body]
        assert_equal %i[headers data trailers], r3[:frame_order], "mode=#{mode}"
        assert_equal [["x-digest", "sha256=deadbeef"], ["server-timing", "db;dur=4"]], r3[:trailers]
        h2c.close

        # B. TLS ALPN h2 (incoming request trailers + enumerable body.trailers + callable + partial hijack)
        h2s = MiniH2Client.connect("127.0.0.1", tls_server.port, tls: true)
        h2s.send_request_with_trailers(
          1,
          method: "POST",
          path: "/req-trailers",
          scheme: "https",
          body: "tls-body",
          trailers: [["x-checksum", "sha256=tls"]]
        )
        s1 = h2s.read_stream_with_trailers(1)
        assert_equal "200", s1[:status]
        ps1 = JSON.parse(s1[:body])
        assert_equal "https", ps1["scheme"]
        assert_equal({ "x-checksum" => "sha256=tls" }, ps1["trailers"])

        h2s.send_get(3, "/resp-enum", scheme: "https")
        s3 = h2s.read_stream_with_trailers(3)
        assert_equal "chunk-1|chunk-2", s3[:body]
        assert_equal :trailers, s3[:frame_order].last
        assert_equal(
          [["x-sha256", Digest::SHA256.hexdigest("chunk-1|chunk-2")], ["server-timing", "stream;dur=9"]],
          s3[:trailers]
        )

        h2s.send_get(5, "/resp-callable", scheme: "https")
        s5 = h2s.read_stream_with_trailers(5)
        assert_equal "part-a|part-b", s5[:body]
        assert_equal :trailers, s5[:frame_order].last
        assert_equal [["x-callable", "done"]], s5[:trailers]

        h2s.send_get(7, "/resp-partial-hijack", scheme: "https")
        s7 = h2s.read_stream_with_trailers(7)
        assert_equal "hijack-body", s7[:body]
        assert_equal :trailers, s7[:frame_order].last
        assert_equal [["x-step", "one"], ["x-hijack-sig", "ok"]], s7[:trailers]
        h2s.close

        # C. Protocol error: trailing HEADERS without FLAG_END_STREAM or with pseudo-header triggers GOAWAY(PROTOCOL_ERROR)
        bad_h2 = MiniH2Client.connect("127.0.0.1", h2c_server.port, tls: false)
        bad_h2.send_request_with_trailers(
          1,
          method: "POST",
          path: "/req-trailers",
          scheme: "http",
          body: "abc",
          trailers: [["x-k", "v"]],
          trailer_end_stream: false
        )
        goaway = bad_h2.wait_for_goaway
        refute_nil goaway
        assert_equal 1, goaway[:error_code]
        bad_h2.close

        pseudo_h2 = MiniH2Client.connect("127.0.0.1", h2c_server.port, tls: false)
        pseudo_h2.send_request_with_trailers(
          1,
          method: "POST",
          path: "/req-trailers",
          scheme: "http",
          body: "abc",
          trailers: [[":status", "200"]],
          trailer_end_stream: true
        )
        goaway2 = pseudo_h2.wait_for_goaway
        refute_nil goaway2
        assert_equal 1, goaway2[:error_code]
        pseudo_h2.close
      ensure
        h2c_server.stop
        tls_server.stop
      end
    end
  ensure
    FileUtils.remove_entry(dir) if dir && File.directory?(dir)
  end
end
