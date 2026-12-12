# frozen_string_literal: true

require "test_helper"
require "rack/lint"
require "openssl"
require "digest"
require "open3"
require "tmpdir"
require "fileutils"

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

class Http2Test < Minitest::Test
  # Minimal RFC 7541 static + dynamic table HPACK encoder/decoder (uncompressed strings).
  class HpackCodec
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

      name = pair[0]
      map[name] ||= idx
    end.freeze

    def initialize(max_table_size: 4096)
      @max_table_size = max_table_size
      @dynamic_table = []
      @dynamic_size = 0
    end

    def encode_headers(pairs)
      out = (+"").b
      pairs.each do |name, value|
        n = name.to_s.downcase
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
          # Indexed Header Field Representation
          idx, pos = decode_int(bytes, pos, 7)
          headers << lookup_index(idx)
        elsif (b & 0x40) != 0
          # Literal Header Field with Incremental Indexing
          name_idx, pos = decode_int(bytes, pos, 6)
          name, pos = name_idx.zero? ? decode_str(bytes, pos) : [lookup_index(name_idx)[0], pos]
          value, pos = decode_str(bytes, pos)
          add_dynamic(name, value)
          headers << [name, value]
        elsif (b & 0x20) != 0
          # Dynamic Table Size Update
          new_size, pos = decode_int(bytes, pos, 5)
          @max_table_size = new_size
          evict_dynamic!
        else
          # Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx)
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
        raise "truncated HPACK integer" if pos >= bytes.bytesize

        b = bytes.getbyte(pos)
        pos += 1
        val += (b & 0x7f) << shift
        break if (b & 0x80).zero?

        shift += 7
      end
      [val, pos]
    end

    def decode_str(bytes, pos)
      raise "truncated HPACK string" if pos >= bytes.bytesize

      huffman = (bytes.getbyte(pos) & 0x80) != 0
      len, pos = decode_int(bytes, pos, 7)
      raise "truncated HPACK string payload" if pos + len > bytes.bytesize

      raw = bytes.byteslice(pos, len)
      raise "unexpected Huffman-encoded HPACK string" if huffman

      [raw.force_encoding(Encoding::UTF_8), pos + len]
    end

    def lookup_index(idx)
      raise "invalid HPACK index 0" if idx <= 0

      if idx < STATIC_TABLE.length
        STATIC_TABLE[idx]
      else
        dyn_idx = idx - STATIC_TABLE.length
        entry = @dynamic_table[dyn_idx]
        raise "HPACK index out of bounds: #{idx}" unless entry

        entry
      end
    end

    def add_dynamic(name, value)
      entry_size = name.bytesize + value.bytesize + 32
      @dynamic_table.unshift([name, value])
      @dynamic_size += entry_size
      evict_dynamic!
    end

    def evict_dynamic!
      while @dynamic_size > @max_table_size && !@dynamic_table.empty?
        old_name, old_val = @dynamic_table.pop
        @dynamic_size -= (old_name.bytesize + old_val.bytesize + 32)
      end
    end
  end

  # Pure-Ruby HTTP/2 cleartext (h2c prior knowledge) frame client over a single TCPSocket.
  class H2Client
    PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    FRAME_DATA = 0x0
    FRAME_HEADERS = 0x1
    FRAME_RST_STREAM = 0x3
    FRAME_SETTINGS = 0x4
    FRAME_PING = 0x6
    FRAME_GOAWAY = 0x7
    FRAME_WINDOW_UPDATE = 0x8
    FRAME_CONTINUATION = 0x9

    FLAG_END_STREAM = 0x1
    FLAG_ACK = 0x1
    FLAG_END_HEADERS = 0x4
    FLAG_PADDED = 0x8
    FLAG_PRIORITY = 0x20

    attr_reader :server_settings

    def self.connect(host, port, timeout: 5.0)
      sock = TCPSocket.new(host, port)
      sock.binmode
      sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      client = new(sock)
      client.handshake!(timeout: timeout)
      client
    rescue StandardError
      sock&.close
      raise
    end

    def initialize(sock)
      @sock = sock
      @hpack = HpackCodec.new
      @server_settings = {}
      @closed = false
    end

    def handshake!(timeout: 5.0)
      @sock.write(PREFACE)
      send_frame(FRAME_SETTINGS, 0, 0)

      deadline = monotonic_now + timeout
      got_server_settings = false
      until got_server_settings
        rem = deadline - monotonic_now
        raise "timed out waiting for server HTTP/2 SETTINGS" if rem <= 0

        frame = read_frame(timeout: rem)
        raise "EOF during HTTP/2 handshake" unless frame

        case frame[:type]
        when FRAME_SETTINGS
          if (frame[:flags] & FLAG_ACK).zero?
            @server_settings = parse_settings(frame[:payload])
            send_frame(FRAME_SETTINGS, FLAG_ACK, 0)
            got_server_settings = true
          end
        when FRAME_WINDOW_UPDATE
          # Initial connection window update from server is expected.
          nil
        when FRAME_PING
          send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload]) if (frame[:flags] & FLAG_ACK).zero?
        end
      end
    end

    def send_frame(type, flags, stream_id, payload = "".b)
      raw = payload.b
      len = raw.bytesize
      hdr = [len].pack("N").byteslice(1, 3) + [type, flags, stream_id & 0x7fffffff].pack("CCN")
      @sock.write(hdr + raw)
    end

    def read_frame(timeout: 5.0)
      hdr = read_exact(9, timeout: timeout)
      return nil unless hdr

      len = ("\x00".b + hdr.byteslice(0, 3)).unpack1("N")
      type, flags, raw_sid = hdr.byteslice(3, 6).unpack("CCN")
      stream_id = raw_sid & 0x7fffffff
      payload = len.positive? ? read_exact(len, timeout: timeout) : "".b
      raise "EOF reading HTTP/2 frame payload" unless payload

      { type: type, flags: flags, stream_id: stream_id, payload: payload }
    end

    def send_ping(opaque_8_bytes, timeout: 5.0)
      payload = opaque_8_bytes.b
      raise ArgumentError, "PING payload must be 8 bytes" unless payload.bytesize == 8

      send_frame(FRAME_PING, 0, 0, payload)
      deadline = monotonic_now + timeout
      loop do
        rem = deadline - monotonic_now
        raise "timed out waiting for PING ACK" if rem <= 0

        frame = read_frame(timeout: rem)
        raise "EOF waiting for PING ACK" unless frame

        case frame[:type]
        when FRAME_PING
          return frame[:payload] if (frame[:flags] & FLAG_ACK) != 0
        when FRAME_SETTINGS
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0) if (frame[:flags] & FLAG_ACK).zero?
        end
      end
    end

    def send_window_update(stream_id, increment)
      send_frame(FRAME_WINDOW_UPDATE, 0, stream_id, [increment & 0x7fffffff].pack("N"))
    end

    def send_request(stream_id, method:, path:, scheme: "http", authority: "127.0.0.1", headers: {}, body: nil)
      pairs = [
        [":method", method.to_s.upcase],
        [":path", path],
        [":scheme", scheme],
        [":authority", authority]
      ]
      headers.each { |k, v| pairs << [k.to_s.downcase, v.to_s] }

      hpack_block = @hpack.encode_headers(pairs)
      flags = FLAG_END_HEADERS
      flags |= FLAG_END_STREAM if body.nil?
      send_frame(FRAME_HEADERS, flags, stream_id, hpack_block)

      return unless body

      raw = body.b
      if raw.empty?
        send_frame(FRAME_DATA, FLAG_END_STREAM, stream_id, "".b)
        return
      end

      offset = 0
      chunk_limit = 16_384
      while offset < raw.bytesize
        chunk = raw.byteslice(offset, chunk_limit)
        offset += chunk.bytesize
        data_flags = offset >= raw.bytesize ? FLAG_END_STREAM : 0
        send_frame(FRAME_DATA, data_flags, stream_id, chunk)
      end
    end

    def collect_responses(stream_ids, auto_window_update: true, timeout: 5.0)
      streams = {}
      stream_ids.each do |sid|
        streams[sid] = {
          status: nil,
          headers: [],
          body: (+"").b,
          end_stream: false,
          rst_error: nil
        }
      end
      completion_order = []
      pending_header_blocks = {}

      deadline = monotonic_now + timeout
      until streams.values.all? { |s| s[:end_stream] || !s[:rst_error].nil? }
        rem = deadline - monotonic_now
        raise "timed out waiting for HTTP/2 responses on streams #{stream_ids.inspect}" if rem <= 0

        frame = read_frame(timeout: rem)
        raise "EOF waiting for HTTP/2 responses" unless frame

        sid = frame[:stream_id]
        case frame[:type]
        when FRAME_SETTINGS
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0) if (frame[:flags] & FLAG_ACK).zero?
        when FRAME_PING
          send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload]) if (frame[:flags] & FLAG_ACK).zero?
        when FRAME_HEADERS
          fragment = extract_header_fragment(frame)
          pending_header_blocks[sid] = (+"").b << fragment
          if (frame[:flags] & FLAG_END_HEADERS) != 0
            apply_header_block(streams[sid], pending_header_blocks.delete(sid))
          end
          if (frame[:flags] & FLAG_END_STREAM) != 0 && streams[sid] && !streams[sid][:end_stream]
            streams[sid][:end_stream] = true
            completion_order << sid
          end
        when FRAME_CONTINUATION
          pending_header_blocks[sid] ||= (+"").b
          pending_header_blocks[sid] << frame[:payload]
          if (frame[:flags] & FLAG_END_HEADERS) != 0
            apply_header_block(streams[sid], pending_header_blocks.delete(sid))
          end
        when FRAME_DATA
          data = extract_data_payload(frame)
          if streams[sid]
            streams[sid][:body] << data
            if auto_window_update && data.bytesize.positive?
              send_window_update(0, data.bytesize)
              send_window_update(sid, data.bytesize)
            end
            if (frame[:flags] & FLAG_END_STREAM) != 0 && !streams[sid][:end_stream]
              streams[sid][:end_stream] = true
              completion_order << sid
            end
          end
        when FRAME_RST_STREAM
          err_code = frame[:payload].unpack1("N")
          if streams[sid]
            streams[sid][:rst_error] = err_code
            completion_order << sid
          end
        when FRAME_GOAWAY
          last_sid, err_code = frame[:payload].unpack("NN")
          raise "received GOAWAY last_stream=#{last_sid & 0x7fffffff} error=#{err_code}" if err_code != 0
        end
      end

      [streams, completion_order]
    end

    def read_until_bytes_received(stream_id, target_bytes, timeout: 5.0)
      body = (+"").b
      headers = []
      status = nil
      end_stream = false
      pending_hdr = nil
      deadline = monotonic_now + timeout

      while body.bytesize < target_bytes && !end_stream
        rem = deadline - monotonic_now
        raise "timed out waiting for #{target_bytes} bytes (got #{body.bytesize})" if rem <= 0

        frame = read_frame(timeout: rem)
        raise "EOF waiting for DATA frame" unless frame

        case frame[:type]
        when FRAME_SETTINGS
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0) if (frame[:flags] & FLAG_ACK).zero?
        when FRAME_PING
          send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload]) if (frame[:flags] & FLAG_ACK).zero?
        when FRAME_HEADERS
          next unless frame[:stream_id] == stream_id

          pending_hdr = (+"").b << extract_header_fragment(frame)
          if (frame[:flags] & FLAG_END_HEADERS) != 0
            decoded = @hpack.decode_headers(pending_hdr)
            pending_hdr = nil
            decoded.each do |k, v|
              status = v if k == ":status"
              headers << [k, v]
            end
          end
          end_stream = true if (frame[:flags] & FLAG_END_STREAM) != 0
        when FRAME_CONTINUATION
          next unless frame[:stream_id] == stream_id && pending_hdr

          pending_hdr << frame[:payload]
          if (frame[:flags] & FLAG_END_HEADERS) != 0
            decoded = @hpack.decode_headers(pending_hdr)
            pending_hdr = nil
            decoded.each do |k, v|
              status = v if k == ":status"
              headers << [k, v]
            end
          end
        when FRAME_DATA
          next unless frame[:stream_id] == stream_id

          body << extract_data_payload(frame)
          end_stream = true if (frame[:flags] & FLAG_END_STREAM) != 0
        when FRAME_RST_STREAM
          raise "unexpected RST_STREAM #{frame[:payload].unpack1("N")}" if frame[:stream_id] == stream_id
        end
      end

      { status: status, headers: headers, body: body, end_stream: end_stream }
    end

    def close
      return if @closed

      @closed = true
      begin
        send_frame(FRAME_GOAWAY, 0, 0, [0, 0].pack("NN"))
      rescue IOError, SystemCallError
        nil
      end
      @sock.close unless @sock.closed?
    end

    private

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def read_exact(n, timeout:)
      buf = (+"").b
      deadline = monotonic_now + timeout
      while buf.bytesize < n
        rem = deadline - monotonic_now
        raise "read timeout after #{timeout}s (wanted #{n}, got #{buf.bytesize})" if rem <= 0

        ready = IO.select([@sock], nil, nil, rem)
        raise "select timeout waiting for #{n} bytes" unless ready

        chunk = @sock.read_nonblock(n - buf.bytesize, exception: false)
        return nil if chunk.nil?
        next if chunk == :wait_readable

        buf << chunk
      end
      buf
    end

    def parse_settings(payload)
      settings = {}
      offset = 0
      while offset + 6 <= payload.bytesize
        id, val = payload.byteslice(offset, 6).unpack("nN")
        settings[id] = val
        offset += 6
      end
      settings
    end

    def extract_header_fragment(frame)
      payload = frame[:payload]
      flags = frame[:flags]
      offset = 0
      pad_len = 0

      if (flags & FLAG_PADDED) != 0
        pad_len = payload.getbyte(offset)
        offset += 1
      end
      offset += 5 if (flags & FLAG_PRIORITY) != 0

      frag_len = payload.bytesize - offset - pad_len
      raise "invalid padded HEADERS frame" if frag_len < 0

      payload.byteslice(offset, frag_len)
    end

    def extract_data_payload(frame)
      payload = frame[:payload]
      return payload if (frame[:flags] & FLAG_PADDED).zero?

      pad_len = payload.getbyte(0)
      data_len = payload.bytesize - 1 - pad_len
      raise "invalid padded DATA frame" if data_len < 0

      payload.byteslice(1, data_len)
    end

    def apply_header_block(stream_state, block)
      return unless stream_state

      decoded = @hpack.decode_headers(block)
      decoded.each do |k, v|
        stream_state[:status] = v if k == ":status"
        stream_state[:headers] << [k, v]
      end
    end
  end

  # Ractor-shareable test Rack applications and helpers.
  class MultiplexAndFlowApp
    LARGE_PAYLOAD = ("0123456789abcdef" * 8192).b.freeze

    def call(env)
      case env["PATH_INFO"]
      when "/fast"
        [200, { "content-type" => "text/plain" }, ["fast:#{env["SERVER_PROTOCOL"]}:#{env["REQUEST_METHOD"]}"]]
      when "/slow"
        sleep 0.05
        [200, { "content-type" => "text/plain" }, ["slow:#{env["SERVER_PROTOCOL"]}:#{env["PATH_INFO"]}"]]
      when "/info"
        body = "proto=#{env["SERVER_PROTOCOL"]} scheme=#{env["rack.url_scheme"]} method=#{env["REQUEST_METHOD"]} path=#{env["PATH_INFO"]}"
        [200, { "content-type" => "text/plain" }, [body]]
      when "/echo"
        payload = env["rack.input"].read
        [200, { "content-type" => "text/plain" }, ["echo:#{env["SERVER_PROTOCOL"]}:#{payload}"]]
      when "/large"
        [200, { "content-type" => "application/octet-stream", "content-length" => LARGE_PAYLOAD.bytesize.to_s }, [LARGE_PAYLOAD]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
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

  class LintCallableStreamBody
    def call(stream)
      stream.write("stream-1\n")
      stream << "stream-2\n"
      stream.flush
      stream.close_write
    rescue Rack::Lint::LintError => e
      stream.write("LINT_ERROR: #{e.class}: #{e.message}\n") unless stream.closed?
    end

    def close
      nil
    end
  end

  class LintPartialHijackCallback
    def call(stream)
      stream.write("hijack-1\n")
      stream << "hijack-2\n"
      stream.flush
      stream.close_write
    rescue Rack::Lint::LintError => e
      stream.write("LINT_ERROR: #{e.class}: #{e.message}\n") unless stream.closed?
    end
  end

  class LintTestApp
    HIJACK_CB = Ractor.make_shareable(LintPartialHijackCallback.new.freeze)

    def call(env)
      case env["PATH_INFO"]
      when "/lint-get"
        [200, { "content-type" => "text/plain" }, ["lint-get:#{env["SERVER_PROTOCOL"]}"]]
      when "/lint-post"
        payload = env["rack.input"].read
        [200, { "content-type" => "text/plain" }, ["lint-post:#{payload}"]]
      when "/lint-stream"
        [200, { "content-type" => "text/plain" }, LintCallableStreamBody.new]
      when "/lint-hijack"
        [200, { "content-type" => "text/plain", "rack.hijack" => HIJACK_CB }, []]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  class CurlStreamBody
    def call(stream)
      stream.write("chunk-a\n")
      stream << "chunk-b\n"
      stream.write("chunk-c\n")
      stream.flush
      stream.close_write
    end

    def close
      nil
    end
  end

  class FileToPathBody
    def initialize(path)
      @path = path.freeze
    end

    def to_path
      @path
    end

    def each
      File.open(@path, "rb") do |f|
        while (chunk = f.read(16_384))
          yield chunk
        end
      end
    end

    def close
      nil
    end
  end

  class CurlIntegrationApp
    LARGE_PAYLOAD = ("0123456789abcdef" * 8192).b.freeze

    def initialize(file_path = nil)
      @file_path = file_path&.freeze
    end

    def call(env)
      case env["PATH_INFO"]
      when "/info"
        body = "proto=#{env["SERVER_PROTOCOL"]} scheme=#{env["rack.url_scheme"]} method=#{env["REQUEST_METHOD"]} path=#{env["PATH_INFO"]}"
        [200, { "content-type" => "text/plain" }, [body]]
      when "/echo"
        [200, { "content-type" => "text/plain" }, [env["rack.input"].read]]
      when "/large"
        [200, { "content-type" => "application/octet-stream", "content-length" => LARGE_PAYLOAD.bytesize.to_s }, [LARGE_PAYLOAD]]
      when "/stream"
        [200, { "content-type" => "text/plain" }, CurlStreamBody.new]
      when "/file"
        [200, { "content-type" => "application/octet-stream" }, FileToPathBody.new(@file_path)]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  def wait_for_idle_stats(server, timeout: 2.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      stats = server.stats
      return if stats[:in_flight_requests] == 0 && stats[:active_connections] == 0
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.01
    end
    stats = server.stats
    assert_equal 0, stats[:in_flight_requests]
    assert_equal 0, stats[:active_connections]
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

  def curl_supports_http2?
    out, status = Open3.capture2("curl", "--version")
    status.success? && (out.include?("nghttp2") || out.match?(/\bHTTP2\b/))
  rescue Errno::ENOENT
    false
  end

  def test_h2c_ping_and_multiplexing_in_ractor_mode
    server = Ferrox::Server.new(MultiplexAndFlowApp.new, port: 0, mode: :ractor).start
    client = nil
    begin
      client = H2Client.connect("127.0.0.1", server.port)

      ping_payload = "ferroxP1".b
      assert_equal ping_payload, client.send_ping(ping_payload)

      # Send 3 concurrent multiplexed requests on a single TCP connection.
      client.send_request(1, method: "GET", path: "/slow", authority: "127.0.0.1:#{server.port}")
      client.send_request(3, method: "GET", path: "/fast", authority: "127.0.0.1:#{server.port}")
      client.send_request(
        5,
        method: "POST",
        path: "/echo",
        authority: "127.0.0.1:#{server.port}",
        headers: { "content-type" => "text/plain" },
        body: "h2-multiplex-payload"
      )

      responses, order = client.collect_responses([1, 3, 5])

      assert_equal [1, 3, 5], order.sort
      assert_equal "200", responses[1][:status]
      assert_equal "slow:HTTP/2:/slow", responses[1][:body]
      assert_equal "200", responses[3][:status]
      assert_equal "fast:HTTP/2:GET", responses[3][:body]
      assert_equal "200", responses[5][:status]
      assert_equal "echo:HTTP/2:h2-multiplex-payload", responses[5][:body]
    ensure
      client&.close
      wait_for_idle_stats(server) if server
      server&.stop
    end
  end

  def test_h2c_large_128kib_flow_control_window_update
    server = Ferrox::Server.new(MultiplexAndFlowApp.new, port: 0, mode: :ractor).start
    client = nil
    begin
      client = H2Client.connect("127.0.0.1", server.port)
      client.send_request(1, method: "GET", path: "/large", authority: "127.0.0.1:#{server.port}")

      # Initial HTTP/2 flow-control window is 65,535 bytes; server must pause after sending 65,535 bytes.
      first_part = client.read_until_bytes_received(1, 65_535)
      assert_equal "200", first_part[:status]
      assert_equal 65_535, first_part[:body].bytesize
      refute first_part[:end_stream], "128 KiB response must not finish in initial 65,535-byte window"

      # Replenish both connection (stream 0) and stream 1 windows to receive the rest.
      client.send_window_update(0, 65_535)
      client.send_window_update(1, 65_535)

      rest, = client.collect_responses([1], auto_window_update: true)
      full_body = first_part[:body] + rest[1][:body]

      assert_equal 131_072, full_body.bytesize
      assert_equal Digest::SHA256.hexdigest(MultiplexAndFlowApp::LARGE_PAYLOAD), Digest::SHA256.hexdigest(full_body)
    ensure
      client&.close
      wait_for_idle_stats(server) if server
      server&.stop
    end
  end

  def test_rack_lint_and_streaming_partial_hijack_over_http2_ractor_and_threaded
    %i[ractor threaded].each do |mode|
      linted_app = LintGuardMiddleware.new(Rack::Lint.new(LintTestApp.new))
      server = Ferrox::Server.new(linted_app, port: 0, mode: mode).start
      client = nil
      begin
        client = H2Client.connect("127.0.0.1", server.port)

        client.send_request(1, method: "GET", path: "/lint-get", authority: "127.0.0.1:#{server.port}")
        client.send_request(
          3,
          method: "POST",
          path: "/lint-post",
          authority: "127.0.0.1:#{server.port}",
          headers: { "content-type" => "text/plain" },
          body: "lint-payload-#{mode}"
        )
        client.send_request(5, method: "GET", path: "/lint-stream", authority: "127.0.0.1:#{server.port}")
        client.send_request(7, method: "GET", path: "/lint-hijack", authority: "127.0.0.1:#{server.port}")

        responses, = client.collect_responses([1, 3, 5, 7])

        assert_equal "200", responses[1][:status], "mode=#{mode} GET failed: #{responses[1][:body]}"
        assert_equal "lint-get:HTTP/2", responses[1][:body]

        assert_equal "200", responses[3][:status], "mode=#{mode} POST failed: #{responses[3][:body]}"
        assert_equal "lint-post:lint-payload-#{mode}", responses[3][:body]

        assert_equal "200", responses[5][:status], "mode=#{mode} stream failed: #{responses[5][:body]}"
        assert_equal "stream-1\nstream-2\n", responses[5][:body]

        assert_equal "200", responses[7][:status], "mode=#{mode} partial hijack failed: #{responses[7][:body]}"
        assert_equal "hijack-1\nhijack-2\n", responses[7][:body]
      ensure
        client&.close
        wait_for_idle_stats(server) if server
        server&.stop
      end
    end
  end

  def test_curl_http2_alpn_tls_cors_and_http11_fallback
    skip "curl without HTTP/2 (nghttp2) support" unless curl_supports_http2?

    dir = Dir.mktmpdir("ferrox-h2-tls")
    server = nil
    begin
      cert_path, key_path = generate_self_signed_cert(dir)
      server = Ferrox::Server.new(
        CurlIntegrationApp.new,
        port: 0,
        mode: :ractor,
        tls_cert: cert_path,
        tls_key: key_path,
        cors: [{ origins: ["https://h2.example"], paths: ["/*"], methods: %i[get post], headers: :any }]
      ).start

      out, err, status = Open3.capture3(
        "curl", "-fsSk", "--http2", "-D", "-",
        "-H", "Origin: https://h2.example",
        "https://127.0.0.1:#{server.port}/info"
      )
      assert status.success?, "curl --http2 failed: #{err}"

      raw_headers, body = out.split(/\r\n\r\n/, 2)
      assert_match(/\AHTTP\/2 200\b/, raw_headers)
      assert_match(/^access-control-allow-origin:\s*https:\/\/h2\.example\r?$/i, raw_headers)
      assert_equal "proto=HTTP/2 scheme=https method=GET path=/info", body

      # Verify HTTP/1.1 ALPN fallback works on the same TLS listener.
      http = Net::HTTP.new("127.0.0.1", server.port)
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_NONE
      res = http.get("/info")
      assert_equal "200", res.code
      assert_equal "proto=HTTP/1.1 scheme=https method=GET path=/info", res.body
    ensure
      server&.stop
      FileUtils.remove_entry(dir) if dir && File.directory?(dir)
    end
  end

  def test_curl_h2c_prior_knowledge_endpoints_and_to_path
    skip "curl without HTTP/2 (nghttp2) support" unless curl_supports_http2?

    dir = Dir.mktmpdir("ferrox-h2c-curl")
    server = nil
    begin
      file_bytes = Random.new(42).bytes(65_536)
      file_path = File.join(dir, "payload-64k.bin")
      File.binwrite(file_path, file_bytes)

      server = Ferrox::Server.new(CurlIntegrationApp.new(file_path), port: 0, mode: :ractor).start
      base = "http://127.0.0.1:#{server.port}"

      info_out, info_err, info_status = Open3.capture3("curl", "-fsS", "--http2-prior-knowledge", "-D", "-", "#{base}/info")
      assert info_status.success?, "curl /info failed: #{info_err}"
      info_headers, info_body = info_out.split(/\r\n\r\n/, 2)
      assert_match(/\AHTTP\/2 200\b/, info_headers)
      assert_equal "proto=HTTP/2 scheme=http method=GET path=/info", info_body

      echo_out, echo_err, echo_status = Open3.capture3(
        "curl", "-fsS", "--http2-prior-knowledge", "-d", "payload", "#{base}/echo"
      )
      assert echo_status.success?, "curl /echo failed: #{echo_err}"
      assert_equal "payload", echo_out

      large_out, large_err, large_status = Open3.capture3("curl", "-fsS", "--http2-prior-knowledge", "#{base}/large")
      assert large_status.success?, "curl /large failed: #{large_err}"
      assert_equal 131_072, large_out.bytesize
      assert_equal Digest::SHA256.hexdigest(CurlIntegrationApp::LARGE_PAYLOAD), Digest::SHA256.hexdigest(large_out)

      stream_out, stream_err, stream_status = Open3.capture3("curl", "-fsS", "--http2-prior-knowledge", "#{base}/stream")
      assert stream_status.success?, "curl /stream failed: #{stream_err}"
      assert_equal "chunk-a\nchunk-b\nchunk-c\n", stream_out

      file_out, file_err, file_status = Open3.capture3("curl", "-fsS", "--http2-prior-knowledge", "#{base}/file")
      assert file_status.success?, "curl /file failed: #{file_err}"
      assert_equal 65_536, file_out.bytesize
      assert_equal Digest::SHA256.hexdigest(file_bytes), Digest::SHA256.hexdigest(file_out)
    ensure
      server&.stop
      FileUtils.remove_entry(dir) if dir && File.directory?(dir)
    end
  end

  def read_tls_h2_frame(ssl, timeout: 5.0)
    read_exact_tls = lambda do |n|
      buf = (+"").b
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      while buf.bytesize < n
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "TLS H2 read timeout" if rem <= 0

        chunk = ssl.read_nonblock(n - buf.bytesize, exception: false)
        if chunk.nil?
          return nil
        elsif chunk == :wait_readable
          IO.select([ssl], nil, nil, rem)
        elsif chunk == :wait_writable
          IO.select(nil, [ssl], nil, rem)
        else
          buf << chunk
        end
      end
      buf
    end

    hdr = read_exact_tls.call(9)
    return nil unless hdr

    len = ("\x00".b + hdr.byteslice(0, 3)).unpack1("N")
    type, flags, raw_sid = hdr.byteslice(3, 6).unpack("CCN")
    payload = len.positive? ? read_exact_tls.call(len) : "".b
    { type: type, flags: flags, stream_id: raw_sid & 0x7fffffff, payload: payload }
  end

  def test_h2_graceful_shutdown_flushes_goaway_on_h2c_and_tls
    # 1. h2c idle connection must receive GOAWAY(NO_ERROR) before EOF on server.stop
    server = Ferrox::Server.new(MultiplexAndFlowApp.new, port: 0, mode: :ractor).start
    client = nil
    stop_thr = nil
    begin
      client = H2Client.connect("127.0.0.1", server.port)
      client.send_request(1, method: "GET", path: "/fast", authority: "127.0.0.1:#{server.port}")
      responses, = client.collect_responses([1])
      assert_equal "200", responses[1][:status]

      stop_thr = Thread.new { server.stop }

      goaway_frame = nil
      5.times do
        frame = client.read_frame(timeout: 3.0)
        break unless frame

        if frame[:type] == H2Client::FRAME_GOAWAY
          goaway_frame = frame
          break
        elsif frame[:type] == H2Client::FRAME_SETTINGS && (frame[:flags] & H2Client::FLAG_ACK).zero?
          client.send_frame(H2Client::FRAME_SETTINGS, H2Client::FLAG_ACK, 0)
        elsif frame[:type] == H2Client::FRAME_PING && (frame[:flags] & H2Client::FLAG_ACK).zero?
          client.send_frame(H2Client::FRAME_PING, H2Client::FLAG_ACK, 0, frame[:payload])
        end
      end

      refute_nil goaway_frame, "Expected server to flush H2 GOAWAY before closing h2c socket on shutdown"
      assert_equal 0, goaway_frame[:stream_id]
      last_sid, err_code = goaway_frame[:payload].unpack("NN")
      assert_equal 1, last_sid & 0x7fffffff
      assert_equal 0, err_code
    ensure
      client&.close rescue nil
      stop_thr&.join(5)
      server&.stop rescue nil
    end

    # 2. TLS ALPN h2 idle connection must receive GOAWAY(NO_ERROR) cleanly over TLS before close_notify
    dir = Dir.mktmpdir("ferrox-h2-goaway-tls")
    tls_server = nil
    ssl = nil
    tls_stop_thr = nil
    begin
      cert_path, key_path = generate_self_signed_cert(dir)
      tls_server = Ferrox::Server.new(
        MultiplexAndFlowApp.new,
        port: 0,
        mode: :ractor,
        tls_cert: cert_path,
        tls_key: key_path
      ).start

      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ctx.alpn_protocols = ["h2", "http/1.1"]

      tcp = TCPSocket.new("127.0.0.1", tls_server.port)
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
      ssl.sync_close = true
      ssl.connect
      assert_equal "h2", ssl.alpn_protocol

      hpack = HpackCodec.new
      ssl.write(H2Client::PREFACE)
      ssl.write([0].pack("N").byteslice(1, 3) + [H2Client::FRAME_SETTINGS, 0, 0].pack("CCN"))
      hdr_block = hpack.encode_headers([
        [":method", "GET"],
        [":path", "/fast"],
        [":scheme", "https"],
        [":authority", "127.0.0.1:#{tls_server.port}"]
      ])
      ssl.write([hdr_block.bytesize].pack("N").byteslice(1, 3) + [H2Client::FRAME_HEADERS, H2Client::FLAG_END_HEADERS | H2Client::FLAG_END_STREAM, 1].pack("CCN") + hdr_block)
      ssl.flush

      done_stream = false
      until done_stream
        frame = read_tls_h2_frame(ssl)
        refute_nil frame, "Unexpected EOF waiting for initial TLS H2 response"
        if frame[:type] == H2Client::FRAME_SETTINGS && (frame[:flags] & H2Client::FLAG_ACK).zero?
          ssl.write([0].pack("N").byteslice(1, 3) + [H2Client::FRAME_SETTINGS, H2Client::FLAG_ACK, 0].pack("CCN"))
          ssl.flush
        elsif (frame[:type] == H2Client::FRAME_HEADERS || frame[:type] == H2Client::FRAME_DATA) && frame[:stream_id] == 1
          done_stream = true if (frame[:flags] & H2Client::FLAG_END_STREAM) != 0
        end
      end

      tls_stop_thr = Thread.new { tls_server.stop }

      tls_goaway = nil
      5.times do
        frame = read_tls_h2_frame(ssl, timeout: 3.0)
        break unless frame

        if frame[:type] == H2Client::FRAME_GOAWAY
          tls_goaway = frame
          break
        elsif frame[:type] == H2Client::FRAME_SETTINGS && (frame[:flags] & H2Client::FLAG_ACK).zero?
          ssl.write([0].pack("N").byteslice(1, 3) + [H2Client::FRAME_SETTINGS, H2Client::FLAG_ACK, 0].pack("CCN"))
          ssl.flush
        end
      end

      refute_nil tls_goaway, "Expected server to flush H2 GOAWAY over TLS before EOF on shutdown"
      assert_equal 0, tls_goaway[:stream_id]
      last_sid, err_code = tls_goaway[:payload].unpack("NN")
      assert_equal 1, last_sid & 0x7fffffff
      assert_equal 0, err_code
    ensure
      ssl&.close rescue nil
      tls_stop_thr&.join(5)
      tls_server&.stop rescue nil
      FileUtils.remove_entry(dir) if dir && File.directory?(dir)
    end
  end
end
