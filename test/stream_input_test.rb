# frozen_string_literal: true

require "test_helper"
require "digest"
require "fileutils"
require "json"
require "openssl"
require "rack/lint"
require "rackup/handler/ferrox"
require "ferrox/cli"
require "ferrox/configuration"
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

[
  Rack,
  Rack::Utils,
  Rack::Lint,
  Rack::Lint::Wrapper,
  Rack::Lint::Wrapper::InputWrapper,
  Rack::Lint::Wrapper::StreamWrapper
].each do |mod|
  mod.constants(false).each do |const_name|
    next if mod.autoload?(const_name)

    val = mod.const_get(const_name)
    next if val.is_a?(Module) || val.is_a?(Proc)

    Ractor.make_shareable(val) unless Ractor.shareable?(val)
  end
end

class StreamInputTest < Minitest::Test
  class StreamTestApp
    def call(env)
      input = env["rack.input"]
      case env["PATH_INFO"]
      when "/input-class"
        body = {
          class: input.class.name,
          is_stream_input: input.is_a?(Ferrox::StreamInput)
        }
        input.read
        [200, { "content-type" => "application/json" }, [JSON.generate(body)]]
      when "/methods"
        zero_buf = +"stale".b
        zero_ret = input.read(0, zero_buf)
        first = input.read(5)
        line = input.gets
        each_chunks = []
        input.each { |c| each_chunks << c }
        eof_nil = input.read(16)
        tail_buf = +"overwrite".b
        eof_empty = input.read(nil, tail_buf)

        payload = {
          zero_ret: zero_ret,
          zero_same: zero_ret.equal?(zero_buf),
          first: first,
          first_bin: first&.encoding == Encoding::BINARY,
          line: line,
          each_chunks: each_chunks,
          eof_nil: eof_nil,
          eof_empty: eof_empty,
          tail_same: eof_empty.equal?(tail_buf),
          tail_bin: tail_buf.encoding == Encoding::BINARY
        }
        [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      when "/duplex"
        stream_proc = proc do |out|
          while (line = input.gets)
            out.write("pong:#{line}")
            out.flush
          end
          trailers = input.respond_to?(:trailers) ? input.trailers : nil
          out.write("trailers:#{JSON.generate(trailers)}\n") if trailers
          out.close
        end
        [200, { "content-type" => "text/plain" }, stream_proc]
      when "/echo-cl"
        data = +"".b
        buf = +"".b
        while input.read(1024, buf)
          data << buf
        end
        [200, { "content-type" => "application/json" }, [JSON.generate({ bytes: data.bytesize, text: data.force_encoding("UTF-8") })]]
      when "/slow-digest"
        digest = Digest::SHA256.new
        total = 0
        count = 0
        while (chunk = input.read(16_384))
          digest.update(chunk)
          total += chunk.bytesize
          count += 1
          sleep 0.002 if (count % 4).zero?
        end
        trailers = input.respond_to?(:trailers) ? input.trailers : nil
        [
          200,
          { "content-type" => "application/json" },
          [JSON.generate({ bytes: total, sha256: digest.hexdigest, trailers: trailers })]
        ]
      when "/early-reject"
        [413, { "content-type" => "text/plain" }, ["rejected-early"]]
      when "/expect-error"
        begin
          input.read
          [200, { "content-type" => "text/plain" }, ["no-error"]]
        rescue IOError => e
          [400, { "content-type" => "application/json" }, [JSON.generate({ error: e.class.name, message: e.message })]]
        end
      when "/expect-disconnect-error"
        begin
          first = input.read(5)
          rest = input.read
          [200, { "content-type" => "application/json" }, [JSON.generate({ first: first, rest: rest })]]
        rescue IOError => e
          [499, { "content-type" => "text/plain" }, ["io-error:#{e.message}"]]
        end
      when "/slow-hold"
        stream_proc = proc do |out|
          line1 = input.gets
          out.write("got1:#{input.class.name}:#{line1&.strip}\n")
          out.flush
          line2 = input.gets
          out.write("got2:#{line2&.strip}\n")
          out.close
        end
        [200, { "content-type" => "text/plain" }, stream_proc]
      when "/fast"
        [200, { "content-type" => "text/plain" }, ["fast-ok"]]
      else
        [404, { "content-type" => "text/plain" }, ["not-found"]]
      end
    end
  end

  class StreamHpack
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

  class StreamH2Client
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

    attr_reader :window_updates_received

    def initialize(sock)
      @sock = sock
      @hpack = StreamHpack.new
      @peer_conn_window = 65_535
      @initial_stream_window = 65_535
      @peer_stream_windows = {}
      @streams = {}
      @window_updates_received = Hash.new(0)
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
          apply_settings(frame[:payload])
          send_frame(FRAME_SETTINGS, FLAG_ACK, 0)
          return
        elsif frame[:type] == FRAME_PING && (frame[:flags] & FLAG_ACK).zero?
          send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload])
        end
      end
    end

    def open_stream(stream_id, method:, path:, scheme:, headers: {}, end_stream: false)
      @peer_stream_windows[stream_id] ||= @initial_stream_window
      pairs = [
        [":method", method],
        [":path", path],
        [":scheme", scheme],
        [":authority", "127.0.0.1"]
      ]
      headers.each { |k, v| pairs << [k.to_s.downcase, v.to_s] }
      flags = FLAG_END_HEADERS | (end_stream ? FLAG_END_STREAM : 0)
      send_frame(FRAME_HEADERS, flags, stream_id, @hpack.encode_headers(pairs))
    end

    def send_data(stream_id, chunk, end_stream: false, timeout: 10.0)
      raw = chunk.b
      offset = 0
      deadline = now + timeout

      loop do
        avail = [@peer_conn_window, @peer_stream_windows[stream_id] || @initial_stream_window].min
        if raw.empty?
          send_frame(FRAME_DATA, end_stream ? FLAG_END_STREAM : 0, stream_id, "".b)
          return
        end

        while avail <= 0
          rem = deadline - now
          raise "timeout waiting for H2 WINDOW_UPDATE on stream #{stream_id}" if rem <= 0

          frame = read_frame(timeout: rem)
          raise "EOF waiting for H2 WINDOW_UPDATE" unless frame

          process_frame(frame)
          avail = [@peer_conn_window, @peer_stream_windows[stream_id] || @initial_stream_window].min
        end

        n = [raw.bytesize - offset, avail, 16_384].min
        slice = raw.byteslice(offset, n)
        offset += n
        @peer_conn_window -= n
        @peer_stream_windows[stream_id] = (@peer_stream_windows[stream_id] || @initial_stream_window) - n

        is_last = offset >= raw.bytesize && end_stream
        send_frame(FRAME_DATA, is_last ? FLAG_END_STREAM : 0, stream_id, slice)
        break if offset >= raw.bytesize
      end
    end

    def send_trailers(stream_id, trailers)
      pairs = trailers.map { |k, v| [k.to_s.downcase, v.to_s] }
      send_frame(FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, stream_id, @hpack.encode_headers(pairs))
    end

    def read_until_data(stream_id, target_bytes: 1, timeout: 5.0)
      deadline = now + timeout
      state = stream_state(stream_id)
      while state[:body].bytesize < target_bytes && !state[:ended]
        rem = deadline - now
        raise "timeout reading H2 data on stream #{stream_id}" if rem <= 0

        frame = read_frame(timeout: rem)
        raise "EOF reading H2 data on stream #{stream_id}" unless frame

        process_frame(frame)
      end
      chunk = state[:body].dup
      state[:body].clear
      chunk
    end

    def read_stream_complete(stream_id, timeout: 10.0)
      deadline = now + timeout
      state = stream_state(stream_id)
      until state[:ended]
        rem = deadline - now
        raise "timeout waiting for H2 stream #{stream_id} end" if rem <= 0

        frame = read_frame(timeout: rem)
        raise "EOF waiting for H2 stream #{stream_id}" unless frame

        process_frame(frame)
      end
      state
    end

    def send_frame(type, flags, stream_id, payload = "".b)
      raw = payload.b
      hdr = [raw.bytesize].pack("N").byteslice(1, 3) + [type, flags, stream_id & 0x7fffffff].pack("CCN")
      @sock.write(hdr + raw)
      @sock.flush
    end

    def close
      return if @closed

      @closed = true
      send_frame(FRAME_GOAWAY, 0, 0, [0, 0].pack("NN")) rescue nil
      @sock.close rescue nil
    end

    private

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def stream_state(stream_id)
      @streams[stream_id] ||= {
        status: nil,
        headers: {},
        trailers: nil,
        body: (+"").b,
        ended: false
      }
    end

    def apply_settings(payload)
      idx = 0
      while idx + 6 <= payload.bytesize
        id, val = payload.byteslice(idx, 6).unpack("nN")
        @initial_stream_window = val if id == 0x4
        idx += 6
      end
    end

    def process_frame(frame)
      sid = frame[:stream_id]
      case frame[:type]
      when FRAME_SETTINGS
        apply_settings(frame[:payload]) unless (frame[:flags] & FLAG_ACK) != 0
        send_frame(FRAME_SETTINGS, FLAG_ACK, 0) if (frame[:flags] & FLAG_ACK).zero?
      when FRAME_PING
        send_frame(FRAME_PING, FLAG_ACK, 0, frame[:payload]) if (frame[:flags] & FLAG_ACK).zero?
      when FRAME_WINDOW_UPDATE
        inc = frame[:payload].unpack1("N") & 0x7fffffff
        @window_updates_received[sid] += inc
        if sid.zero?
          @peer_conn_window += inc
        else
          @peer_stream_windows[sid] = (@peer_stream_windows[sid] || @initial_stream_window) + inc
        end
      when FRAME_HEADERS
        header_block = frame[:payload].dup
        end_stream = (frame[:flags] & FLAG_END_STREAM) != 0
        while (frame[:flags] & FLAG_END_HEADERS).zero?
          cont = read_frame(timeout: 5.0)
          raise "expected CONTINUATION" unless cont && cont[:type] == FRAME_CONTINUATION && cont[:stream_id] == sid

          header_block << cont[:payload]
          frame = cont
        end
        pairs = @hpack.decode_headers(header_block)
        st = stream_state(sid)
        if st[:status].nil?
          pairs.each do |k, v|
            if k == ":status"
              st[:status] = v
            else
              st[:headers][k] = v
            end
          end
        else
          st[:trailers] ||= {}
          pairs.each { |k, v| st[:trailers][k] = v }
        end
        st[:ended] = true if end_stream
      when FRAME_DATA
        st = stream_state(sid)
        payload = frame[:payload]
        st[:body] << payload
        if payload.bytesize.positive?
          inc = [payload.bytesize].pack("N")
          send_frame(FRAME_WINDOW_UPDATE, 0, 0, inc)
          send_frame(FRAME_WINDOW_UPDATE, 0, sid, inc)
        end
        st[:ended] = true if (frame[:flags] & FLAG_END_STREAM) != 0
      when FRAME_GOAWAY
        @streams.each_value { |st| st[:ended] = true }
      end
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

    def read_exact(n, timeout: 5.0)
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

  def read_h1_headers(sock)
    status_line = sock.gets("\r\n")
    raise "unexpected EOF reading H1 status" unless status_line

    status = status_line.split(" ", 3)[1].to_i
    headers = {}
    while (line = sock.gets("\r\n"))
      break if line == "\r\n"

      k, v = line.chomp("\r\n").split(": ", 2)
      headers[k.downcase] = v if k
    end
    [status, headers]
  end

  def read_h1_chunk(sock)
    size_line = sock.gets("\r\n")
    raise "unexpected EOF reading H1 chunk size" unless size_line

    size = size_line.split(";", 2).first.strip.to_i(16)
    if size.zero?
      trailers = {}
      while (line = sock.gets("\r\n"))
        break if line == "\r\n"

        k, v = line.chomp("\r\n").split(": ", 2)
        trailers[k.downcase] = v if k
      end
      return [:eof, trailers]
    end

    data = sock.read(size)
    crlf = sock.read(2)
    raise "invalid chunk terminator #{crlf.inspect}" unless crlf == "\r\n"

    [:data, data]
  end

  def read_h1_chunked_response(sock)
    status, headers = read_h1_headers(sock)
    body = (+"").b
    trailers = {}
    loop do
      kind, val = read_h1_chunk(sock)
      if kind == :eof
        trailers = val
        break
      end
      body << val
    end
    { status: status, headers: headers, body: body, trailers: trailers }
  end

  def read_h1_response(sock)
    status, headers = read_h1_headers(sock)
    if headers["transfer-encoding"]&.downcase&.include?("chunked")
      body = (+"").b
      loop do
        kind, val = read_h1_chunk(sock)
        break if kind == :eof

        body << val
      end
      { status: status, headers: headers, body: body }
    else
      len = headers["content-length"].to_i
      body = len.positive? ? sock.read(len) : "".b
      { status: status, headers: headers, body: body }
    end
  end

  def test_stream_input_option_plumbing_and_default_disabled
    cfg = Ferrox::Configuration.new
    assert_nil cfg.stream_input
    assert_equal true, cfg.stream_input(true)
    assert_equal true, cfg.to_h[:stream_input]

    cli_on = Ferrox::CLI.parse(["--stream-input"])
    cli_off = Ferrox::CLI.parse(["--stream-input", "--no-stream-input"])
    assert_equal true, cli_on[:stream_input]
    assert_equal false, cli_off[:stream_input]

    assert_equal true, Rackup::Handler::Ferrox.send(:map_options, stream_input: "true")[:stream_input]
    assert_equal false, Rackup::Handler::Ferrox.send(:map_options, stream_input: "false")[:stream_input]
    assert_includes Rackup::Handler::Ferrox.valid_options.keys, "stream_input=BOOL"

    app = StreamTestApp.new
    default_srv = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded).start
    stream_srv = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded, stream_input: true).start
    begin
      assert_equal false, default_srv.stream_input
      assert_equal true, stream_srv.stream_input

      res_default = Net::HTTP.post(URI("http://127.0.0.1:#{default_srv.port}/input-class"), "abc")
      assert_equal false, JSON.parse(res_default.body)["is_stream_input"]

      res_stream = Net::HTTP.post(URI("http://127.0.0.1:#{stream_srv.port}/input-class"), "abc")
      assert_equal true, JSON.parse(res_stream.body)["is_stream_input"]
    ensure
      default_srv.stop
      stream_srv.stop
    end
  end

  def test_http1_stream_input_full_duplex_rack_lint_methods_and_expect_continue
    %i[ractor threaded].each do |mode|
      lint_srv = Ferrox::Server.new(
        Rack::Lint.new(StreamTestApp.new),
        port: 0,
        workers: 2,
        mode: mode,
        stream_input: true
      ).start
      direct_srv = Ferrox::Server.new(
        StreamTestApp.new,
        port: 0,
        workers: 2,
        mode: mode,
        stream_input: true
      ).start

      begin
        # A. Rack::Lint InputWrapper contract across read(0), read(5), gets, each, read(nil, outbuf)
        sock = TCPSocket.new("127.0.0.1", lint_srv.port)
        sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

        cl_body = "12345alpha\nbeta\ngamma"
        sock.write("POST /methods HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: #{cl_body.bytesize}\r\n\r\n")
        sock.write("12345al")
        sock.flush
        sleep 0.02
        sock.write("pha\nbeta\ngamma")
        sock.flush

        res_m = read_h1_response(sock)
        assert_equal 200, res_m[:status], "mode=#{mode}"
        pm = JSON.parse(res_m[:body])
        assert_equal "", pm["zero_ret"]
        assert_equal true, pm["zero_same"]
        assert_equal "12345", pm["first"]
        assert_equal true, pm["first_bin"]
        assert_equal "alpha\n", pm["line"]
        assert_equal "beta\ngamma", pm["each_chunks"].join
        assert_operator pm["each_chunks"].length, :>=, 1
        assert_nil pm["eof_nil"]
        assert_equal "", pm["eof_empty"]
        assert_equal true, pm["tail_same"]
        assert_equal true, pm["tail_bin"]

        # B. Keep-alive reuse into full-duplex chunked bidirectional ping-pong through Rack::Lint
        sock.write("POST /duplex HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n")
        chunk1 = "ping-1\n"
        sock.write("#{chunk1.bytesize.to_s(16)}\r\n#{chunk1}\r\n")
        sock.flush

        status, = read_h1_headers(sock)
        assert_equal 200, status, "mode=#{mode}"
        kind1, data1 = read_h1_chunk(sock)
        assert_equal :data, kind1
        assert_equal "pong:ping-1\n", data1, "mode=#{mode} should stream pong-1 before chunk-2 arrives"

        chunk2 = "ping-2\n"
        sock.write("#{chunk2.bytesize.to_s(16)}\r\n#{chunk2}\r\n0\r\n\r\n")
        sock.flush

        kind2, data2 = read_h1_chunk(sock)
        assert_equal :data, kind2
        assert_equal "pong:ping-2\n", data2
        k_eof, = read_h1_chunk(sock)
        assert_equal :eof, k_eof

        # Verify keep-alive connection stays healthy afterwards
        sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        sock.flush
        ping_res = read_h1_response(sock)
        assert_equal 200, ping_res[:status]
        assert_equal "pong", ping_res[:body]
        sock.close

        # C. Direct app: full-duplex + incoming chunked trailers + Expect: 100-continue
        dsock = TCPSocket.new("127.0.0.1", direct_srv.port)
        dsock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
        dsock.write("POST /duplex HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n")
        dsock.write("7\r\nhello!\n\r\n")
        dsock.flush

        st_d, = read_h1_headers(dsock)
        assert_equal 200, st_d
        k_d1, d_d1 = read_h1_chunk(dsock)
        assert_equal :data, k_d1
        assert_equal "pong:hello!\n", d_d1

        dsock.write("0\r\nX-Checksum: sha256-ok\r\n\r\n")
        dsock.flush
        k_d2, d_d2 = read_h1_chunk(dsock)
        assert_equal :data, k_d2
        assert_equal({ "x-checksum" => "sha256-ok" }, JSON.parse(d_d2.sub(/\Atrailers:/, "")))
        assert_equal :eof, read_h1_chunk(dsock).first

        # Expect: 100-continue with Content-Length + stream_input
        expect_body = "continued-streaming-payload"
        dsock.write(
          "POST /echo-cl HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: #{expect_body.bytesize}\r\nConnection: close\r\n\r\n"
        )
        dsock.flush
        interim = dsock.gets("\r\n")
        assert_equal "HTTP/1.1 100 Continue\r\n", interim
        assert_equal "\r\n", dsock.gets("\r\n")
        dsock.write(expect_body)
        dsock.flush
        exp_res = read_h1_response(dsock)
        assert_equal 200, exp_res[:status]
        assert_equal expect_body, JSON.parse(exp_res[:body])["text"]
        dsock.close
      ensure
        lint_srv.stop
        direct_srv.stop
      end
    end
  end

  def test_http1_stream_input_backpressure_limits_early_response_and_disconnect
    large_srv = Ferrox::Server.new(
      StreamTestApp.new,
      port: 0,
      workers: 1,
      mode: :threaded,
      stream_input: true,
      max_body_size: 2 * 1024 * 1024
    ).start
    small_srv = Ferrox::Server.new(
      StreamTestApp.new,
      port: 0,
      workers: 1,
      mode: :threaded,
      stream_input: true,
      max_body_size: 4096
    ).start

    begin
      # A. > 1 MiB chunked slow reader backpressure + SHA-256 verification
      sock = TCPSocket.new("127.0.0.1", large_srv.port)
      sock.write("POST /slow-digest HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nTrailer: X-Done\r\n\r\n")
      digest = Digest::SHA256.new
      chunk_data = ("B" * 32_768).b
      total_sent = 0
      40.times do
        sock.write("#{chunk_data.bytesize.to_s(16)}\r\n")
        sock.write(chunk_data)
        sock.write("\r\n")
        digest.update(chunk_data)
        total_sent += chunk_data.bytesize
      end
      sock.write("0\r\nX-Done: yes\r\n\r\n")
      sock.flush

      res = read_h1_response(sock)
      assert_equal 200, res[:status]
      parsed = JSON.parse(res[:body])
      assert_equal total_sent, parsed["bytes"]
      assert_equal digest.hexdigest, parsed["sha256"]
      assert_equal({ "x-done" => "yes" }, parsed["trailers"])
      sock.close

      # B. Early response without draining stream input
      esock = TCPSocket.new("127.0.0.1", large_srv.port)
      esock.write("POST /early-reject HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
      esock.flush
      eres = read_h1_response(esock)
      assert_equal 413, eres[:status]
      assert_equal "rejected-early", eres[:body]
      esock.close

      # Server stays healthy after early-response client aborts unread body
      ping = Net::HTTP.get_response(URI("http://127.0.0.1:#{large_srv.port}/ping"))
      assert_equal "200", ping.code
      assert_equal "pong", ping.body

      # C. max_body_size exceeded mid-stream raises IOError inside rack.input.read
      lsock = TCPSocket.new("127.0.0.1", small_srv.port)
      lsock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      lsock.write("POST /expect-error HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n")
      first_1k = ("A" * 1024).b
      lsock.write("#{first_1k.bytesize.to_s(16)}\r\n#{first_1k}\r\n")
      lsock.flush
      sleep 0.03
      payload_8k = ("Z" * 8192).b
      lsock.write("#{payload_8k.bytesize.to_s(16)}\r\n#{payload_8k}\r\n0\r\n\r\n")
      lsock.flush
      lres = read_h1_response(lsock)
      assert_equal 400, lres[:status]
      assert_includes lres[:body], "IOError"
      lsock.close

      # D. Premature client disconnect raises IOError cleanly without hanging worker
      dsock = TCPSocket.new("127.0.0.1", large_srv.port)
      dsock.write("POST /expect-disconnect-error HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1000\r\n\r\nhello")
      dsock.flush
      sleep 0.03
      dsock.close
      ping2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{large_srv.port}/ping"))
      assert_equal "200", ping2.code
      assert_equal "pong", ping2.body
    ensure
      large_srv.stop
      small_srv.stop
    end
  end

  def test_http2_h2c_and_tls_alpn_stream_input_full_duplex_and_window_update
    dir = Dir.mktmpdir("ferrox-h2-stream-input")
    cert_path, key_path = generate_self_signed_cert(dir)

    %i[ractor threaded].each do |mode|
      h2c_srv = Ferrox::Server.new(
        Rack::Lint.new(StreamTestApp.new),
        port: 0,
        workers: 2,
        mode: mode,
        stream_input: true,
        max_body_size: 2 * 1024 * 1024
      ).start
      tls_srv = Ferrox::Server.new(
        StreamTestApp.new,
        port: 0,
        workers: 2,
        mode: mode,
        tls_cert: cert_path,
        tls_key: key_path,
        stream_input: true,
        max_body_size: 2 * 1024 * 1024
      ).start

      begin
        # A. Cleartext h2c through Rack::Lint: bidirectional ping-pong + 512 KiB WINDOW_UPDATE backpressure
        h2c = StreamH2Client.connect("127.0.0.1", h2c_srv.port, tls: false)
        h2c.open_stream(1, method: "POST", path: "/duplex", scheme: "http", end_stream: false)
        h2c.send_data(1, "h2-ping-1\n", end_stream: false)
        first_reply = h2c.read_until_data(1, target_bytes: "pong:h2-ping-1\n".bytesize)
        assert_equal "pong:h2-ping-1\n", first_reply, "mode=#{mode} h2c should stream reply before END_STREAM"

        h2c.send_data(1, "h2-ping-2\n", end_stream: true)
        st1 = h2c.read_stream_complete(1)
        assert_equal "200", st1[:status]
        assert_equal "pong:h2-ping-2\n", st1[:body]

        big_payload = (("H" * 1023) + "\n").b * 512 # 512 KiB > 256 KiB high-water & 64 KiB H2 window
        h2c.open_stream(3, method: "POST", path: "/slow-digest", scheme: "http", end_stream: false)
        h2c.send_data(3, big_payload, end_stream: true)
        st3 = h2c.read_stream_complete(3)
        assert_equal "200", st3[:status]
        p3 = JSON.parse(st3[:body])
        assert_equal big_payload.bytesize, p3["bytes"]
        assert_equal Digest::SHA256.hexdigest(big_payload), p3["sha256"]
        assert_operator h2c.window_updates_received[3], :>, 200_000, "mode=#{mode} expected H2 WINDOW_UPDATE replenishment"
        h2c.close

        # B. TLS ALPN h2 (direct app): full-duplex bidirectional stream + trailing HEADERS
        h2s = StreamH2Client.connect("127.0.0.1", tls_srv.port, tls: true)
        h2s.open_stream(1, method: "POST", path: "/duplex", scheme: "https", end_stream: false)
        h2s.send_data(1, "tls-ping-1\n", end_stream: false)
        tls_first = h2s.read_until_data(1, target_bytes: "pong:tls-ping-1\n".bytesize)
        assert_equal "pong:tls-ping-1\n", tls_first

        h2s.send_data(1, "tls-ping-2\n", end_stream: false)
        h2s.send_trailers(1, { "x-digest" => "h2-tls-ok" })
        ts1 = h2s.read_stream_complete(1)
        assert_equal "200", ts1[:status]
        assert_includes ts1[:body], "pong:tls-ping-2\n"
        assert_includes ts1[:body], '"x-digest":"h2-tls-ok"'

        # Larger upload with trailers over TLS ALPN h2
        h2s.open_stream(3, method: "POST", path: "/slow-digest", scheme: "https", end_stream: false)
        h2s.send_data(3, big_payload, end_stream: false)
        h2s.send_trailers(3, { "x-final" => "tls-512k" })
        ts3 = h2s.read_stream_complete(3)
        assert_equal "200", ts3[:status]
        tp3 = JSON.parse(ts3[:body])
        assert_equal big_payload.bytesize, tp3["bytes"]
        assert_equal Digest::SHA256.hexdigest(big_payload), tp3["sha256"]
        assert_equal({ "x-final" => "tls-512k" }, tp3["trailers"])
        h2s.close
      ensure
        h2c_srv.stop
        tls_srv.stop
      end
    end
  ensure
    FileUtils.rm_rf(dir) if dir
  end

  def test_ractor_fiber_scheduler_concurrent_fast_route_during_slow_stream_input
    srv = Ferrox::Server.new(
      StreamTestApp.new,
      port: 0,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true,
      stream_input: true
    ).start

    begin
      slow_sock = TCPSocket.new("127.0.0.1", srv.port)
      slow_sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      slow_sock.write("POST /slow-hold HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n")
      slow_sock.write("6\r\npart1\n\r\n")
      slow_sock.flush

      # Read response headers + chunk 1 first so we deterministically know Fiber 1 is
      # inside /slow-hold with Ferrox::StreamInput and blocked on line2 = input.gets
      slow_status, = read_h1_headers(slow_sock)
      assert_equal 200, slow_status
      k1, d1 = read_h1_chunk(slow_sock)
      assert_equal :data, k1
      assert_equal "got1:Ferrox::StreamInput:part1\n", d1

      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      fast_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv.port}/fast"))
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0

      assert_equal "200", fast_res.code
      assert_equal "fast-ok", fast_res.body
      assert_operator elapsed, :<, 0.5, "GET /fast blocked behind slow StreamInput in 1-worker :ractor FiberScheduler"

      slow_sock.write("6\r\npart2\n\r\n0\r\n\r\n")
      slow_sock.flush
      k2, d2 = read_h1_chunk(slow_sock)
      assert_equal :data, k2
      assert_equal "got2:part2\n", d2
      assert_equal :eof, read_h1_chunk(slow_sock).first
      slow_sock.close
    ensure
      srv.stop
    end
  end
end
