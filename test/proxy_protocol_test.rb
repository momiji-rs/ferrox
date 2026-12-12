# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "json"
require "openssl"
require "rackup/handler/ferrox"
require "securerandom"
require "socket"
require "tmpdir"

class ProxyProtocolTest < Minitest::Test
  V2_SIG = "\r\n\r\n\0\r\nQUIT\n".b

  def encode_v2_ipv4(src_ip, src_port, dst_ip, dst_port, tlvs: "".b)
    payload = src_ip.split(".").map(&:to_i).pack("C4") +
              dst_ip.split(".").map(&:to_i).pack("C4") +
              [src_port, dst_port].pack("nn") +
              tlvs.b
    V2_SIG + [0x21, 0x11, payload.bytesize].pack("CCn") + payload
  end

  def encode_v2_ipv6(src_bytes, src_port, dst_bytes, dst_port)
    payload = src_bytes.b + dst_bytes.b + [src_port, dst_port].pack("nn")
    V2_SIG + [0x21, 0x21, payload.bytesize].pack("CCn") + payload
  end

  def encode_v2_local
    V2_SIG + [0x20, 0x00, 0].pack("CCn")
  end

  def read_http1_response(sock)
    buf = (+"").b
    until buf.include?("\r\n\r\n")
      chunk = sock.readpartial(4096)
      buf << chunk
    end
    head, rest = buf.split("\r\n\r\n", 2)
    cl = head[/content-length:\s*(\d+)/i, 1]&.to_i || 0
    while rest.bytesize < cl
      rest << sock.readpartial(4096)
    end
    [head, rest.byteslice(0, cl)]
  end

  def h2_frame(ftype, flags, stream_id, payload = "".b)
    len = payload.bytesize
    [len >> 16, (len >> 8) & 0xff, len & 0xff, ftype, flags, stream_id & 0x7fffffff].pack("CCCcCN").b + payload.b
  end

  def encode_h2_str(str)
    b = str.b
    [b.bytesize].pack("C") + b
  end

  def encode_h2_headers(method:, path:, scheme:, authority:)
    (+"").b +
      "\x10".b + encode_h2_str(":method") + encode_h2_str(method) +
      "\x10".b + encode_h2_str(":path") + encode_h2_str(path) +
      "\x10".b + encode_h2_str(":scheme") + encode_h2_str(scheme) +
      "\x10".b + encode_h2_str(":authority") + encode_h2_str(authority)
  end

  def read_h2_frame(io, timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    hdr = (+"").b
    while hdr.bytesize < 9
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 header" if rem <= 0

      begin
        hdr << io.read_nonblock(9 - hdr.bytesize)
      rescue IO::WaitReadable, IO::WaitWritable
        IO.select([io], nil, nil, rem)
      end
    end
    b0, b1, b2, ftype, flags, sid = hdr.unpack("CCCCCN")
    len = (b0 << 16) | (b1 << 8) | b2
    sid &= 0x7fffffff
    payload = (+"").b
    while payload.bytesize < len
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 payload" if rem <= 0

      begin
        payload << io.read_nonblock(len - payload.bytesize)
      rescue IO::WaitReadable, IO::WaitWritable
        IO.select([io], nil, nil, rem)
      end
    end
    [ftype, flags, sid, payload]
  end

  def exchange_h2_get(io, scheme:, authority:)
    io.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    io.write(h2_frame(0x4, 0x0, 0))
    hdr_block = encode_h2_headers(method: "GET", path: "/", scheme: scheme, authority: authority)
    io.write(h2_frame(0x1, 0x5, 1, hdr_block))
    io.flush

    body = (+"").b
    loop do
      ftype, flags, sid, payload = read_h2_frame(io)
      if ftype == 0x4 && (flags & 0x1) == 0
        io.write(h2_frame(0x4, 0x1, 0))
        io.flush
      elsif ftype == 0x1 && sid == 1 && (flags & 0x1) != 0
        break
      elsif ftype == 0x0 && sid == 1
        body << payload
        break if (flags & 0x1) != 0
      end
    end
    body
  end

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

  def test_configuration_cli_and_rackup_proxy_protocol_options
    cfg = Ferrox::Configuration.new do
      proxy_protocol :v2
      bind "tcp://127.0.0.1:0?proxy_protocol=v1"
      bind "tcp://127.0.0.1:0?proxy_protocol=off"
    end
    assert_equal :v2, cfg.to_h[:proxy_protocol]
    assert_equal :v1, cfg.binds[0][:proxy_protocol]
    assert_equal false, cfg.binds[1][:proxy_protocol]

    assert_equal :auto, Ferrox::Configuration.validate_proxy_protocol(true)
    assert_equal false, Ferrox::Configuration.validate_proxy_protocol("off")
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_proxy_protocol("v3") }
    assert_raises(ArgumentError) { Ferrox::Configuration.parse_bind_spec("tcp://127.0.0.1:9292?bogus=1") }

    cli_auto = Ferrox::CLI.parse(%w[--proxy-protocol app.ru], {})
    assert_equal :auto, cli_auto[:proxy_protocol]

    cli_v2 = Ferrox::CLI.parse(%w[--proxy-protocol=v2 app.ru], {})
    assert_equal :v2, cli_v2[:proxy_protocol]

    cli_off = Ferrox::CLI.parse(%w[--no-proxy-protocol app.ru], {})
    assert_equal false, cli_off[:proxy_protocol]

    cli_bind = Ferrox::CLI.parse(%w[-b tcp://127.0.0.1:3001?proxy_protocol=v2 app.ru], {})
    assert_equal :v2, cli_bind[:proxy_protocol]

    mapped = Rackup::Handler::Ferrox.send(:map_options, proxy_protocol: "v1")
    assert_equal :v1, mapped[:proxy_protocol]
  end

  def test_proxy_v1_http1_fragmented_coalesced_unknown_and_keepalive
    app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "application/json" }, [JSON.generate("remote_addr" => env["REMOTE_ADDR"])]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :ractor,
      proxy_protocol: :v1
    ).start

    # 1. Coalesced PROXY TCP4 + HTTP/1.1 keep-alive (two requests on same connection)
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write("PROXY TCP4 203.0.113.99 10.0.0.5 44444 80\r\nGET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
      sock.flush
      head1, body1 = read_http1_response(sock)
      assert_includes head1, "200 OK"
      assert_equal "203.0.113.99", JSON.parse(body1)["remote_addr"]

      sock.write("GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head2, body2 = read_http1_response(sock)
      assert_includes head2, "200 OK"
      assert_equal "203.0.113.99", JSON.parse(body2)["remote_addr"]
    end

    # 2. Byte-by-byte fragmented TCP6 header
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      hdr = "PROXY TCP6 2001:db8::9 2001:db8::1 12345 443\r\n"
      hdr.bytes.each_slice(3) do |chunk|
        sock.write(chunk.pack("C*"))
        sock.flush
        sleep 0.002
      end
      sock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head, body = read_http1_response(sock)
      assert_includes head, "200 OK"
      assert_equal "2001:db8::9", JSON.parse(body)["remote_addr"]
    end

    # 3. UNKNOWN falls back to socket peer address (127.0.0.1)
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write("PROXY UNKNOWN\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head, body = read_http1_response(sock)
      assert_includes head, "200 OK"
      assert_equal "127.0.0.1", JSON.parse(body)["remote_addr"]
    end

    # 4. PROXY v2 rejected on :v1 listener (closes silently)
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write("#{encode_v2_ipv4('192.0.2.1', 1000, '10.0.0.1', 80)}GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
      sock.flush
      refute_nil IO.select([sock], nil, nil, 1.5)
      data = begin
        sock.read
      rescue Errno::ECONNRESET
        ""
      end
      assert_equal "", data
    end
  ensure
    server&.stop
  end

  def test_proxy_v2_http1_tlvs_local_and_rejections
    app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "application/json" }, [JSON.generate("remote_addr" => env["REMOTE_ADDR"])]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :ractor,
      proxy_protocol: :v2,
      header_timeout: 0.25
    ).start

    # IPv4 + TLVs + fragmented delivery
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      v2 = encode_v2_ipv4("198.51.100.88", 55555, "10.0.0.1", 8080, tlvs: "\x01\x00\x03abc")
      sock.write(v2.byteslice(0, 10))
      sock.flush
      sleep 0.01
      sock.write(v2.byteslice(10, v2.bytesize - 10) + "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head, body = read_http1_response(sock)
      assert_includes head, "200 OK"
      assert_equal "198.51.100.88", JSON.parse(body)["remote_addr"]
    end

    # LOCAL command keeps 127.0.0.1
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write(encode_v2_local + "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head, body = read_http1_response(sock)
      assert_includes head, "200 OK"
      assert_equal "127.0.0.1", JSON.parse(body)["remote_addr"]
    end

    # Missing PROXY header (plain HTTP) closes silently
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
      sock.flush
      refute_nil IO.select([sock], nil, nil, 1.5)
      assert_equal "", sock.read
    end

    # Stalled incomplete PROXY header closes silently after header_timeout
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write(V2_SIG.byteslice(0, 6))
      sock.flush
      refute_nil IO.select([sock], nil, nil, 1.5)
      assert_equal "", sock.read
    end

    # PROXY v1 rejected on :v2 listener (closes silently)
    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write("PROXY TCP4 203.0.113.1 10.0.0.1 1111 80\r\nGET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
      sock.flush
      refute_nil IO.select([sock], nil, nil, 1.5)
      assert_equal "", sock.read
    end
  ensure
    server&.stop
  end

  def test_proxy_v1_and_v2_over_h2c
    app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "application/json" }, [JSON.generate("remote_addr" => env["REMOTE_ADDR"])]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :ractor,
      proxy_protocol: :auto
    ).start

    TCPSocket.open("127.0.0.1", server.port) do |sock|
      sock.write("PROXY TCP4 203.0.113.10 10.0.0.1 10001 80\r\n")
      body = exchange_h2_get(sock, scheme: "http", authority: "127.0.0.1:#{server.port}")
      assert_equal "203.0.113.10", JSON.parse(body)["remote_addr"]
    end

    TCPSocket.open("127.0.0.1", server.port) do |sock|
      src_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42].pack("C16")
      dst_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01].pack("C16")
      sock.write(encode_v2_ipv6(src_v6, 40000, dst_v6, 80))
      body = exchange_h2_get(sock, scheme: "http", authority: "127.0.0.1:#{server.port}")
      assert_equal "2001:db8::42", JSON.parse(body)["remote_addr"]
    end
  ensure
    server&.stop
  end

  def test_proxy_v1_and_v2_over_tls_http1_and_alpn_h2
    Dir.mktmpdir("ferrox-pp-tls") do |dir|
      cert_path, key_path = generate_self_signed_cert(dir)
      app = Ractor.shareable_proc do |env|
        payload = {
          "remote_addr" => env["REMOTE_ADDR"],
          "url_scheme" => env["rack.url_scheme"]
        }
        [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :ractor,
        tls_cert: cert_path,
        tls_key: key_path,
        proxy_protocol: :auto,
        tls_handshake_timeout: 0.5
      ).start

      # 1. PROXY v1 + TLS HTTP/1.1
      tcp1 = TCPSocket.new("127.0.0.1", server.port)
      tcp1.write("PROXY TCP4 192.0.2.201 10.0.0.2 51234 443\r\n")
      tcp1.flush
      ctx1 = OpenSSL::SSL::SSLContext.new
      ctx1.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ssl1 = OpenSSL::SSL::SSLSocket.new(tcp1, ctx1)
      ssl1.sync_close = true
      ssl1.connect
      ssl1.write("GET /tls-h1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      ssl1.flush
      head1, body1 = read_http1_response(ssl1)
      ssl1.close
      assert_includes head1, "200 OK"
      parsed1 = JSON.parse(body1)
      assert_equal "192.0.2.201", parsed1["remote_addr"]
      assert_equal "https", parsed1["url_scheme"]

      # 2. PROXY v2 + TLS ALPN h2
      tcp2 = TCPSocket.new("127.0.0.1", server.port)
      tcp2.write(encode_v2_ipv4("198.51.100.202", 61234, "10.0.0.2", 443))
      tcp2.flush
      ctx2 = OpenSSL::SSL::SSLContext.new
      ctx2.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ctx2.alpn_protocols = ["h2", "http/1.1"]
      ssl2 = OpenSSL::SSL::SSLSocket.new(tcp2, ctx2)
      ssl2.sync_close = true
      ssl2.connect
      assert_equal "h2", ssl2.alpn_protocol
      body2 = exchange_h2_get(ssl2, scheme: "https", authority: "127.0.0.1:#{server.port}")
      ssl2.close
      parsed2 = JSON.parse(body2)
      assert_equal "198.51.100.202", parsed2["remote_addr"]
      assert_equal "https", parsed2["url_scheme"]
    ensure
      ssl1&.close unless ssl1&.closed?
      ssl2&.close unless ssl2&.closed?
      server&.stop
    end
  end

  def test_per_listener_proxy_protocol_override_and_multiprocess
    app = Ractor.shareable_proc do |env|
      payload = { "remote_addr" => env["REMOTE_ADDR"], "pid" => Process.pid }
      [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
    end

    # Multi-bind: listener 0 requires v2, listener 1 disables proxy protocol (direct HTTP)
    server = Ferrox::Server.new(
      app,
      binds: [
        "tcp://127.0.0.1:0?proxy_protocol=v2",
        "tcp://127.0.0.1:0?proxy_protocol=off"
      ],
      processes: 2,
      workers: 1,
      mode: :ractor,
      shutdown_timeout: 3.0
    ).start

    proxy_port, direct_port = server.ports
    assert_operator proxy_port, :>, 0
    assert_operator direct_port, :>, 0
    refute_equal proxy_port, direct_port

    TCPSocket.open("127.0.0.1", proxy_port) do |sock|
      sock.write(encode_v2_ipv4("203.0.113.55", 1111, "10.0.0.1", 80))
      sock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head, body = read_http1_response(sock)
      assert_includes head, "200 OK"
      assert_equal "203.0.113.55", JSON.parse(body)["remote_addr"]
    end

    TCPSocket.open("127.0.0.1", direct_port) do |sock|
      sock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.flush
      head, body = read_http1_response(sock)
      assert_includes head, "200 OK"
      assert_equal "127.0.0.1", JSON.parse(body)["remote_addr"]
    end
  ensure
    server&.stop
  end
end
