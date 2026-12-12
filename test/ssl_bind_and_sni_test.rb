# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

class SslBindAndSniTest < Minitest::Test
  def generate_ca(cn:)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = SecureRandom.random_number(1..2**62)
    cert.subject = OpenSSL::X509::Name.parse("/CN=#{cn}")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 86_400

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    cert.add_extension(ef.create_extension("keyUsage", "keyCertSign,cRLSign", true))
    cert.add_extension(ef.create_extension("subjectKeyIdentifier", "hash", false))
    cert.add_extension(ef.create_extension("authorityKeyIdentifier", "keyid:always,issuer", false))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    [cert, key]
  end

  def generate_leaf(cn:, ca_cert:, ca_key:, eku: "serverAuth", san: nil)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = SecureRandom.random_number(1..2**62)
    cert.subject = OpenSSL::X509::Name.parse("/CN=#{cn}")
    cert.issuer = ca_cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 86_400

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = ca_cert
    cert.add_extension(ef.create_extension("basicConstraints", "CA:FALSE", true))
    cert.add_extension(ef.create_extension("keyUsage", "digitalSignature,keyEncipherment", true))
    cert.add_extension(ef.create_extension("extendedKeyUsage", eku, false))
    cert.add_extension(ef.create_extension("subjectAltName", san, false)) if san
    cert.add_extension(ef.create_extension("subjectKeyIdentifier", "hash", false))
    cert.add_extension(ef.create_extension("authorityKeyIdentifier", "keyid,issuer", false))
    cert.sign(ca_key, OpenSSL::Digest.new("SHA256"))
    [cert, key]
  end

  def with_sni_pki
    Dir.mktmpdir("ferrox-sni") do |dir|
      ca_cert, ca_key = generate_ca(cn: "Ferrox SNI Test CA")
      def_cert, def_key = generate_leaf(
        cn: "default.ferrox.test",
        ca_cert: ca_cert,
        ca_key: ca_key,
        san: "DNS:default.ferrox.test,DNS:localhost,IP:127.0.0.1"
      )
      api_cert, api_key = generate_leaf(
        cn: "api.ferrox.test",
        ca_cert: ca_cert,
        ca_key: ca_key,
        san: "DNS:api.ferrox.test,IP:127.0.0.1"
      )
      wild_cert, wild_key = generate_leaf(
        cn: "*.wild.ferrox.test",
        ca_cert: ca_cert,
        ca_key: ca_key,
        san: "DNS:*.wild.ferrox.test,IP:127.0.0.1"
      )
      cli_cert, cli_key = generate_leaf(
        cn: "sni-mtls-client",
        ca_cert: ca_cert,
        ca_key: ca_key,
        eku: "clientAuth",
        san: "DNS:sni-mtls-client"
      )

      paths = {
        ca: File.join(dir, "ca.pem"),
        def_cert: File.join(dir, "default.crt"),
        def_key: File.join(dir, "default.key"),
        api_cert: File.join(dir, "api.crt"),
        api_key: File.join(dir, "api.key"),
        wild_cert: File.join(dir, "wild.crt"),
        wild_key: File.join(dir, "wild.key"),
        cli_cert: File.join(dir, "client.crt"),
        cli_key: File.join(dir, "client.key")
      }
      File.write(paths[:ca], ca_cert.to_pem)
      File.write(paths[:def_cert], def_cert.to_pem)
      File.write(paths[:def_key], def_key.to_pem)
      File.write(paths[:api_cert], api_cert.to_pem)
      File.write(paths[:api_key], api_key.to_pem)
      File.write(paths[:wild_cert], wild_cert.to_pem)
      File.write(paths[:wild_key], wild_key.to_pem)
      File.write(paths[:cli_cert], cli_cert.to_pem)
      File.write(paths[:cli_key], cli_key.to_pem)

      yield paths, { ca_cert: ca_cert, cli_cert: cli_cert, cli_key: cli_key }
    end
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

  def tls_inspect_and_get(port, ca_cert:, hostname: nil, client_cert: nil, client_key: nil)
    tcp = TCPSocket.new("127.0.0.1", port)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
    store = OpenSSL::X509::Store.new
    store.add_cert(ca_cert)
    ctx.cert_store = store
    if client_cert && client_key
      ctx.cert = client_cert
      ctx.key = client_key
    end

    ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
    ssl.hostname = hostname if hostname
    ssl.sync_close = true
    ssl.connect

    peer_subject = ssl.peer_cert.subject.to_s
    negotiated_alpn = ssl.alpn_protocol

    ssl.write("GET /info HTTP/1.1\r\nHost: #{hostname || '127.0.0.1'}\r\nConnection: close\r\n\r\n")
    ssl.flush
    head, body = read_http1_response(ssl)
    [peer_subject, negotiated_alpn, head, body]
  ensure
    ssl&.close rescue nil
    tcp&.close rescue nil
  end

  def check_tls_alpn(port, ca_cert:, hostname: "localhost", offered: ["h2", "http/1.1"])
    tcp = TCPSocket.new("127.0.0.1", port)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
    store = OpenSSL::X509::Store.new
    store.add_cert(ca_cert)
    ctx.cert_store = store
    ctx.alpn_protocols = offered
    ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
    ssl.hostname = hostname
    ssl.sync_close = true
    ssl.connect
    [ssl.peer_cert.subject.to_s, ssl.alpn_protocol]
  ensure
    ssl&.close rescue nil
    tcp&.close rescue nil
  end

  def build_proxy_v2_header(src_ip:, dst_ip:, src_port:, dst_port:)
    sig = "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A".b
    ver_cmd = [0x21].pack("C")
    fam_proto = [0x11].pack("C")
    len = [12].pack("n")
    src_bytes = src_ip.split(".").map(&:to_i).pack("C4")
    dst_bytes = dst_ip.split(".").map(&:to_i).pack("C4")
    ports = [src_port, dst_port].pack("nn")
    sig + ver_cmd + fam_proto + len + src_bytes + dst_bytes + ports
  end

  def test_configuration_and_cli_ssl_bind_and_sni_parsing
    cfg = Ferrox::Configuration.new do
      bind "tcp://127.0.0.1:9100"
      ssl_bind "0.0.0.0", 9443,
               cert: "/tmp/def.crt",
               key: "/tmp/def.key",
               ca: "/tmp/ca.pem",
               verify_client: :optional,
               proxy_protocol: :v2,
               sni: {
                 "api.example.com" => { cert: "/tmp/api.crt", key: "/tmp/api.key" },
                 "*.wild.example.com" => { cert: "/tmp/w.crt", key: "/tmp/w.key" }
               }
    end
    h = cfg.to_h
    assert_equal "127.0.0.1", h[:host]
    assert_equal 9100, h[:port]
    assert_equal 2, h[:binds].size
    ssl_entry = h[:binds][1]
    assert_equal "0.0.0.0", ssl_entry[:host]
    assert_equal 9443, ssl_entry[:port]
    assert_equal true, ssl_entry[:tls]
    assert_equal "/tmp/def.crt", ssl_entry[:tls_cert]
    assert_equal "/tmp/def.key", ssl_entry[:tls_key]
    assert_equal "/tmp/ca.pem", ssl_entry[:tls_ca]
    assert_equal :optional, ssl_entry[:tls_verify_client]
    assert_equal :v2, ssl_entry[:proxy_protocol]
    assert_equal 2, ssl_entry[:tls_sni].size

    # Puma-compatible verify_mode query param on ssl:// bind URL
    cli_opts = Ferrox::CLI.parse(
      [
        "-b", "ssl://127.0.0.1:9444?cert=/tmp/c.crt&key=/tmp/c.key&ca=/tmp/ca.pem&verify_mode=force_peer",
        "-b", "tcp://127.0.0.1:9080",
        "config.ru"
      ],
      {}
    )
    assert_equal "/tmp/c.crt", cli_opts[:tls_cert]
    assert_equal "/tmp/c.key", cli_opts[:tls_key]
    assert_equal "/tmp/ca.pem", cli_opts[:tls_ca]
    assert_equal :required, cli_opts[:tls_verify_client]
    assert_equal 2, cli_opts[:binds].size
    assert_equal true, cli_opts[:binds][0][:tls]

    assert_raises(ArgumentError) do
      Ferrox::Configuration.parse_bind_spec("ssl://127.0.0.1:9443?cert=/tmp/c.crt")
    end
    assert_raises(ArgumentError) do
      Ferrox::Configuration.parse_bind_spec("tcp://127.0.0.1:9000?cert=/tmp/c.crt&key=/tmp/k.key")
    end
    assert_raises(ArgumentError) do
      Ferrox::Configuration.validate_tls_sni({ "bad.*.example.com" => { cert: "/tmp/c", key: "/tmp/k" } })
    end
    assert_raises(ArgumentError) do
      Ferrox::Configuration.validate_tls_sni({ "*.*.example.com" => { cert: "/tmp/c", key: "/tmp/k" } })
    end
  end

  def test_mixed_plaintext_and_ssl_listeners_in_both_orders_and_modes
    with_sni_pki do |paths, pki|
      app = Ractor.shareable_proc do |env|
        if env["PATH_INFO"] == "/hijack" && env["rack.hijack"]
          io = env["rack.hijack"].call
          io.write("HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhijacked-http")
          io.close
          return [-1, {}, []]
        end

        payload = {
          scheme: env["rack.url_scheme"],
          has_hijack: !env["rack.hijack"].nil?,
          protocol: env["SERVER_PROTOCOL"],
          path: env["PATH_INFO"]
        }
        [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
      end

      %i[ractor threaded].each do |mode|
        # Order A: tcp:// primary + ssl:// extra
        srv_a = Ferrox::Server.new(
          app,
          binds: [
            "tcp://127.0.0.1:0",
            "ssl://127.0.0.1:0?cert=#{paths[:def_cert]}&key=#{paths[:def_key]}"
          ],
          mode: mode,
          workers: 2
        )
        srv_a.start
        assert srv_a.tls?
        http_port, tls_port = srv_a.ports
        assert_operator http_port, :>, 0
        assert_operator tls_port, :>, 0

        res_http = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/info"))
        assert_equal "200", res_http.code
        info_http = JSON.parse(res_http.body)
        assert_equal "http", info_http["scheme"]
        assert_equal true, info_http["has_hijack"]

        hijack_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/hijack"))
        assert_equal "hijacked-http", hijack_res.body

        subj, _alpn, _head, body_tls = tls_inspect_and_get(
          tls_port,
          ca_cert: pki[:ca_cert],
          hostname: "localhost"
        )
        assert_includes subj, "CN=default.ferrox.test"
        _alpn_subj, alpn = check_tls_alpn(tls_port, ca_cert: pki[:ca_cert])
        assert_equal "h2", alpn
        info_tls = JSON.parse(body_tls)
        assert_equal "https", info_tls["scheme"]
        assert_equal false, info_tls["has_hijack"]

        srv_a.stop
        srv_a = nil

        # Order B: ssl:// primary + tcp:// extra
        srv_b = Ferrox::Server.new(
          app,
          binds: [
            "ssl://127.0.0.1:0?cert=#{paths[:def_cert]}&key=#{paths[:def_key]}",
            "tcp://127.0.0.1:0"
          ],
          mode: mode,
          workers: 2
        )
        srv_b.start
        tls_port_b, http_port_b = srv_b.ports
        res_http_b = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port_b}/info"))
        assert_equal "http", JSON.parse(res_http_b.body)["scheme"]
        assert_equal true, JSON.parse(res_http_b.body)["has_hijack"]
        hijack_b = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port_b}/hijack"))
        assert_equal "hijacked-http", hijack_b.body

        _subj_b, _alpn_b, _head_b, body_tls_b = tls_inspect_and_get(
          tls_port_b,
          ca_cert: pki[:ca_cert],
          hostname: "localhost"
        )
        assert_equal "https", JSON.parse(body_tls_b)["scheme"]
        assert_equal false, JSON.parse(body_tls_b)["has_hijack"]
        srv_b.stop
        srv_b = nil
      ensure
        srv_a&.stop
        srv_b&.stop
      end
    end
  end

  def test_multi_certificate_sni_exact_wildcard_and_fallback
    with_sni_pki do |paths, pki|
      app = Ractor.shareable_proc do |env|
        [200, { "content-type" => "application/json" }, [JSON.generate(host: env["HTTP_HOST"], scheme: env["rack.url_scheme"])]]
      end

      cfg = Ferrox::Configuration.new do
        ssl_bind "127.0.0.1", 0,
                 cert: paths[:def_cert],
                 key: paths[:def_key],
                 sni: [
                   { hostnames: ["api.ferrox.test"], cert: paths[:api_cert], key: paths[:api_key] },
                   { hostnames: ["*.wild.ferrox.test"], cert: paths[:wild_cert], key: paths[:wild_key] }
                 ]
        workers 2
      end

      server = Ferrox::Server.new(app, **cfg.to_h)
      server.start

      # 1. Exact SNI match
      subj_api, _alpn, _head, body_api = tls_inspect_and_get(
        server.port,
        ca_cert: pki[:ca_cert],
        hostname: "API.FERROX.TEST."
      )
      assert_includes subj_api, "CN=api.ferrox.test"
      assert_equal "https", JSON.parse(body_api)["scheme"]

      # 2. Single-label wildcard SNI match
      subj_wild, _alpn, _head, _body = tls_inspect_and_get(
        server.port,
        ca_cert: pki[:ca_cert],
        hostname: "tenant1.wild.ferrox.test"
      )
      assert_includes subj_wild, "CN=*.wild.ferrox.test"

      # 3. Multi-label subdomain must NOT match single-label *.wild.ferrox.test
      subj_deep, _alpn, _head, _body = tls_inspect_and_get(
        server.port,
        ca_cert: pki[:ca_cert],
        hostname: "deep.sub.wild.ferrox.test"
      )
      assert_includes subj_deep, "CN=default.ferrox.test"

      # 4. Unknown SNI and no SNI both fall back to default cert
      subj_unknown, _alpn, _head, _body = tls_inspect_and_get(
        server.port,
        ca_cert: pki[:ca_cert],
        hostname: "unknown.ferrox.test"
      )
      assert_includes subj_unknown, "CN=default.ferrox.test"

      subj_none, _alpn, _head, _body = tls_inspect_and_get(
        server.port,
        ca_cert: pki[:ca_cert],
        hostname: nil
      )
      assert_includes subj_none, "CN=default.ferrox.test"
    ensure
      server&.stop
    end
  end

  def test_sni_combined_with_mtls_and_multiprocess_ssl_bind_with_proxy_protocol
    with_sni_pki do |paths, pki|
      app = Ractor.shareable_proc do |env|
        payload = {
          remote_addr: env["REMOTE_ADDR"],
          scheme: env["rack.url_scheme"],
          ssl_verify: env["SSL_CLIENT_VERIFY"]
        }
        [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
      end

      # Part A: SNI + mTLS required
      mtls_server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        tls_cert: paths[:def_cert],
        tls_key: paths[:def_key],
        tls_ca: paths[:ca],
        tls_verify_client: :required,
        tls_sni: { "api.ferrox.test" => { cert: paths[:api_cert], key: paths[:api_key] } }
      )
      mtls_server.start

      # Missing client cert must fail TLS handshake
      assert_raises(OpenSSL::SSL::SSLError, EOFError, Errno::ECONNRESET, Errno::EPIPE) do
        tls_inspect_and_get(mtls_server.port, ca_cert: pki[:ca_cert], hostname: "api.ferrox.test")
      end

      # Valid client cert + SNI succeeds and presents api.ferrox.test cert
      subj, _alpn, _head, body = tls_inspect_and_get(
        mtls_server.port,
        ca_cert: pki[:ca_cert],
        hostname: "api.ferrox.test",
        client_cert: pki[:cli_cert],
        client_key: pki[:cli_key]
      )
      assert_includes subj, "CN=api.ferrox.test"
      data = JSON.parse(body)
      assert_equal "https", data["scheme"]
      assert_equal "SUCCESS", data["ssl_verify"]
      mtls_server.stop
      mtls_server = nil

      # Part B: Multiprocess mixed plaintext + ssl_bind with per-listener PROXY v2
      cluster_srv = Ferrox::Server.new(
        app,
        binds: [
          { host: "127.0.0.1", port: 0 },
          {
            host: "127.0.0.1",
            port: 0,
            tls: true,
            tls_cert: paths[:def_cert],
            tls_key: paths[:def_key],
            tls_sni: [{ hostnames: ["api.ferrox.test"], cert: paths[:api_cert], key: paths[:api_key] }],
            proxy_protocol: :v2
          }
        ],
        processes: 2,
        workers: 1
      )
      cluster_srv.start
      plain_port, ssl_proxy_port = cluster_srv.ports

      # Plaintext listener works directly without PROXY protocol
      plain_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{plain_port}/info"))
      assert_equal "200", plain_res.code
      assert_equal "http", JSON.parse(plain_res.body)["scheme"]

      # TLS listener expects PROXY v2 first, then TLS handshake with SNI
      tcp = TCPSocket.new("127.0.0.1", ssl_proxy_port)
      tcp.write(build_proxy_v2_header(src_ip: "198.51.100.77", dst_ip: "127.0.0.1", src_port: 54321, dst_port: ssl_proxy_port))
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
      store = OpenSSL::X509::Store.new
      store.add_cert(pki[:ca_cert])
      ctx.cert_store = store
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
      ssl.hostname = "api.ferrox.test"
      ssl.sync_close = true
      ssl.connect
      assert_includes ssl.peer_cert.subject.to_s, "CN=api.ferrox.test"
      ssl.write("GET /info HTTP/1.1\r\nHost: api.ferrox.test\r\nConnection: close\r\n\r\n")
      ssl.flush
      _hdr, json_body = read_http1_response(ssl)
      ssl.close
      parsed = JSON.parse(json_body)
      assert_equal "198.51.100.77", parsed["remote_addr"]
      assert_equal "https", parsed["scheme"]
    ensure
      mtls_server&.stop
      cluster_srv&.stop
    end
  end
end
