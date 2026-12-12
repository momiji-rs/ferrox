# frozen_string_literal: true

require "test_helper"
require "fileutils"
require "json"
require "net/http"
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

class Http3Test < Minitest::Test
  class H3TestApp
    def call(env)
      case env["PATH_INFO"]
      when "/info"
        payload = {
          proto: env["SERVER_PROTOCOL"],
          scheme: env["rack.url_scheme"],
          remote_addr: env["REMOTE_ADDR"],
          ssl_verify: env["SSL_CLIENT_VERIFY"],
          host: env["HTTP_HOST"],
          method: env["REQUEST_METHOD"]
        }
        [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
      when "/echo"
        body = env["rack.input"].read
        [
          200,
          { "content-type" => "application/json" },
          [JSON.generate({ proto: env["SERVER_PROTOCOL"], body: body })]
        ]
      when "/custom-alt-svc"
        [200, { "content-type" => "text/plain", "alt-svc" => 'h3=":9999"; ma=60' }, ["custom"]]
      when "/early-stream"
        env["rack.early_hints"]&.call("link" => "</app.css>; rel=preload")
        env["rack.response_trailers"] = { "x-sum" => "sha256-early", "host" => "blocked.example" }
        chunks = Ractor.make_shareable(["chunk-1|", "chunk-2"])
        [200, { "content-type" => "text/plain" }, chunks]
      when "/callable-stream"
        stream_proc = proc do |stream|
          stream.write("part-a|")
          stream.write("part-b")
          stream.close
        end
        [200, { "content-type" => "text/plain" }, stream_proc]
      when "/callable-trailers"
        stream_proc = proc do |stream|
          stream.write("part-a|")
          stream.write_trailers("x-step" => "one")
          stream.write("part-b")
          stream.close(trailers: { "x-final" => "done", "connection" => "close" })
        end
        [200, { "content-type" => "text/plain" }, stream_proc]
      when "/req-trailers"
        body = env["rack.input"].read
        trailers = {}
        env["rack.trailers"]&.each { |k, v| trailers[k] = v }
        [
          200,
          { "content-type" => "application/json" },
          [JSON.generate({ body: body, trailers: trailers, http_x_checksum: env["HTTP_X_CHECKSUM"] })]
        ]
      when "/duplex"
        input = env["rack.input"]
        stream_proc = proc do |out|
          while (line = input.gets)
            out.write("pong:#{line}")
            out.flush
          end
          tr = input.respond_to?(:trailers) ? input.trailers : nil
          out.write("trailers:#{JSON.generate(tr)}\n") if tr
          out.close
        end
        [200, { "content-type" => "text/plain" }, stream_proc]
      when "/cors-ok"
        [200, { "content-type" => "text/plain" }, ["cors-ok"]]
      else
        [404, { "content-type" => "text/plain" }, ["not-found"]]
      end
    end
  end

  def generate_ca_and_certs(dir)
    # 1. CA key & cert
    ca_key = OpenSSL::PKey::EC.generate("prime256v1")
    ca_cert = OpenSSL::X509::Certificate.new
    ca_cert.version = 2
    ca_cert.serial = 1
    ca_cert.subject = OpenSSL::X509::Name.parse("/CN=FerroxTestCA")
    ca_cert.issuer = ca_cert.subject
    ca_cert.public_key = ca_key
    ca_cert.not_before = Time.now - 60
    ca_cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = ca_cert
    ef.issuer_certificate = ca_cert
    ca_cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    ca_cert.add_extension(ef.create_extension("keyUsage", "keyCertSign,cRLSign", true))
    ca_cert.sign(ca_key, OpenSSL::Digest::SHA256.new)

    sign_leaf = lambda do |cn, san, is_client: false|
      key = OpenSSL::PKey::EC.generate("prime256v1")
      cert = OpenSSL::X509::Certificate.new
      cert.version = 2
      cert.serial = rand(2..100_000)
      cert.subject = OpenSSL::X509::Name.parse("/CN=#{cn}")
      cert.issuer = ca_cert.subject
      cert.public_key = key
      cert.not_before = Time.now - 60
      cert.not_after = Time.now + 3600
      lef = OpenSSL::X509::ExtensionFactory.new
      lef.subject_certificate = cert
      lef.issuer_certificate = ca_cert
      cert.add_extension(lef.create_extension("subjectAltName", san)) if san
      cert.add_extension(lef.create_extension("extendedKeyUsage", is_client ? "clientAuth" : "serverAuth"))
      cert.sign(ca_key, OpenSSL::Digest::SHA256.new)
      [cert, key]
    end

    srv_cert, srv_key = sign_leaf.call("127.0.0.1", "IP:127.0.0.1,DNS:localhost")
    sni_cert, sni_key = sign_leaf.call("*.sni.example.test", "DNS:*.sni.example.test,DNS:api.sni.example.test")
    cli_cert, cli_key = sign_leaf.call("ferrox-client", "DNS:ferrox-client", is_client: true)

    paths = {
      ca: File.join(dir, "ca.pem"),
      cert: File.join(dir, "srv.pem"),
      key: File.join(dir, "srv.key"),
      sni_cert: File.join(dir, "sni.pem"),
      sni_key: File.join(dir, "sni.key"),
      client_cert: File.join(dir, "cli.pem"),
      client_key: File.join(dir, "cli.key")
    }
    File.write(paths[:ca], ca_cert.to_pem)
    File.write(paths[:cert], srv_cert.to_pem)
    File.write(paths[:key], srv_key.to_pem)
    File.write(paths[:sni_cert], sni_cert.to_pem)
    File.write(paths[:sni_key], sni_key.to_pem)
    File.write(paths[:client_cert], cli_cert.to_pem)
    File.write(paths[:client_key], cli_key.to_pem)
    paths
  end

  def test_http3_option_plumbing_and_tls_validation
    app = H3TestApp.new
    default_srv = Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded)
    assert_equal false, default_srv.http3
    assert_equal [], default_srv.h3_ports

    assert_raises(ArgumentError) do
      Ferrox::Server.new(app, port: 0, workers: 1, mode: :threaded, http3: true)
    end

    cfg = Ferrox::Configuration.new
    assert_nil cfg.http3
    assert_equal true, cfg.http3(true)
    assert_equal true, cfg.to_h[:http3]

    cfg2 = Ferrox::Configuration.new
    cfg2.ssl_bind("127.0.0.1", 8443, cert: "c.pem", key: "k.pem", http3: true)
    assert_equal true, cfg2.to_h[:http3]
    assert_equal true, cfg2.binds[0][:http3]

    cli_on = Ferrox::CLI.parse(["--http3"])
    cli_off = Ferrox::CLI.parse(["--http3", "--no-http3"])
    assert_equal true, cli_on[:http3]
    assert_equal false, cli_off[:http3]

    assert_equal true, Rackup::Handler::Ferrox.send(:map_options, http3: "true")[:http3]
    assert_equal false, Rackup::Handler::Ferrox.send(:map_options, http3: "false")[:http3]
    assert_includes Rackup::Handler::Ferrox.valid_options.keys, "http3=BOOL"
  end

  def test_http3_core_multiplex_alt_svc_trailers_streaming_and_early_hints
    dir = Dir.mktmpdir("ferrox-h3-core")
    certs = generate_ca_and_certs(dir)

    %i[ractor threaded].each do |mode|
      lint_app = Rack::Lint.new(H3TestApp.new)
      srv = Ferrox::Server.new(
        lint_app,
        port: 0,
        workers: 2,
        mode: mode,
        tls_cert: certs[:cert],
        tls_key: certs[:key],
        early_hints: true,
        http3: true
      ).start

      plain_tls_srv = Ferrox::Server.new(
        H3TestApp.new,
        port: 0,
        workers: 1,
        mode: :threaded,
        tls_cert: certs[:cert],
        tls_key: certs[:key],
        http3: false
      ).start

      begin
        assert_equal true, srv.http3
        assert_equal [srv.port], srv.h3_ports
        assert_equal [], plain_tls_srv.h3_ports

        client = Ferrox::Native::H3Client.connect("127.0.0.1", srv.h3_ports.first, { ca: certs[:ca], server_name: "localhost" })
        begin
          # 1. GET & POST with Rack::Lint
          st, hdrs, body, trailers, _eh = client.request("GET", "/info", {}, nil, nil)
          assert_equal 200, st, "mode=#{mode}"
          assert_equal "application/json", hdrs["content-type"]
          assert_nil trailers
          info = JSON.parse(body)
          assert_equal "HTTP/3", info["proto"]
          assert_equal "https", info["scheme"]
          assert_equal "127.0.0.1", info["remote_addr"]

          st2, _h2, body2, _t2, _eh2 = client.request("POST", "/echo", { "content-type" => "text/plain" }, "hello-h3-body", nil)
          assert_equal 200, st2
          echo = JSON.parse(body2)
          assert_equal "HTTP/3", echo["proto"]
          assert_equal "hello-h3-body", echo["body"]

          # 2. 8 concurrent multiplexed QUIC streams on 1 connection
          batch_reqs = 8.times.map do |i|
            ["POST", "/echo", { "content-type" => "text/plain" }, "stream-#{i}"]
          end
          batch_res = client.batch_requests(batch_reqs)
          assert_equal 8, batch_res.size
          batch_res.each_with_index do |(bst, _bh, bbody), idx|
            assert_equal 200, bst
            assert_equal "stream-#{idx}", JSON.parse(bbody)["body"]
          end

          # 3. 103 Early Hints + enumerable stream + RFC 9110 response trailers
          st3, _h3, b3, t3, eh3 = client.request("GET", "/early-stream", {}, nil, nil)
          assert_equal 200, st3
          assert_equal [{ "link" => "</app.css>; rel=preload" }], eh3
          assert_equal "chunk-1|chunk-2", b3
          assert_equal({ "x-sum" => "sha256-early" }, t3)

          # 4. Callable response stream through Rack::Lint
          st4, _h4, b4, t4, _eh4 = client.request("GET", "/callable-stream", {}, nil, nil)
          assert_equal 200, st4
          assert_equal "part-a|part-b", b4
          assert_nil t4

          # 5. Request body + trailers over H3
          st5, _h5, b5, _t5, _eh5 = client.request(
            "POST",
            "/req-trailers",
            { "trailer" => "x-checksum" },
            "payload-with-trailers",
            { "x-checksum" => "sha256=h3", "host" => "blocked" }
          )
          assert_equal 200, st5
          p5 = JSON.parse(b5)
          assert_equal "payload-with-trailers", p5["body"]
          assert_equal({ "x-checksum" => "sha256=h3" }, p5["trailers"])
          assert_equal "sha256=h3", p5["http_x_checksum"]
        ensure
          client.close
        end

        # 6. Companion TLS TCP endpoint advertises Alt-Svc cleanly (without overriding app's own)
        Net::HTTP.start("127.0.0.1", srv.port, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE) do |http|
          r_info = http.get("/info")
          assert_equal "200", r_info.code
          assert_equal "h3=\":#{srv.h3_ports.first}\"; ma=86400", r_info["alt-svc"]

          r_custom = http.get("/custom-alt-svc")
          assert_equal "200", r_custom.code
          assert_equal 'h3=":9999"; ma=60', r_custom["alt-svc"]
        end

        Net::HTTP.start("127.0.0.1", plain_tls_srv.port, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE) do |http|
          r_no_h3 = http.get("/info")
          assert_equal "200", r_no_h3.code
          assert_nil r_no_h3["alt-svc"]
        end
      ensure
        srv.stop
        plain_tls_srv.stop
      end
    end
  ensure
    FileUtils.rm_rf(dir) if dir
  end

  def test_http3_stream_input_full_duplex
    dir = Dir.mktmpdir("ferrox-h3-stream-input")
    certs = generate_ca_and_certs(dir)

    %i[ractor threaded].each do |mode|
      srv = Ferrox::Server.new(
        H3TestApp.new,
        port: 0,
        workers: 2,
        mode: mode,
        tls_cert: certs[:cert],
        tls_key: certs[:key],
        stream_input: true,
        http3: true
      ).start

      begin
        client = Ferrox::Native::H3Client.connect("127.0.0.1", srv.h3_ports.first, { server_name: "localhost" })
        begin
          sid = client.open_stream("POST", "/duplex", {})
          client.send_data(sid, "ping-1\n", false)

          received = +""
          headers_seen = nil
          ended = false
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
          until received.include?("pong:ping-1\n") || ended
            raise "timeout waiting for H3 pong-1" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

            st, hdrs, chunk, is_end, = client.read_chunk(sid, 2.0)
            headers_seen ||= hdrs
            assert_equal 200, st if st
            received << chunk if chunk
            ended = is_end
          end

          assert_includes received, "pong:ping-1\n", "mode=#{mode} expected first pong before chunk 2"
          assert_equal false, ended

          client.send_data(sid, "ping-2\n", false)
          client.send_trailers(sid, { "x-end" => "h3-ok" })

          until ended
            raise "timeout waiting for H3 duplex end" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

            _st, _h, chunk, is_end, = client.read_chunk(sid, 2.0)
            received << chunk if chunk
            ended = is_end
          end

          assert_includes received, "pong:ping-2\n"
          assert_includes received, '"x-end":"h3-ok"'

          # Callable response stream + ResponseStream#write_trailers + close(trailers:) on direct app
          st_ct, _h_ct, b_ct, t_ct, = client.request("GET", "/callable-trailers", {}, nil, nil)
          assert_equal 200, st_ct, "mode=#{mode}"
          assert_equal "part-a|part-b", b_ct
          assert_equal({ "x-step" => "one", "x-final" => "done" }, t_ct)
        ensure
          client.close
        end
      ensure
        srv.stop
      end
    end
  ensure
    FileUtils.rm_rf(dir) if dir
  end

  def test_http3_sni_mtls_cors_access_log_and_ssl_bind
    dir = Dir.mktmpdir("ferrox-h3-sni-mtls")
    certs = generate_ca_and_certs(dir)
    log_path = File.join(dir, "h3-access.log")

    ruby_entered = false
    counted_app = proc do |env|
      ruby_entered = true if env["REQUEST_METHOD"] == "OPTIONS" && env["PATH_INFO"] == "/cors-ok"
      H3TestApp.new.call(env)
    end

    srv = Ferrox::Server.new(
      counted_app,
      port: 0,
      workers: 1,
      mode: :threaded,
      tls_cert: certs[:cert],
      tls_key: certs[:key],
      tls_sni: [{ cert: certs[:sni_cert], key: certs[:sni_key], hostnames: ["*.sni.example.test"] }],
      tls_ca: certs[:ca],
      tls_verify_client: :required,
      cors: [{ path: "/cors-ok", origins: ["https://app.example"], methods: %i[get post], headers: ["x-test"] }],
      access_log: log_path,
      access_log_format: :json,
      http3: true
    ).start

    begin
      # 1. mTLS client WITHOUT client cert must be rejected by server (alert arrives post-Connected in TLS 1.3)
      assert_raises(RuntimeError, IOError) do
        bad = Ferrox::Native::H3Client.connect(
          "127.0.0.1",
          srv.h3_ports.first,
          { ca: certs[:ca], server_name: "api.sni.example.test", timeout: 1.5 }
        )
        begin
          bad.request("GET", "/info", {}, nil, nil)
        ensure
          bad.close
        end
      end

      # 2. Valid SNI + mTLS client cert succeeds
      client = Ferrox::Native::H3Client.connect(
        "127.0.0.1",
        srv.h3_ports.first,
        {
          ca: certs[:ca],
          cert: certs[:client_cert],
          key: certs[:client_key],
          server_name: "api.sni.example.test"
        }
      )
      begin
        st, _h, body = client.request("GET", "/info", {}, nil, nil)
        assert_equal 200, st
        info = JSON.parse(body)
        assert_equal "HTTP/3", info["proto"]
        assert_equal "SUCCESS", info["ssl_verify"]

        # 3. Pre-Rack Rust CORS preflight handles OPTIONS without entering Ruby
        st_pre, h_pre, = client.request(
          "OPTIONS",
          "/cors-ok",
          {
            "origin" => "https://app.example",
            "access-control-request-method" => "POST",
            "access-control-request-headers" => "x-test"
          },
          nil,
          nil
        )
        assert_equal 204, st_pre
        assert_equal "https://app.example", h_pre["access-control-allow-origin"]
        assert_equal false, ruby_entered, "OPTIONS CORS preflight should be handled in Rust H3 shard"

        st_act, h_act, b_act = client.request(
          "GET",
          "/cors-ok",
          { "origin" => "https://app.example" },
          nil,
          nil
        )
        assert_equal 200, st_act
        assert_equal "cors-ok", b_act
        assert_equal "https://app.example", h_act["access-control-allow-origin"]
      ensure
        client.close
      end

      # 4. Verify structured JSON access log contains HTTP/3 record
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
      lines = []
      while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        if File.exist?(log_path)
          lines = File.readlines(log_path).map { |l| JSON.parse(l) }
          break if lines.any? { |entry| entry["protocol"] == "HTTP/3" && entry["path"] == "/info" }
        end
        sleep 0.02
      end
      h3_entry = lines.find { |entry| entry["protocol"] == "HTTP/3" && entry["path"] == "/info" }
      refute_nil h3_entry
      assert_equal "https", h3_entry["scheme"]
      assert_equal 200, h3_entry["status"]
    ensure
      srv.stop
    end

    # 5. ssl_bind with per-listener http3: true alongside plaintext TCP listener
    cfg = Ferrox::Configuration.new
    cfg.workers(1)
    cfg.mode(:threaded)
    cfg.bind("tcp://127.0.0.1:0")
    cfg.ssl_bind("127.0.0.1", 0, cert: certs[:cert], key: certs[:key], http3: true)
    mixed_srv = Ferrox::Server.new(H3TestApp.new, **cfg.to_h).start
    begin
      assert_equal 2, mixed_srv.ports.size
      assert_equal 1, mixed_srv.h3_ports.size
      h3_port = mixed_srv.h3_ports.first
      plain_port = (mixed_srv.ports - [h3_port]).first

      plain_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{plain_port}/info"))
      assert_equal "200", plain_res.code
      assert_nil plain_res["alt-svc"]

      Net::HTTP.start("127.0.0.1", h3_port, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE) do |http|
        tls_res = http.get("/info")
        assert_equal "200", tls_res.code
        assert_equal "h3=\":#{h3_port}\"; ma=86400", tls_res["alt-svc"]
      end

      h3c = Ferrox::Native::H3Client.connect("127.0.0.1", h3_port, { server_name: "localhost" })
      st, _h, body = h3c.request("GET", "/info", {}, nil, nil)
      assert_equal 200, st
      assert_equal "HTTP/3", JSON.parse(body)["proto"]
      h3c.close
    ensure
      mixed_srv.stop
    end

    # 6. Multiprocess cluster mode populates master.h3_ports and serves HTTP/3
    cluster_app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "application/json" }, [JSON.generate({ proto: env["SERVER_PROTOCOL"], pid: Process.pid })]]
    end
    cluster_srv = Ferrox::Server.new(
      cluster_app,
      port: 0,
      processes: 2,
      workers: 1,
      mode: :ractor,
      tls_cert: certs[:cert],
      tls_key: certs[:key],
      http3: true
    ).start
    begin
      assert_equal 2, cluster_srv.child_pids.size
      assert_equal [cluster_srv.port], cluster_srv.h3_ports
      h3_cluster = Ferrox::Native::H3Client.connect("127.0.0.1", cluster_srv.h3_ports.first, { ca: certs[:ca], server_name: "localhost" })
      begin
        st, _h, body = h3_cluster.request("GET", "/cluster", {}, nil, nil)
        assert_equal 200, st
        parsed = JSON.parse(body)
        assert_equal "HTTP/3", parsed["proto"]
        assert_includes cluster_srv.child_pids, parsed["pid"]
      ensure
        h3_cluster&.close
      end
    ensure
      cluster_srv.stop
    end
  ensure
    FileUtils.rm_rf(dir) if dir
  end
end
