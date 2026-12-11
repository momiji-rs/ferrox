# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

class MtlsTest < Minitest::Test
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

  def generate_leaf(cn:, ca_cert:, ca_key:, eku:, san: nil)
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

  def with_pki_files
    Dir.mktmpdir("ferrox-mtls") do |dir|
      ca_cert, ca_key = generate_ca(cn: "Ferrox Test CA")
      rogue_ca_cert, rogue_ca_key = generate_ca(cn: "Rogue Test CA")
      srv_cert, srv_key = generate_leaf(
        cn: "localhost",
        ca_cert: ca_cert,
        ca_key: ca_key,
        eku: "serverAuth",
        san: "DNS:localhost,IP:127.0.0.1"
      )
      cli_cert, cli_key = generate_leaf(
        cn: "ferrox-client",
        ca_cert: ca_cert,
        ca_key: ca_key,
        eku: "clientAuth",
        san: "DNS:ferrox-client"
      )
      rogue_cert, rogue_key = generate_leaf(
        cn: "rogue-client",
        ca_cert: rogue_ca_cert,
        ca_key: rogue_ca_key,
        eku: "clientAuth",
        san: "DNS:rogue-client"
      )

      paths = {
        ca: File.join(dir, "ca.pem"),
        srv_cert: File.join(dir, "server.crt"),
        srv_key: File.join(dir, "server.key"),
        cli_cert: File.join(dir, "client.crt"),
        cli_key: File.join(dir, "client.key"),
        rogue_cert: File.join(dir, "rogue.crt"),
        rogue_key: File.join(dir, "rogue.key")
      }
      File.write(paths[:ca], ca_cert.to_pem)
      File.write(paths[:srv_cert], srv_cert.to_pem)
      File.write(paths[:srv_key], srv_key.to_pem)
      File.write(paths[:cli_cert], cli_cert.to_pem)
      File.write(paths[:cli_key], cli_key.to_pem)
      File.write(paths[:rogue_cert], rogue_cert.to_pem)
      File.write(paths[:rogue_key], rogue_key.to_pem)

      yield paths, { ca_cert: ca_cert, cli_cert: cli_cert, cli_key: cli_key, rogue_cert: rogue_cert, rogue_key: rogue_key }
    end
  end

  def tls_get(port, ca_cert:, client_cert: nil, client_key: nil)
    http = Net::HTTP.new("127.0.0.1", port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    store = OpenSSL::X509::Store.new
    store.add_cert(ca_cert)
    http.cert_store = store
    if client_cert && client_key
      http.cert = client_cert
      http.key = client_key
    end
    http.read_timeout = 3
    http.open_timeout = 3
    http.start { |h| h.get("/whoami") }
  end

  def test_configuration_dsl_and_cli_mtls_options
    cfg = Ferrox::Configuration.new
    cfg.tls(cert: "/tmp/s.crt", key: "/tmp/s.key", ca: "/tmp/ca.pem", verify_client: "OPTIONAL")
    assert_equal "/tmp/s.crt", cfg.to_h[:tls_cert]
    assert_equal "/tmp/s.key", cfg.to_h[:tls_key]
    assert_equal "/tmp/ca.pem", cfg.to_h[:tls_ca]
    assert_equal :optional, cfg.to_h[:tls_verify_client]

    parsed = Ferrox::CLI.parse(%w[
      --tls-cert /tmp/s.crt
      --tls-key /tmp/s.key
      --tls-ca /tmp/ca.pem
      --tls-verify-client required
    ])
    assert_equal "/tmp/ca.pem", parsed[:tls_ca]
    assert_equal :required, parsed[:tls_verify_client]

    app = self.class.mtls_echo_app
    assert_raises(ArgumentError) do
      Ferrox::Server.new(app, tls_cert: "/tmp/s.crt", tls_key: "/tmp/s.key", tls_verify_client: :required)
    end
    assert_raises(ArgumentError) do
      Ferrox::Server.new(app, tls_ca: "/tmp/ca.pem")
    end
    assert_raises(ArgumentError) do
      Ferrox::Configuration.validate_tls_verify_client("strict")
    end
  end

  def self.mtls_echo_app
    lambda do |env|
      body = JSON.generate(
        "ssl_client_verify" => env["SSL_CLIENT_VERIFY"],
        "has_key" => env.key?("SSL_CLIENT_VERIFY")
      )
      [200, { "content-type" => "application/json" }, [body]]
    end
  end

  def test_mtls_required_accepts_trusted_and_rejects_missing_or_untrusted
    with_pki_files do |paths, objs|
      server = Ferrox::Server.new(
        self.class.mtls_echo_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        tls_cert: paths[:srv_cert],
        tls_key: paths[:srv_key],
        tls_ca: paths[:ca],
        tls_verify_client: :required
      )
      server.start
      port = server.port

      begin
        # Trusted client cert succeeds and sets SSL_CLIENT_VERIFY = "SUCCESS"
        res = tls_get(port, ca_cert: objs[:ca_cert], client_cert: objs[:cli_cert], client_key: objs[:cli_key])
        assert_equal "200", res.code
        json = JSON.parse(res.body)
        assert_equal "SUCCESS", json["ssl_client_verify"]
        assert_equal true, json["has_key"]

        # Missing client cert is rejected
        assert_raises(OpenSSL::SSL::SSLError, EOFError, Errno::ECONNRESET, Errno::EPIPE) do
          tls_get(port, ca_cert: objs[:ca_cert])
        end

        # Untrusted (rogue CA) client cert is rejected
        assert_raises(OpenSSL::SSL::SSLError, EOFError, Errno::ECONNRESET, Errno::EPIPE) do
          tls_get(port, ca_cert: objs[:ca_cert], client_cert: objs[:rogue_cert], client_key: objs[:rogue_key])
        end
      ensure
        server.stop
      end
    end
  end

  def test_mtls_optional_sets_header_only_when_verified_and_none_ignores_ca
    with_pki_files do |paths, objs|
      opt_server = Ferrox::Server.new(
        self.class.mtls_echo_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        tls_cert: paths[:srv_cert],
        tls_key: paths[:srv_key],
        tls_ca: paths[:ca],
        tls_verify_client: :optional
      )
      opt_server.start

      begin
        res_anon = tls_get(opt_server.port, ca_cert: objs[:ca_cert])
        assert_equal "200", res_anon.code
        json_anon = JSON.parse(res_anon.body)
        assert_equal false, json_anon["has_key"]
        assert_nil json_anon["ssl_client_verify"]

        res_authed = tls_get(
          opt_server.port,
          ca_cert: objs[:ca_cert],
          client_cert: objs[:cli_cert],
          client_key: objs[:cli_key]
        )
        assert_equal "200", res_authed.code
        json_authed = JSON.parse(res_authed.body)
        assert_equal true, json_authed["has_key"]
        assert_equal "SUCCESS", json_authed["ssl_client_verify"]
      ensure
        opt_server.stop
      end

      none_server = Ferrox::Server.new(
        self.class.mtls_echo_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        tls_cert: paths[:srv_cert],
        tls_key: paths[:srv_key],
        tls_ca: paths[:ca],
        tls_verify_client: :none
      )
      none_server.start

      begin
        res_none = tls_get(none_server.port, ca_cert: objs[:ca_cert])
        assert_equal "200", res_none.code
        json_none = JSON.parse(res_none.body)
        assert_equal false, json_none["has_key"]
      ensure
        none_server.stop
      end
    end
  end
end
