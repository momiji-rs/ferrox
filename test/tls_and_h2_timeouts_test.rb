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
end
