# frozen_string_literal: true

require_relative "test_helper"
require "json"
require "net/http"
require "rack"
require "socket"
require "tmpdir"

class RemoteAddrAndHeadersSecurityTest < Minitest::Test
  def self.inspect_env_app
    lambda do |env|
      payload = {
        "remote_addr" => env["REMOTE_ADDR"],
        "xff" => env["HTTP_X_FORWARDED_FOR"],
        "has_xff" => env.key?("HTTP_X_FORWARDED_FOR"),
        "xfp" => env["HTTP_X_FORWARDED_PROTO"],
        "x_auth_user" => env["HTTP_X_AUTH_USER"],
        "has_x_auth_user" => env.key?("HTTP_X_AUTH_USER"),
        "x_custom" => env["HTTP_X_CUSTOM_HEADER"]
      }
      [200, { "content-type" => "application/json" }, [JSON.generate(payload)]]
    end
  end

  def rack_client_ip(json)
    rack_env = { "REMOTE_ADDR" => json["remote_addr"] }
    rack_env["HTTP_X_FORWARDED_FOR"] = json["xff"] if json["has_xff"]
    Rack::Request.new(rack_env).ip
  end

  def h2_frame(ftype, flags, stream_id, payload = "".b)
    len = payload.bytesize
    [len >> 16, (len >> 8) & 0xff, len & 0xff, ftype, flags, stream_id & 0x7fffffff].pack("CCCcCN").b + payload.b
  end

  def encode_h2_str(str)
    b = str.b
    raise "string too long" if b.bytesize >= 127

    [b.bytesize].pack("C") + b
  end

  def encode_h2_literal_never_indexed(name, val)
    "\x10".b + encode_h2_str(name) + encode_h2_str(val)
  end

  def encode_h2_headers(method:, path:, authority:, headers: [])
    block = (+"").b
    block << encode_h2_literal_never_indexed(":method", method)
    block << encode_h2_literal_never_indexed(":path", path)
    block << encode_h2_literal_never_indexed(":scheme", "http")
    block << encode_h2_literal_never_indexed(":authority", authority)
    headers.each { |k, v| block << encode_h2_literal_never_indexed(k, v) }
    block
  end

  def read_h2_frame(sock, timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    hdr = (+"").b
    while hdr.bytesize < 9
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 header" if rem <= 0

      IO.select([sock], nil, nil, rem)
      hdr << sock.read_nonblock(9 - hdr.bytesize)
    end
    b0, b1, b2, ftype, flags, sid = hdr.unpack("CCCCCN")
    len = (b0 << 16) | (b1 << 8) | b2
    sid &= 0x7fffffff
    payload = (+"").b
    while payload.bytesize < len
      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timed out reading h2 payload" if rem <= 0

      IO.select([sock], nil, nil, rem)
      payload << sock.read_nonblock(len - payload.bytesize)
    end
    [ftype, flags, sid, payload]
  rescue IO::WaitReadable
    retry
  end

  def host_header(host, port)
    host.include?(":") ? "[#{host}]:#{port}" : "#{host}:#{port}"
  end

  def h2c_get(host, port, headers: [])
    TCPSocket.open(host, port) do |sock|
      sock.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
      sock.write(h2_frame(0x4, 0x0, 0))
      hdr_block = encode_h2_headers(
        method: "GET",
        path: "/",
        authority: host_header(host, port),
        headers: headers
      )
      sock.write(h2_frame(0x1, 0x5, 1, hdr_block))

      body = (+"").b
      loop do
        ftype, flags, sid, payload = read_h2_frame(sock)
        if ftype == 0x4 && (flags & 0x1).zero?
          sock.write(h2_frame(0x4, 0x1, 0))
        elsif ftype == 0x0 && sid == 1
          body << payload
          break if (flags & 0x1) != 0
        elsif ftype == 0x1 && sid == 1 && (flags & 0x1) != 0
          break
        end
      end
      JSON.parse(body)
    end
  end

  def raw_http1_get(host, port, raw_headers = [])
    TCPSocket.open(host, port) do |sock|
      req = +"GET / HTTP/1.1\r\nHost: #{host_header(host, port)}\r\n"
      raw_headers.each { |k, v| req << "#{k}: #{v}\r\n" }
      req << "Connection: close\r\n\r\n"
      sock.write(req)
      raw = sock.read
      _head, body = raw.split("\r\n\r\n", 2)
      JSON.parse(body)
    end
  end

  def test_remote_addr_reflects_peer_ip_across_h1_h2_ipv4_ipv6_and_unix
    %i[ractor threaded].each do |mode|
      # 127.0.0.1 over HTTP/1.1 & HTTP/2
      srv_v4 = Ferrox::Server.new(self.class.inspect_env_app, host: "127.0.0.1", port: 0, workers: 2, mode: mode).start
      begin
        assert_equal "127.0.0.1", raw_http1_get("127.0.0.1", srv_v4.port)["remote_addr"]
        assert_equal "127.0.0.1", h2c_get("127.0.0.1", srv_v4.port)["remote_addr"]
      ensure
        srv_v4.stop
      end

      # IPv6 loopback (::1) over HTTP/1.1 & HTTP/2 — must report "::1", not "127.0.0.1"
      srv_v6 = Ferrox::Server.new(self.class.inspect_env_app, host: "::1", port: 0, workers: 2, mode: mode).start
      begin
        assert_equal "::1", raw_http1_get("::1", srv_v6.port)["remote_addr"]
        assert_equal "::1", h2c_get("::1", srv_v6.port)["remote_addr"]
      ensure
        srv_v6.stop
      end

      # Unix domain socket falls back to "127.0.0.1"
      Dir.mktmpdir("ferrox-uds-ra") do |dir|
        sock_path = File.join(dir, "app.sock")
        srv_uds = Ferrox::Server.new(self.class.inspect_env_app, unix: sock_path, workers: 1, mode: mode).start
        begin
          UNIXSocket.open(sock_path) do |sock|
            sock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            raw = sock.read
            _head, body = raw.split("\r\n\r\n", 2)
            assert_equal "127.0.0.1", JSON.parse(body)["remote_addr"]
          end
        ensure
          srv_uds.stop
        end
      end
    end

    # Non-loopback IPv4 interface if available (exact Issue #3 scenario)
    non_loopback = Socket.ip_address_list.find do |addr|
      addr.ipv4? && !addr.ipv4_loopback? && !addr.ip_address.start_with?("169.254.")
    end
    if non_loopback
      ip = non_loopback.ip_address
      srv = Ferrox::Server.new(self.class.inspect_env_app, host: "0.0.0.0", port: 0, workers: 2, mode: :threaded).start
      begin
        assert_equal ip, raw_http1_get(ip, srv.port)["remote_addr"]
        assert_equal ip, h2c_get(ip, srv.port)["remote_addr"]
      ensure
        srv.stop
      end
    end
  end
end
