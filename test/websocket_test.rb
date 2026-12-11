# frozen_string_literal: true

require_relative "test_helper"
require "digest"
require "json"
require "socket"
require "tmpdir"

class WebSocketUpgradeTest < Minitest::Test
  class EchoHandler
    def initialize(protocol: nil, log_store: nil)
      @protocol = protocol
      @log_store = log_store
    end

    attr_reader :protocol

    def on_open(ws)
      @log_store&.write("open", "1")
      ws.write("welcome")
    end

    def on_message(ws, data)
      if data.encoding == Encoding::BINARY
        ws.write_binary(data)
      else
        ws.write("echo:#{data}")
      end
    end

    def on_close(_ws, code, reason)
      @log_store&.write("close", "#{code}:#{reason}")
    end

    def on_shutdown(ws)
      @log_store&.write("shutdown", "1")
      ws.write("shutting-down")
    end
  end

  def ws_handshake(sock, path: "/ws", key: "dGhlIHNhbXBsZSBub25jZQ==", version: "13", protocol: nil)
    req = +"GET #{path} HTTP/1.1\r\n"
    req << "Host: localhost\r\n"
    req << "Upgrade: websocket\r\n"
    req << "Connection: Upgrade\r\n"
    req << "Sec-WebSocket-Key: #{key}\r\n" if key
    req << "Sec-WebSocket-Version: #{version}\r\n" if version
    req << "Sec-WebSocket-Protocol: #{protocol}\r\n" if protocol
    req << "\r\n"
    sock.write(req)
    sock.flush

    buf = +""
    until buf.include?("\r\n\r\n")
      chunk = sock.readpartial(4096)
      buf << chunk
    end
    head, leftover = buf.split("\r\n\r\n", 2)
    [head, leftover || "".b]
  end

  def client_masked_frame(opcode, payload, fin: true, mask: [0x12, 0x34, 0x56, 0x78], masked: true)
    data = payload.b
    out = (+"").b
    out << ((fin ? 0x80 : 0x00) | (opcode & 0x0f))
    mask_bit = masked ? 0x80 : 0x00
    len = data.bytesize
    if len <= 125
      out << (mask_bit | len)
    elsif len <= 65_535
      out << (mask_bit | 126)
      out << [len].pack("n")
    else
      out << (mask_bit | 127)
      out << [len].pack("Q>")
    end
    if masked
      out << mask.pack("C4")
      data.each_byte.with_index do |b, idx|
        out << (b ^ mask[idx & 3])
      end
    else
      out << data
    end
    out
  end

  def read_server_frame(sock, buf)
    read_exact = lambda do |n|
      while buf.bytesize < n
        buf << sock.readpartial(16_384)
      end
      slice = buf.byteslice(0, n)
      buf.replace(buf.byteslice(n, buf.bytesize - n) || "".b)
      slice
    end

    hdr = read_exact.call(2).bytes
    fin = (hdr[0] & 0x80) != 0
    opcode = hdr[0] & 0x0f
    len7 = hdr[1] & 0x7f
    len = if len7 <= 125
      len7
    elsif len7 == 126
      read_exact.call(2).unpack1("n")
    else
      read_exact.call(8).unpack1("Q>")
    end
    payload = len.zero? ? "".b : read_exact.call(len)
    [fin, opcode, payload]
  end

  def test_handshake_validation_text_binary_large_fragmented_ping_and_close
    handler = Ractor.make_shareable(EchoHandler.new(protocol: "chat.v1"))
    app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/ws"
        if env["rack.upgrade?"] == :websocket
          [200, { "rack.upgrade" => handler, "x-ws-server" => "ferrox" }, []]
        else
          [426, {}, ["Upgrade Required"]]
        end
      else
        [200, { "content-type" => "text/plain" }, ["http:#{env['rack.upgrade?'].inspect}"]]
      end
    end

    server = Ferrox::Server.new(app, port: 0, workers: 2, mode: :ractor)
    server.start

    # Normal HTTP request has nil rack.upgrade?
    http_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/http"))
    assert_equal "200", http_res.code
    assert_equal "http:nil", http_res.body

    # Invalid WebSocket version returns 400
    bad_sock = TCPSocket.new("127.0.0.1", server.port)
    bad_head, = ws_handshake(bad_sock, version: "8")
    assert_includes bad_head, "400 Bad Request"
    bad_sock.close

    # Valid WebSocket session
    sock = TCPSocket.new("127.0.0.1", server.port)
    head, buf = ws_handshake(sock, protocol: "chat.v1")
    expected_accept = [
      Digest::SHA1.digest("dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    ].pack("m0")
    assert_includes head, "101 Switching Protocols"
    assert_includes head.downcase, "sec-websocket-accept: #{expected_accept.downcase}"
    assert_includes head.downcase, "sec-websocket-protocol: chat.v1"
    assert_includes head.downcase, "x-ws-server: ferrox"

    # Initial welcome from on_open
    _fin, op, payload = read_server_frame(sock, buf)
    assert_equal 0x1, op
    assert_equal "welcome", payload.force_encoding(Encoding::UTF_8)

    # Fragmented text + interleaved Ping -> expects auto-Pong then reassembled echo
    sock.write(client_masked_frame(0x1, "part1-", fin: false))
    sock.write(client_masked_frame(0x9, "hb"))
    sock.write(client_masked_frame(0x0, "part2", fin: true))

    _fin, op1, p1 = read_server_frame(sock, buf)
    assert_equal 0xA, op1
    assert_equal "hb".b, p1

    _fin, op2, p2 = read_server_frame(sock, buf)
    assert_equal 0x1, op2
    assert_equal "echo:part1-part2", p2.force_encoding(Encoding::UTF_8)

    # 16-bit (4 KiB) & 64-bit (70 KiB) binary frames
    big_bin = ("\xAA\x55".b * 35_000)
    sock.write(client_masked_frame(0x2, big_bin))
    _fin, op3, p3 = read_server_frame(sock, buf)
    assert_equal 0x2, op3
    assert_equal big_bin, p3

    # Graceful Close
    sock.write(client_masked_frame(0x8, [1000].pack("n") + "done"))
    _fin, op4, p4 = read_server_frame(sock, buf)
    assert_equal 0x8, op4
    assert_equal 1000, p4.byteslice(0, 2).unpack1("n")
    sock.close

    # Unmasked frame triggers 1002 protocol close
    sock2 = TCPSocket.new("127.0.0.1", server.port)
    _head2, buf2 = ws_handshake(sock2)
    _f, _o, _p = read_server_frame(sock2, buf2) # welcome
    sock2.write(client_masked_frame(0x1, "illegal", masked: false))
    _fin, op_err, p_err = read_server_frame(sock2, buf2)
    assert_equal 0x8, op_err
    assert_equal 1002, p_err.byteslice(0, 2).unpack1("n")
    sock2.close
  ensure
    sock&.close unless sock&.closed?
    sock2&.close unless sock2&.closed?
    bad_sock&.close unless bad_sock&.closed?
    server&.stop
  end

  def test_single_ractor_fiber_multiplexing_eight_websockets_and_http
    handler = Ractor.make_shareable(EchoHandler.new)
    app = Ractor.shareable_proc do |env|
      if env["PATH_INFO"] == "/ws" && env["rack.upgrade?"] == :websocket
        [200, { "rack.upgrade" => handler }, []]
      else
        [200, { "content-type" => "text/plain" }, ["http-concurrent-ok"]]
      end
    end

    # Only 1 worker Ractor: all 8 open WebSockets + HTTP MUST multiplex concurrently via Fibers!
    server = Ferrox::Server.new(app, port: 0, workers: 1, mode: :ractor, fiber_scheduler: true)
    server.start

    sockets = []
    bufs = []
    8.times do
      s = TCPSocket.new("127.0.0.1", server.port)
      head, b = ws_handshake(s)
      assert_includes head, "101 Switching Protocols"
      _fin, _op, welcome = read_server_frame(s, b)
      assert_equal "welcome", welcome
      sockets << s
      bufs << b
    end

    # While all 8 WS connections stay open idle, HTTP must respond immediately without blocking
    5.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ping"))
      assert_equal "200", res.code
      assert_equal "http-concurrent-ok", res.body
    end

    # Interleaved writes/reads across all 8 WebSocket connections
    sockets.each_with_index do |s, idx|
      s.write(client_masked_frame(0x1, "msg-#{idx}"))
    end
    sockets.each_with_index do |s, idx|
      _fin, op, msg = read_server_frame(s, bufs[idx])
      assert_equal 0x1, op
      assert_equal "echo:msg-#{idx}", msg
    end

    sockets.each_with_index do |s, idx|
      s.write(client_masked_frame(0x8, [1000].pack("n")))
      _fin, op, = read_server_frame(s, bufs[idx])
      assert_equal 0x8, op
      s.close
    end
  ensure
    sockets&.each { |s| s.close unless s.closed? }
    server&.stop
  end

  def test_unix_socket_websocket_and_graceful_shutdown_sends_1001
    Dir.mktmpdir do |dir|
      sock_path = File.join(dir, "ws.sock")
      store = Ferrox::Cache.new(max_entries: 16)
      handler = Ractor.make_shareable(EchoHandler.new(log_store: store))
      app = Ractor.shareable_proc do |env|
        env["rack.upgrade"] = handler if env["rack.upgrade?"] == :websocket
        [200, {}, []]
      end

      server = Ferrox::Server.new(app, unix: sock_path, workers: 1, mode: :ractor, fiber_scheduler: true)
      server.start

      client = UNIXSocket.new(sock_path)
      head, buf = ws_handshake(client)
      assert_includes head, "101 Switching Protocols"
      _fin, _op, welcome = read_server_frame(client, buf)
      assert_equal "welcome", welcome

      # Stop server while WS client is connected -> expects shutdown notice + 1001 Close frame
      stop_thread = Thread.new { server.stop }

      _f1, op1, msg1 = read_server_frame(client, buf)
      assert_equal 0x1, op1
      assert_equal "shutting-down", msg1

      _f2, op2, msg2 = read_server_frame(client, buf)
      assert_equal 0x8, op2
      assert_equal 1001, msg2.byteslice(0, 2).unpack1("n")

      stop_thread.join(5.0)
      assert_equal "1", store.read("shutdown")
      client.close
    ensure
      client&.close unless client&.closed?
      server&.stop
      store&.destroy
    end
  end
end
