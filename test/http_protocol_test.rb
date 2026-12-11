# frozen_string_literal: true

require "minitest/autorun"
require "socket"
require "timeout"
require "ferrox"

class HttpProtocolTest < Minitest::Test
  ONE_MIB = 1024 * 1024

  def setup
    @app = Ractor.shareable_proc do |env|
      path = env["PATH_INFO"]
      method = env["REQUEST_METHOD"]

      case path
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      when "/slow_ping"
        sleep 0.03
        [200, { "content-type" => "text/plain" }, ["slow-pong"]]
      when "/echo_body"
        body = env["rack.input"].read
        [200, { "content-type" => "text/plain" }, ["#{method}:#{body.bytesize}:#{body}"]]
      when /\A\/seq\/(.+)\z/
        [200, { "content-type" => "text/plain" }, ["seq:#{Regexp.last_match(1)}"]]
      when "/no_content"
        [204, { "x-empty" => "yes" }, ["should-not-appear"]]
      when "/not_modified"
        [304, { "etag" => '"v1"' }, ["should-not-appear"]]
      when "/head_test"
        [200, { "content-type" => "text/plain" }, ["head-body-must-not-be-sent"]]
      when "/head_with_cl"
        [200, { "content-type" => "text/plain", "content-length" => "28" }, ["head-body-must-not-be-sent"]]
      when "/headers_ok"
        [200, { "content-type" => "text/plain" }, ["headers-ok"]]
      when "/large_1m"
        [200, { "content-type" => "application/octet-stream" }, ["Z" * ONE_MIB]]
      else
        [404, { "content-type" => "text/plain" }, ["not-found"]]
      end
    end

    @server = Ferrox::Server.new(@app, host: "127.0.0.1", port: 0, workers: 2, mode: :ractor)
    @server.start
    @port = @server.port
  end

  def teardown
    @server&.stop
  end

  def connect_tcp(rcvbuf: nil)
    if rcvbuf
      sock = Socket.new(:INET, :STREAM, 0)
      sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, rcvbuf)
      sock.connect(Socket.sockaddr_in(@port, "127.0.0.1"))
      sock
    else
      sock = TCPSocket.new("127.0.0.1", @port)
      sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      sock
    end
  end

  # Reads a single HTTP/1.x response from `sock`, starting with any `buf` leftover
  # from prior pipelined reads. Returns [status_code, status_line, headers_hash, body, leftover_buf].
  def read_raw_response(sock, buf = +"", expect_body: true, timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    header_end = buf.index("\r\n\r\n")

    until header_end
      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      flunk("Timed out waiting for HTTP response headers") if remaining <= 0
      unless sock.wait_readable(remaining)
        flunk("Timed out waiting for socket readability (headers)")
      end

      chunk = sock.read_nonblock(16_384, exception: false)
      if chunk == :wait_readable
        next
      elsif chunk.nil?
        flunk("Unexpected EOF while reading response headers (buffer=#{buf.inspect})")
      end
      buf << chunk
      header_end = buf.index("\r\n\r\n")
    end

    head = buf.byteslice(0, header_end)
    rest = buf.byteslice((header_end + 4)..-1) || +""

    lines = head.split("\r\n")
    status_line = lines.shift
    status_code = Integer(status_line.split(" ", 3)[1])

    headers = {}
    lines.each do |line|
      k, v = line.split(":", 2)
      headers[k.strip.downcase] = v.strip
    end

    unless expect_body
      return [status_code, status_line, headers, +"", rest]
    end

    cl = headers["content-length"]&.to_i
    if cl
      while rest.bytesize < cl
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        flunk("Timed out waiting for response body (#{rest.bytesize}/#{cl} bytes)") if remaining <= 0
        unless sock.wait_readable(remaining)
          flunk("Timed out waiting for body readability (#{rest.bytesize}/#{cl})")
        end

        chunk = sock.read_nonblock(65_536, exception: false)
        if chunk == :wait_readable
          next
        elsif chunk.nil?
          flunk("Unexpected EOF reading body: got #{rest.bytesize}/#{cl} bytes")
        end
        rest << chunk
      end
      body = rest.byteslice(0, cl)
      leftover = rest.byteslice(cl..-1) || +""
      [status_code, status_line, headers, body, leftover]
    else
      # Read until EOF when no content-length
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break if remaining <= 0 || !sock.wait_readable(remaining)

        chunk = sock.read_nonblock(16_384, exception: false)
        break if chunk.nil?
        next if chunk == :wait_readable

        rest << chunk
      end
      [status_code, status_line, headers, rest, +""]
    end
  end

  def assert_socket_closed(sock, leftover = +"", timeout: 2.0)
    assert_equal "", leftover, "Expected no trailing bytes after closed response"
    assert sock.wait_readable(timeout), "Expected server to close socket (EOF)"
    data = sock.read(1)
    assert_nil data, "Expected EOF (nil) after server closed connection, got #{data.inspect}"
  rescue Errno::ECONNRESET
    # Peer reset also proves connection termination
    assert true
  end

  def test_one_byte_fragmented_post_reads
    sock = connect_tcp
    payload = "frag-payload-0123456789"
    req = +"POST /echo_body HTTP/1.1\r\n" \
           "Host: 127.0.0.1\r\n" \
           "Content-Length: #{payload.bytesize}\r\n" \
           "\r\n" \
           "#{payload}"

    req.each_byte do |byte|
      sock.write(byte.chr)
      sock.flush
    end

    code, _line, headers, body, leftover = read_raw_response(sock)
    assert_equal 200, code
    assert_equal "keep-alive", headers["connection"]
    assert_equal "POST:#{payload.bytesize}:#{payload}", body
    assert_equal "", leftover
  ensure
    sock&.close
  end

  def test_http_pipelining_five_requests_fifo_order
    sock = connect_tcp
    pipelined = (1..5).map do |i|
      "GET /seq/#{i} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    end.join

    sock.write(pipelined)
    sock.flush

    buf = +""
    (1..5).each do |i|
      code, _line, headers, body, buf = read_raw_response(sock, buf)
      assert_equal 200, code
      assert_equal "keep-alive", headers["connection"]
      assert_equal "seq:#{i}", body
    end
    assert_equal "", buf
  ensure
    sock&.close
  end

  def test_http10_without_connection_closes_socket
    sock = connect_tcp
    sock.write("GET /ping HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code, _line, headers, body, leftover = read_raw_response(sock)
    assert_equal 200, code
    assert_equal "close", headers["connection"]
    assert_equal "pong", body
    assert_socket_closed(sock, leftover)
  ensure
    sock&.close
  end

  def test_http10_with_connection_keep_alive_allows_second_request
    sock = connect_tcp
    sock.write("GET /seq/first HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
    sock.flush

    code1, _line, headers1, body1, buf = read_raw_response(sock)
    assert_equal 200, code1
    assert_equal "keep-alive", headers1["connection"]
    assert_equal "seq:first", body1

    sock.write("GET /seq/second HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code2, _line, headers2, body2, leftover = read_raw_response(sock, buf)
    assert_equal 200, code2
    assert_equal "close", headers2["connection"]
    assert_equal "seq:second", body2
    assert_socket_closed(sock, leftover)
  ensure
    sock&.close
  end

  def test_http11_default_keep_alive_and_explicit_close
    sock = connect_tcp
    sock.write("GET /seq/1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code1, _line, headers1, body1, buf = read_raw_response(sock)
    assert_equal 200, code1
    assert_equal "keep-alive", headers1["connection"]
    assert_equal "seq:1", body1

    sock.write("GET /seq/2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code2, _line, headers2, body2, buf = read_raw_response(sock, buf)
    assert_equal 200, code2
    assert_equal "keep-alive", headers2["connection"]
    assert_equal "seq:2", body2

    sock.write("GET /seq/3 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    sock.flush

    code3, _line, headers3, body3, leftover = read_raw_response(sock, buf)
    assert_equal 200, code3
    assert_equal "close", headers3["connection"]
    assert_equal "seq:3", body3
    assert_socket_closed(sock, leftover)
  ensure
    sock&.close
  end

  def test_chunked_transfer_encoding_with_extensions_trailers_split_and_keepalive
    sock = connect_tcp

    part1 = "POST /echo_body HTTP/1.1\r\n" \
            "Host: 127.0.0.1\r\n" \
            "Transfer-Encoding: chunked\r\n" \
            "\r\n" \
            "5;ext=1\r\n" \
            "hello\r\n" \
            "7;foo=bar;baz=2\r\n" \
            "-chunk"

    part2 = "-\r\n" \
            "a\r\n" \
            "0123456789\r\n" \
            "0;last=yes\r\n" \
            "X-Checksum: deadbeef\r\n" \
            "X-Trailer-Two: ok\r\n" \
            "\r\n"

    sock.write(part1)
    sock.flush
    sleep 0.01
    sock.write(part2)
    sock.flush

    code1, _line, headers1, body1, buf = read_raw_response(sock)
    assert_equal 200, code1
    assert_equal "keep-alive", headers1["connection"]
    expected = "hello-chunk-0123456789"
    assert_equal "POST:#{expected.bytesize}:#{expected}", body1

    # Verify same keep-alive socket works cleanly after chunked request with trailers
    sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code2, _line, _headers2, body2, leftover = read_raw_response(sock, buf)
    assert_equal 200, code2
    assert_equal "pong", body2
    assert_equal "", leftover
  ensure
    sock&.close
  end

  def test_no_body_status_codes_204_304_and_head_on_keep_alive
    sock = connect_tcp

    # 204 No Content
    sock.write("GET /no_content HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    code1, _line, headers1, _body1, buf = read_raw_response(sock, +"", expect_body: false)
    assert_equal 204, code1
    assert_equal "yes", headers1["x-empty"]
    assert_equal "", buf, "204 response must emit zero body bytes after CRLFCRLF"

    # 304 Not Modified
    sock.write("GET /not_modified HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    code2, _line, headers2, _body2, buf = read_raw_response(sock, buf, expect_body: false)
    assert_equal 304, code2
    assert_equal '"v1"', headers2["etag"]
    assert_equal "", buf, "304 response must emit zero body bytes after CRLFCRLF"

    # HEAD without explicit Content-Length
    sock.write("HEAD /head_test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    code3, _line, headers3, _body3, buf = read_raw_response(sock, buf, expect_body: false)
    assert_equal 200, code3
    assert_equal "26", headers3["content-length"]
    assert_equal "", buf, "HEAD response must emit zero body bytes after CRLFCRLF"

    # HEAD with explicit Content-Length preserved (still zero wire body bytes)
    sock.write("HEAD /head_with_cl HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    code4, _line, headers4, _body4, buf = read_raw_response(sock, buf, expect_body: false)
    assert_equal 200, code4
    assert_equal "28", headers4["content-length"]
    assert_equal "", buf, "HEAD response with Content-Length must still emit zero wire body bytes"

    # Subsequent GET on same keep-alive socket must succeed without stream desync
    sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    code5, _line, _headers5, body5, leftover = read_raw_response(sock, buf)
    assert_equal 200, code5
    assert_equal "pong", body5
    assert_equal "", leftover
  ensure
    sock&.close
  end

  def test_security_malformed_request_line
    sock = connect_tcp
    sock.write("BAD REQUEST\r\n\r\n")
    sock.flush

    code, line, headers, body, leftover = read_raw_response(sock)
    assert_equal 400, code
    assert_includes line, "400 Bad Request"
    assert_equal "close", headers["connection"]
    assert_equal "", body
    assert_socket_closed(sock, leftover)
  ensure
    sock&.close
  end

  def test_security_cl_and_te_smuggling_rejected
    sock = connect_tcp
    raw = "POST /echo_body HTTP/1.1\r\n" \
          "Host: 127.0.0.1\r\n" \
          "Content-Length: 5\r\n" \
          "Transfer-Encoding: chunked\r\n" \
          "\r\n" \
          "5\r\nhello\r\n0\r\n\r\n"
    sock.write(raw)
    sock.flush

    code, line, headers, body, leftover = read_raw_response(sock)
    assert_equal 400, code
    assert_includes line, "400 Bad Request"
    assert_equal "close", headers["connection"]
    assert_equal "", body
    assert_socket_closed(sock, leftover)
  ensure
    sock&.close
  end

  def test_security_conflicting_dual_content_length_rejected
    sock = connect_tcp
    raw = "POST /echo_body HTTP/1.1\r\n" \
          "Host: 127.0.0.1\r\n" \
          "Content-Length: 5\r\n" \
          "Content-Length: 6\r\n" \
          "\r\n" \
          "hello!"
    sock.write(raw)
    sock.flush

    code, line, headers, body, leftover = read_raw_response(sock)
    assert_equal 400, code
    assert_includes line, "400 Bad Request"
    assert_equal "close", headers["connection"]
    assert_equal "", body
    assert_socket_closed(sock, leftover)
  ensure
    sock&.close
  end

  def test_security_negative_and_invalid_content_length_rejected
    ["-1", "abc", "5, 5", "+5"].each do |bad_cl|
      sock = connect_tcp
      begin
        raw = "POST /echo_body HTTP/1.1\r\n" \
              "Host: 127.0.0.1\r\n" \
              "Content-Length: #{bad_cl}\r\n" \
              "\r\n"
        sock.write(raw)
        sock.flush

        code, line, headers, body, leftover = read_raw_response(sock)
        assert_equal 400, code, "Expected 400 for Content-Length: #{bad_cl}"
        assert_includes line, "400 Bad Request"
        assert_equal "close", headers["connection"]
        assert_equal "", body
        assert_socket_closed(sock, leftover)
      ensure
        sock&.close
      end
    end
  end

  def test_security_oversized_headers_count_returns_431
    # Boundary: 64 headers (Host + 63 custom headers) should succeed
    ok_sock = connect_tcp
    ok_headers = (1..63).map { |i| "X-H-#{i}: v\r\n" }.join
    ok_sock.write("GET /headers_ok HTTP/1.1\r\nHost: 127.0.0.1\r\n#{ok_headers}\r\n")
    ok_sock.flush
    ok_code, _line, _h, ok_body, _leftover = read_raw_response(ok_sock)
    assert_equal 200, ok_code
    assert_equal "headers-ok", ok_body
    ok_sock.close

    # > 64 headers (Host + 64 custom headers = 65) -> 431
    sock = connect_tcp
    too_many = (1..64).map { |i| "X-H-#{i}: v\r\n" }.join
    sock.write("GET /headers_ok HTTP/1.1\r\nHost: 127.0.0.1\r\n#{too_many}\r\n")
    sock.flush

    code, line, headers, body, leftover = read_raw_response(sock)
    assert_equal 431, code
    assert_includes line, "431"
    assert_equal "close", headers["connection"]
    assert_equal "", body
    assert_socket_closed(sock, leftover)
  ensure
    ok_sock&.close
    sock&.close
  end

  def test_security_oversized_body_returns_413
    capped = Ferrox::Server.new(
      @app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      max_body_size: ONE_MIB
    ).start

    # Header-declared > max_body_size (1 MiB)
    sock1 = TCPSocket.new("127.0.0.1", capped.port)
    sock1.write("POST /echo_body HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: #{ONE_MIB + 1}\r\n\r\n")
    sock1.flush

    code1, line1, headers1, body1, leftover1 = read_raw_response(sock1)
    assert_equal 413, code1
    assert_includes line1, "413"
    assert_equal "close", headers1["connection"]
    assert_equal "", body1
    assert_socket_closed(sock1, leftover1)
    sock1.close

    # Streaming > max_body_size payload
    sock2 = TCPSocket.new("127.0.0.1", capped.port)
    hdr = "POST /echo_body HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: #{ONE_MIB + 64}\r\n\r\n"
    begin
      sock2.write(hdr)
      sock2.write("A" * (ONE_MIB + 64))
      sock2.flush
    rescue Errno::EPIPE, Errno::ECONNRESET
      # Expected if peer closes after sending 413
    end

    code2, line2, headers2, body2, leftover2 = read_raw_response(sock2)
    assert_equal 413, code2
    assert_includes line2, "413"
    assert_equal "close", headers2["connection"]
    assert_equal "", body2
    assert_socket_closed(sock2, leftover2)
  ensure
    sock1&.close
    sock2&.close
    capped&.stop
  end

  def test_half_sent_request_disconnect_does_not_crash_server
    5.times do |i|
      sock = connect_tcp
      if i.even?
        sock.write("POST /echo_body HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500\r\n\r\npartial")
      else
        sock.write("GET /ping HTTP/1.")
      end
      sock.flush
      sock.close
    end

    verify_sock = connect_tcp
    verify_sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    verify_sock.flush
    code, _line, _headers, body, _leftover = read_raw_response(verify_sock)
    assert_equal 200, code
    assert_equal "pong", body
  ensure
    verify_sock&.close
  end

  def test_large_1m_response_backpressure_and_aborted_client_recovery
    # 1) Full 1 MiB response read cleanly under constrained SO_RCVBUF backpressure (128 KiB, set pre-connect
    #    above Linux's 64 KiB loopback MTU to avoid kernel SWS stalls), then reuse keep-alive.
    sock = connect_tcp(rcvbuf: 131_072)
    sock.write("GET /large_1m HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    sleep 0.02

    code, _line, headers, body, buf = read_raw_response(sock, +"", timeout: 5.0)
    assert_equal 200, code
    assert_equal ONE_MIB.to_s, headers["content-length"]
    assert_equal ONE_MIB, body.bytesize
    assert_equal "Z" * 1024, body.byteslice(0, 1024)
    assert_equal "Z" * 1024, body.byteslice(-1024, 1024)

    sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    code2, _line2, _h2, body2, _leftover = read_raw_response(sock, buf)
    assert_equal 200, code2
    assert_equal "pong", body2
    sock.close

    # 2) Aborted client mid-1 MiB response
    aborted = connect_tcp(rcvbuf: 131_072)
    aborted.write("GET /large_1m HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    aborted.flush
    aborted.wait_readable(3.0)
    partial = aborted.readpartial(1024)
    assert_operator partial.bytesize, :>, 0
    aborted.close

    # 3) Server remains completely responsive for subsequent requests
    healthy = connect_tcp
    healthy.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    healthy.flush
    code3, _line3, _h3, body3, buf3 = read_raw_response(healthy)
    assert_equal 200, code3
    assert_equal "pong", body3

    healthy.write("GET /large_1m HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    healthy.flush
    code4, _line4, _h4, body4, _leftover4 = read_raw_response(healthy, buf3, timeout: 5.0)
    assert_equal 200, code4
    assert_equal ONE_MIB, body4.bytesize
  ensure
    sock&.close
    aborted&.close
    healthy&.close
  end

  def test_pipelined_request_arriving_while_inflight_epollet
    sock = connect_tcp
    sock.write("GET /slow_ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush
    # Send second request while the first is still InFlight on the server
    sleep 0.008
    sock.write("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    sock.flush

    code1, _line1, _h1, body1, buf = read_raw_response(sock)
    assert_equal 200, code1
    assert_equal "slow-pong", body1

    code2, _line2, _h2, body2, leftover = read_raw_response(sock, buf)
    assert_equal 200, code2
    assert_equal "pong", body2
    assert_equal "", leftover
  ensure
    sock&.close
  end
end
