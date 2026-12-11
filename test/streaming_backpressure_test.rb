# frozen_string_literal: true

require_relative "test_helper"
require "digest"
require "socket"

if defined?(IO::Buffer)
  begin
    prev_exp = Warning[:experimental]
    Warning[:experimental] = false
    IO::Buffer.new(0)
  ensure
    Warning[:experimental] = prev_exp
  end
end

class StreamingBackpressureTest < Minitest::Test
  H2_PREFACE = ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").b
  ONE_MIB = 1_048_576

  def self.build_stream_app(port_channel)
    Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/fast"
        [200, { "content-type" => "text/plain" }, ["fast-ok"]]
      when "/stream10m", "/stream4m", "/stream20m"
        total_chunks = case env["PATH_INFO"]
        when "/stream20m" then 20
        when "/stream4m" then 4
        else 10
        end
        body = proc do |stream|
          port_channel.send(:started)
          chunk = ("A1b2C3d4" * (ONE_MIB / 8)).b
          total_chunks.times do |i|
            stream.write(chunk)
            port_channel.send([:chunk, i + 1])
          end
          port_channel.send(:done)
        rescue IOError => e
          port_channel.send([:io_error, e.message])
        end
        [200, { "content-type" => "application/octet-stream" }, body]
      else
        [404, {}, ["not found"]]
      end
    end
  end

  def connect_small_rcvbuf(port, rcvbuf = 8192)
    sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
    sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, rcvbuf)
    sock.connect(Socket.sockaddr_in(port, "127.0.0.1"))
    sock
  end

  def read_http_headers(sock, timeout: 5.0)
    buf = (+"").b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      idx = buf.index("\r\n\r\n")
      return [buf.byteslice(0, idx + 4), buf.byteslice(idx + 4, buf.bytesize - idx - 4)] if idx

      rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise "Timeout waiting for headers" if rem <= 0
      raise "Timeout selecting socket" unless IO.select([sock], nil, nil, rem)

      buf << sock.read_nonblock(4096)
    rescue IO::WaitReadable
      next
    end
  end

  def read_chunked_body_digest(sock, leftover, timeout: 15.0)
    buf = leftover.b
    total_bytes = 0
    digest = Digest::SHA256.new
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout

    fill = lambda do |needed|
      while buf.bytesize < needed
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "Timeout reading chunked body (read #{total_bytes} bytes)" if rem <= 0
        raise "Timeout selecting socket" unless IO.select([sock], nil, nil, rem)

        begin
          buf << sock.read_nonblock(65_536)
        rescue IO::WaitReadable
          next
        end
      end
    end

    loop do
      loop do
        idx = buf.index("\r\n")
        break if idx

        fill.call(buf.bytesize + 1)
      end
      crlf = buf.index("\r\n")
      size_hex = buf.byteslice(0, crlf)
      buf = buf.byteslice(crlf + 2, buf.bytesize - crlf - 2)
      chunk_len = size_hex.to_i(16)
      if chunk_len.zero?
        fill.call(2)
        break
      end
      fill.call(chunk_len + 2)
      piece = buf.byteslice(0, chunk_len)
      digest.update(piece)
      total_bytes += piece.bytesize
      buf = buf.byteslice(chunk_len + 2, buf.bytesize - chunk_len - 2)
    end

    [total_bytes, digest.hexdigest]
  end

  def drain_events_nonblock(queue)
    out = []
    loop do
      out << queue.pop(true)
    rescue ThreadError
      break
    end
    out
  end

  def h2_frame(ftype, flags, stream_id, payload)
    len = payload.bytesize
    [
      (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff,
      ftype, flags, stream_id & 0x7fff_ffff
    ].pack("C5N") + payload.b
  end

  def h2_read_frame(io, timeout: 10.0)
    raise "Timeout waiting for H2 frame" unless IO.select([io], nil, nil, timeout)

    hdr = io.read(9)
    return nil if hdr.nil? || hdr.bytesize < 9

    b0, b1, b2, ftype, flags, sid = hdr.unpack("C5N")
    len = (b0 << 16) | (b1 << 8) | b2
    payload = len.positive? ? io.read(len) : "".b
    [ftype, flags, sid & 0x7fff_ffff, payload]
  end

  def encode_h2_str(str)
    b = str.b
    [b.bytesize].pack("C") + b
  end

  def encode_h2_headers(pairs)
    out = (+"").b
    pairs.each do |k, v|
      out << 0x00
      out << encode_h2_str(k)
      out << encode_h2_str(v)
    end
    out
  end

  [
    [:threaded, false],
    [:ractor, true],
    [:ractor, false]
  ].each do |mode, scheduler|
    define_method("test_slow_client_stalls_producer_and_completes_10m_in_#{mode}_sched_#{scheduler}") do
      port_ch = Ractor::Port.new
      events = Thread::Queue.new
      relay = Thread.new do
        loop do
          msg = port_ch.receive
          events << msg
          break if msg == :done || (msg.is_a?(Array) && msg[0] == :io_error)
        rescue Ractor::ClosedError
          break
        end
      end

      app = self.class.build_stream_app(port_ch)
      server = Ferrox::Server.new(
        app,
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: scheduler
      )
      server.start

      sock = connect_small_rcvbuf(server.port, 8192)
      sock.write("GET /stream10m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
      sock.flush

      _hdr, leftover = read_http_headers(sock)
      # Wait while client does NOT read from socket; producer must stall well before 10 chunks
      sleep 0.35
      seen = drain_events_nonblock(events)
      max_chunk_while_paused = seen.select { |e| e.is_a?(Array) && e[0] == :chunk }.map { |e| e[1] }.max || 0
      assert_operator max_chunk_while_paused, :<=, 3,
                      "Expected backpressure to stall producer <= 3 MiB while paused, saw #{max_chunk_while_paused} chunks"
      refute_includes seen, :done

      # Now drain the entire 10 MiB response and verify integrity
      expected_chunk = ("A1b2C3d4" * (ONE_MIB / 8)).b
      expected_digest = Digest::SHA256.hexdigest(expected_chunk * 10)
      total_bytes, actual_digest = read_chunked_body_digest(sock, leftover)
      assert_equal 10 * ONE_MIB, total_bytes
      assert_equal expected_digest, actual_digest

      relay.join(5)
    ensure
      sock&.close
      port_ch&.close rescue nil
      server&.stop
      relay&.join(2)
    end
  end

  def test_ractor_fiber_scheduler_concurrent_fast_requests_while_stream_parked
    port_ch = Ractor::Port.new
    events = Thread::Queue.new
    relay = Thread.new do
      loop do
        msg = port_ch.receive
        events << msg
        break if msg == :done || (msg.is_a?(Array) && msg[0] == :io_error)
      rescue Ractor::ClosedError
        break
      end
    end

    app = self.class.build_stream_app(port_ch)
    server = Ferrox::Server.new(
      app,
      port: 0,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true
    )
    server.start

    slow = connect_small_rcvbuf(server.port, 8192)
    slow.write("GET /stream10m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    slow.flush
    _hdr, leftover = read_http_headers(slow)

    # Give the single Ractor worker time to park the slow stream Fiber on backpressure
    sleep 0.2

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    10.times do
      res = Net::HTTP.start("127.0.0.1", server.port) { |h| h.get("/fast") }
      assert_equal "200", res.code
      assert_equal "fast-ok", res.body
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_operator elapsed, :<, 0.8, "Fast requests were blocked by parked stream fiber (#{elapsed}s)"

    # Verify slow stream resumes cleanly and delivers all 10 MiB
    expected_chunk = ("A1b2C3d4" * (ONE_MIB / 8)).b
    total_bytes, actual_digest = read_chunked_body_digest(slow, leftover)
    assert_equal 10 * ONE_MIB, total_bytes
    assert_equal Digest::SHA256.hexdigest(expected_chunk * 10), actual_digest
    relay.join(5)
  ensure
    slow&.close
    port_ch&.close rescue nil
    server&.stop
    relay&.join(2)
  end

  [
    [:threaded, false],
    [:ractor, true]
  ].each do |mode, scheduler|
    define_method("test_client_disconnect_mid_backpressure_wakes_with_ioerror_in_#{mode}_sched_#{scheduler}") do
      port_ch = Ractor::Port.new
      app = self.class.build_stream_app(port_ch)
      server = Ferrox::Server.new(
        app,
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: scheduler
      )
      server.start

      sock = connect_small_rcvbuf(server.port, 8192)
      sock.write("GET /stream20m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
      sock.flush
      read_http_headers(sock)

      # Ensure stream producer started and entered backpressure stall
      first = port_ch.receive
      assert_equal :started, first
      sleep 0.15

      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      sock.close
      sock = nil

      got_err = false
      loop do
        msg = port_ch.receive
        if msg.is_a?(Array) && msg[0] == :io_error
          got_err = true
          break
        elsif msg == :done
          break
        end
      end
      wake_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      assert got_err, "Expected IOError when client disconnected mid-backpressure"
      assert_operator wake_elapsed, :<, 1.5
    ensure
      sock&.close rescue nil
      port_ch&.close rescue nil
      server&.stop
    end
  end

  def test_h2c_streaming_backpressure_and_rst_stream_wake
    port_ch = Ractor::Port.new
    events = Thread::Queue.new
    relay = Thread.new do
      loop do
        msg = port_ch.receive
        events << msg
        break if msg == :close_relay
      rescue Ractor::ClosedError
        break
      end
    end

    app = self.class.build_stream_app(port_ch)
    server = Ferrox::Server.new(
      app,
      port: 0,
      workers: 1,
      mode: :ractor,
      fiber_scheduler: true
    )
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write(H2_PREFACE)
    sock.write(h2_frame(0x4, 0, 0, ""))
    h1 = encode_h2_headers([[":method", "GET"], [":path", "/stream4m"], [":scheme", "http"]])
    sock.write(h2_frame(0x1, 0x1 | 0x4, 1, h1))
    sock.flush

    # Read initial HEADERS + 65,535 bytes of stream 1 window without sending WINDOW_UPDATE
    stream1_body = (+"").b
    loop do
      ftype, flags, sid, payload = h2_read_frame(sock)
      break if ftype.nil?

      if ftype == 0x4 && (flags & 0x1).zero?
        sock.write(h2_frame(0x4, 0x1, 0, ""))
        sock.flush
      elsif sid == 1 && ftype == 0x0
        stream1_body << payload
        break if stream1_body.bytesize >= 65_535
      end
    end
    assert_equal 65_535, stream1_body.bytesize

    # Producer must stall on H2 flow-control + outbound cap well under 4 chunks!
    sleep 0.3
    seen = drain_events_nonblock(events)
    max_chunk = seen.select { |e| e.is_a?(Array) && e[0] == :chunk }.map { |e| e[1] }.max || 0
    assert_operator max_chunk, :<=, 2, "Expected H2 backpressure to stall <= 2 MiB, saw #{max_chunk} chunks"
    refute_includes seen, :done

    # Replenish flow-control windows and drain full 4 MiB stream 1
    sock.write(h2_frame(0x8, 0, 0, [65_535].pack("N")))
    sock.write(h2_frame(0x8, 0, 1, [65_535].pack("N")))
    sock.flush
    loop do
      ftype, flags, sid, payload = h2_read_frame(sock)
      break if ftype.nil?

      if sid == 1 && ftype == 0x0
        stream1_body << payload
        unless payload.empty?
          inc = [payload.bytesize].pack("N")
          sock.write(h2_frame(0x8, 0, 0, inc))
          sock.write(h2_frame(0x8, 0, 1, inc))
          sock.flush
        end
        break if (flags & 0x1) != 0
      end
    end
    expected_chunk = ("A1b2C3d4" * (ONE_MIB / 8)).b
    assert_equal 4 * ONE_MIB, stream1_body.bytesize
    assert_equal Digest::SHA256.hexdigest(expected_chunk * 4), Digest::SHA256.hexdigest(stream1_body)

    # Clear queued events, open stream 3 (/stream20m), wait for stall, then send RST_STREAM
    sleep 0.05
    drain_events_nonblock(events)
    h3 = encode_h2_headers([[":method", "GET"], [":path", "/stream20m"], [":scheme", "http"]])
    sock.write(h2_frame(0x1, 0x1 | 0x4, 3, h3))
    sock.flush
    # Read initial 65,535 bytes of stream 3
    s3_bytes = 0
    while s3_bytes < 65_535
      ftype, _flags, sid, payload = h2_read_frame(sock)
      break if ftype.nil?

      s3_bytes += payload.bytesize if sid == 3 && ftype == 0x0
    end
    sleep 0.15
    drain_events_nonblock(events)

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    sock.write(h2_frame(0x3, 0, 3, [0x8].pack("N"))) # RST_STREAM CANCEL
    sock.flush

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
    got_err = false
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      msg = events.pop
      if msg.is_a?(Array) && msg[0] == :io_error
        got_err = true
        break
      end
    end
    assert got_err, "Expected IOError on H2 RST_STREAM during backpressure"
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 1.5
  ensure
    sock&.close
    port_ch&.send(:close_relay) rescue nil
    port_ch&.close rescue nil
    server&.stop
    relay&.join(2)
  end
end
