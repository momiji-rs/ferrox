# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "rackup/handler/ferrox"
require "open3"
require "rbconfig"
require "socket"
require "tmpdir"

class ShutdownTimeoutTest < Minitest::Test
  H2_PREFACE = ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").b

  def self.slow_app
    Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/ping"
        [200, { "content-type" => "text/plain" }, ["pong"]]
      else
        sleep 2.5
        [200, { "content-type" => "text/plain" }, ["done\n"]]
      end
    end
  end

  def find_free_port
    srv = TCPServer.new("127.0.0.1", 0)
    port = srv.addr[1]
    srv.close
    port
  end

  def wait_until(timeout: 15.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "Timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.05
    end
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

  def test_configuration_cli_and_rackup_shutdown_timeout_options
    cfg = Ferrox::Configuration.new do
      request_timeout 20.0
      shutdown_timeout 45.5
    end
    assert_in_delta 45.5, cfg.to_h[:shutdown_timeout], 0.001

    cfg_nil = Ferrox::Configuration.new { shutdown_timeout nil }
    assert_nil cfg_nil.to_h[:shutdown_timeout]

    assert_raises(ArgumentError) do
      Ferrox::Configuration.validate_non_negative_float("shutdown_timeout", -1)
    end

    parsed = Ferrox::CLI.parse(%w[--shutdown-timeout 12.5 app.ru], {})
    assert_in_delta 12.5, parsed[:shutdown_timeout], 0.001

    help_out = StringIO.new
    Ferrox::CLI.run(["--help"], {}, stdout: help_out, stderr: StringIO.new)
    assert_includes help_out.string, "--shutdown-timeout"

    mapped = Rackup::Handler::Ferrox.send(:map_options, shutdown_timeout: "18.5")
    assert_in_delta 18.5, mapped[:shutdown_timeout], 0.001
    assert_includes Rackup::Handler::Ferrox.valid_options.keys, "shutdown_timeout=SEC"

    srv_default = Ferrox::Server.new(self.class.slow_app, port: 0, workers: 1, request_timeout: 22.0)
    assert_in_delta 22.0, srv_default.shutdown_timeout, 0.001

    srv_zero_rt = Ferrox::Server.new(self.class.slow_app, port: 0, workers: 1, request_timeout: 0)
    assert_in_delta 30.0, srv_zero_rt.shutdown_timeout, 0.001

    srv_explicit = Ferrox::Server.new(self.class.slow_app, port: 0, workers: 1, request_timeout: 30.0, shutdown_timeout: 7.5)
    assert_in_delta 7.5, srv_explicit.shutdown_timeout, 0.001
  end

  %i[threaded ractor].each do |mode|
    define_method("test_single_process_#{mode}_drains_over_2s_request") do
      server = Ferrox::Server.new(
        self.class.slow_app,
        port: 0,
        workers: 2,
        mode: mode,
        request_timeout: 10.0
      )
      server.start
      started_at = nil
      client = Thread.new do
        started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        Net::HTTP.start("127.0.0.1", server.port, read_timeout: 15) do |http|
          http.get("/slow")
        end
      end

      wait_until { started_at && server.stats[:in_flight_requests] >= 1 }
      sleep 0.15
      server.stop

      res = client.value
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at
      assert_equal "200", res.code
      assert_equal "done\n", res.body
      assert_operator elapsed, :>=, 2.3
    ensure
      server&.stop
    end
  end

  def test_h2c_drains_over_2s_request_on_shutdown
    server = Ferrox::Server.new(
      self.class.slow_app,
      port: 0,
      workers: 2,
      mode: :ractor,
      request_timeout: 10.0
    )
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write(H2_PREFACE)
    sock.write(h2_frame(0x4, 0, 0, "")) # empty client SETTINGS

    # HPACK literal without indexing for :method GET, :path /slow, :scheme http
    hpack = (+"").b
    hpack << 0x82 # :method GET
    hpack << [0x04, 5].pack("CC") + "/slow" # :path /slow (static index 4)
    hpack << 0x86 # :scheme http
    sock.write(h2_frame(0x1, 0x1 | 0x4, 1, hpack)) # END_STREAM | END_HEADERS
    sock.flush

    wait_until { server.stats[:in_flight_requests] >= 1 }
    stop_thread = Thread.new { server.stop }

    body = (+"").b
    got_end_stream = false
    loop do
      ftype, flags, sid, payload = h2_read_frame(sock, timeout: 10.0)
      break if ftype.nil?

      if ftype == 0x4 && (flags & 0x1).zero?
        sock.write(h2_frame(0x4, 0x1, 0, "")) # SETTINGS ACK
        sock.flush
      elsif sid == 1 && ftype == 0x0
        body << payload
        if (flags & 0x1) != 0
          got_end_stream = true
          break
        end
      elsif sid == 1 && ftype == 0x1 && (flags & 0x1) != 0
        got_end_stream = true
        break
      end
    end
    stop_thread.join

    assert got_end_stream, "Expected H2 stream 1 END_STREAM during graceful shutdown"
    assert_equal "done\n", body
  ensure
    sock&.close
    server&.stop
  end

  def test_explicit_short_shutdown_timeout_cuts_off_slow_request
    server = Ferrox::Server.new(
      self.class.slow_app,
      port: 0,
      workers: 1,
      mode: :threaded,
      request_timeout: 10.0,
      shutdown_timeout: 0.3
    )
    server.start

    sock = TCPSocket.new("127.0.0.1", server.port)
    sock.write("GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    sock.flush

    wait_until { server.stats[:in_flight_requests] >= 1 }
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    stop_thread = Thread.new { server.stop }
    raw = IO.select([sock], nil, nil, 1.5) ? sock.read : nil
    drop_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    stop_thread.join

    assert_equal "", raw
    assert_operator drop_elapsed, :<, 1.2
  ensure
    sock&.close
    server&.stop
  end

  [1, 2].each do |proc_count|
    define_method("test_subprocess_sigterm_p#{proc_count}_drains_over_2s_request") do
      Dir.mktmpdir do |dir|
        ru_path = File.join(dir, "config.ru")
        File.write(ru_path, <<~RUBY)
          app = ->(env) {
            if env["PATH_INFO"] == "/ping"
              [200, { "content-type" => "text/plain" }, ["pong"]]
            else
              sleep 2.5
              [200, { "content-type" => "text/plain" }, ["done\\n"]]
            end
          }
          run app
        RUBY

        port = find_free_port
        ferrox_bin = File.expand_path("../exe/ferrox", __dir__)
        env = { "RUBYLIB" => File.expand_path("../lib", __dir__) }
        pid = Process.spawn(
          env,
          RbConfig.ruby, ferrox_bin,
          "-b", "tcp://127.0.0.1:#{port}",
          "-m", "threaded",
          "-n", proc_count.to_s,
          "-w", "2",
          "--request-timeout", "10",
          ru_path,
          out: File::NULL,
          err: File::NULL
        )

        begin
          wait_until(timeout: 15.0) do
            res = Net::HTTP.start("127.0.0.1", port, open_timeout: 0.5, read_timeout: 1.0) { |h| h.get("/ping") }
            res.code == "200"
          rescue SystemCallError, IOError, Net::OpenTimeout, Net::ReadTimeout
            false
          end

          client = Thread.new do
            Net::HTTP.start("127.0.0.1", port, read_timeout: 15) do |http|
              http.get("/slow")
            end
          end

          sleep 0.35
          Process.kill("TERM", pid)

          res = client.value
          assert_equal "200", res.code
          assert_equal "done\n", res.body

          _, status = Process.waitpid2(pid)
          assert_equal true, status.success? || status.termsig == Signal.list["TERM"]
          pid = nil
        ensure
          if pid
            Process.kill("KILL", pid) rescue nil
            Process.waitpid(pid) rescue nil
          end
        end
      end
    end
  end

  def test_phased_restart_default_grace_timeout_drains_over_2s_request
    Dir.mktmpdir do |dir|
      app_file = File.join(dir, "app.rb")
      File.write(app_file, <<~RUBY)
        Ractor.shareable_proc do |env|
          if env["PATH_INFO"] == "/slow"
            sleep 2.5
            [200, { "content-type" => "text/plain" }, ["done\\n"]]
          else
            [200, { "content-type" => "text/plain" }, ["ok"]]
          end
        end
      RUBY

      loader = -> { eval(File.read(app_file), TOPLEVEL_BINDING, app_file, 1) } # rubocop:disable Security/Eval
      server = Ferrox::Server.new(
        nil,
        app_loader: loader,
        preload_app: false,
        port: 0,
        processes: 2,
        workers: 1,
        mode: :ractor,
        request_timeout: 10.0
      )
      server.start

      slow_client = Thread.new do
        Net::HTTP.start("127.0.0.1", server.port, read_timeout: 15) do |http|
          http.get("/slow")
        end
      end

      sleep 0.25
      assert_equal true, server.phased_restart

      res = slow_client.value
      assert_equal "200", res.code
      assert_equal "done\n", res.body

      fast = Net::HTTP.start("127.0.0.1", server.port) { |http| http.get("/ping") }
      assert_equal "200", fast.code
      assert_equal "ok", fast.body
    ensure
      server&.stop
    end
  end
end
