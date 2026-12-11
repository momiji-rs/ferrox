# frozen_string_literal: true

require_relative "test_helper"
require "json"
require "rbconfig"
require "socket"
require "tmpdir"

class SocketActivationTest < Minitest::Test
  def wait_until(timeout: 8.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.02
    end
  end

  def test_native_inspect_listener_fd_and_cloexec
    tcp = TCPServer.new("127.0.0.1", 0)
    port = tcp.addr[1]
    info = Ferrox::Native.inspect_listener_fd(tcp.fileno)
    assert_equal :tcp, info[:kind]
    assert_equal "127.0.0.1", info[:host]
    assert_equal port, info[:port]
    assert Ferrox::Native.set_fd_cloexec(tcp.fileno, false)
    assert Ferrox::Native.set_fd_cloexec(tcp.fileno, true)
  ensure
    tcp&.close
  end

  def test_native_inspect_unix_and_invalid_fd
    Dir.mktmpdir("ferrox_fd_inspect") do |dir|
      sock_path = File.join(dir, "act.sock")
      unix = UNIXServer.new(sock_path)
      info = Ferrox::Native.inspect_listener_fd(unix.fileno)
      assert_equal :unix, info[:kind]
      assert_equal sock_path, info[:unix]
      assert_equal 0, info[:port]
    ensure
      unix&.close
    end

    assert_raises(ArgumentError) { Ferrox::Native.inspect_listener_fd(-1) }
    assert_raises(ArgumentError) { Ferrox::Native.inspect_listener_fd(999_999) }
    refute Ferrox::Native.set_fd_cloexec(-1, true)
  end

  def test_systemd_listen_fds_single_process_tcp
    tcp = TCPServer.new("127.0.0.1", 0)
    port = tcp.addr[1]
    Ferrox::Native.set_fd_cloexec(tcp.fileno, false)

    ready_r, ready_w = IO.pipe
    Ferrox::Native.set_fd_cloexec(ready_w.fileno, false)

    lib_dir = File.expand_path("../lib", __dir__)
    script = <<~RUBY
      require "ferrox"
      app = Ractor.shareable_proc do |_env|
        [200, { "content-type" => "text/plain" }, ["sa:\#{ENV.key?('LISTEN_PID')}:\#{ENV.key?('LISTEN_FDS')}"]]
      end
      srv = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 2, mode: :ractor).start
      abort("expected inherited_listeners=true") unless srv.inherited_listeners
      abort("expected port #{port}, got \#{srv.port}") unless srv.port == #{port}
      trap("TERM") { Thread.new { srv.stop } }
      srv.wait
    RUBY

    # Spawn via fork+exec pattern cleanly using Ruby's Process.spawn mapping FD 3 directly
    child_pid = Process.spawn(
      {
        "LISTEN_PID" => "__CHILD__",
        "LISTEN_FDS" => "1",
        "FERROX_READY_FD" => ready_w.fileno.to_s
      },
      RbConfig.ruby, "-I#{lib_dir}", "-e",
      "ENV['LISTEN_PID'] = Process.pid.to_s; #{script}",
      3 => tcp.fileno,
      ready_w.fileno => ready_w.fileno,
      close_others: true
    )
    ready_w.close

    begin
      assert IO.select([ready_r], nil, nil, 10.0), "timed out waiting for socket-activated server"
      assert_equal "R", ready_r.read(1)

      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/"))
      assert_equal "200", res.code
      assert_equal "sa:false:false", res.body
    ensure
      Process.kill("TERM", child_pid) rescue nil
      Process.waitpid(child_pid) rescue nil
      ready_r.close rescue nil
      tcp.close rescue nil
    end
  end

  def test_systemd_listen_fds_multiprocess_tcp_and_unix_and_pid_mismatch_ignored
    Dir.mktmpdir("ferrox_systemd_multi") do |dir|
      tcp = TCPServer.new("127.0.0.1", 0)
      tcp_port = tcp.addr[1]
      sock_path = File.join(dir, "systemd.sock")
      unix = UNIXServer.new(sock_path)
      Ferrox::Native.set_fd_cloexec(tcp.fileno, false)
      Ferrox::Native.set_fd_cloexec(unix.fileno, false)

      ready_r, ready_w = IO.pipe
      Ferrox::Native.set_fd_cloexec(ready_w.fileno, false)

      lib_dir = File.expand_path("../lib", __dir__)
      script = <<~RUBY
        require "ferrox"
        app = Ractor.shareable_proc do |env|
          [200, { "content-type" => "text/plain" }, ["mp:\#{Process.pid}:\#{env['SERVER_PORT']}"]]
        end
        srv = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, processes: 2, workers: 1, mode: :threaded).start
        abort("expected 2 ports, got \#{srv.ports.inspect}") unless srv.ports.size == 2
        trap("TERM") { Thread.new { srv.stop } }
        srv.wait
      RUBY

      child_pid = Process.spawn(
        {
          "LISTEN_FDS" => "2",
          "LISTEN_FDNAMES" => "http:unix",
          "FERROX_READY_FD" => ready_w.fileno.to_s
        },
        RbConfig.ruby, "-I#{lib_dir}", "-e",
        "ENV['LISTEN_PID'] = Process.pid.to_s; #{script}",
        3 => tcp.fileno,
        4 => unix.fileno,
        ready_w.fileno => ready_w.fileno,
        close_others: true
      )
      ready_w.close

      begin
        assert IO.select([ready_r], nil, nil, 10.0), "timed out waiting for multiprocess socket activation"
        assert_equal "R", ready_r.read(1)

        tcp_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{tcp_port}/"))
        assert_equal "200", tcp_res.code
        assert_match(/\Amp:\d+:#{tcp_port}\z/, tcp_res.body)

        UNIXSocket.open(sock_path) do |usock|
          usock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          resp = usock.read
          assert_includes resp, "200 OK"
          assert_includes resp, "mp:"
        end
      ensure
        Process.kill("TERM", child_pid) rescue nil
        Process.waitpid(child_pid) rescue nil
        ready_r.close rescue nil
      end

      # Systemd-owned Unix socket path MUST NOT be unlinked when Ferrox stops
      assert File.socket?(sock_path), "expected systemd unix socket #{sock_path} to remain after shutdown"

      tcp.close rescue nil
      unix.close rescue nil
    end

    # LISTEN_PID mismatch must be ignored cleanly
    ENV["LISTEN_PID"] = (Process.pid + 999_999).to_s
    ENV["LISTEN_FDS"] = "1"
    app = Ractor.shareable_proc { |_e| [200, {}, ["ok"]] }
    srv = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 1).start
    refute srv.inherited_listeners
  ensure
    ENV.delete("LISTEN_PID")
    ENV.delete("LISTEN_FDS")
    srv&.stop
  end
end
