# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "socket"
require "tmpdir"

class MultiBindTest < Minitest::Test
  def unix_http_get(sock_path, req_path)
    UNIXSocket.open(sock_path) do |sock|
      sock.write("GET #{req_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      sock.close_write
      sock.read
    end
  end

  def test_configuration_and_cli_multi_bind_parsing_preserves_single_bind
    cfg = Ferrox::Configuration.new do
      bind "tcp://127.0.0.1:9101"
      bind "127.0.0.1", 9102
      bind "unix:///tmp/ferrox-multi-cfg.sock"
    end
    h = cfg.to_h
    assert_equal "127.0.0.1", h[:host]
    assert_equal 9101, h[:port]
    assert_equal 3, h[:binds].size
    assert_equal({ host: "127.0.0.1", port: 9101 }, h[:binds][0])
    assert_equal({ host: "127.0.0.1", port: 9102 }, h[:binds][1])
    assert_equal({ unix: "/tmp/ferrox-multi-cfg.sock" }, h[:binds][2])

    single = Ferrox::CLI.parse(%w[-b tcp://127.0.0.1:9100 app.ru], {})
    assert_equal "127.0.0.1", single[:host]
    assert_equal 9100, single[:port]
    refute single.key?(:binds)

    multi = Ferrox::CLI.parse(%w[-b tcp://127.0.0.1:9100 -b unix:///tmp/cli.sock app.ru], {})
    assert_equal "127.0.0.1", multi[:host]
    assert_equal 9100, multi[:port]
    assert_equal [{ host: "127.0.0.1", port: 9100 }, { unix: "/tmp/cli.sock" }], multi[:binds]

    assert_raises(ArgumentError) do
      Ferrox::Server.new(
        Ractor.shareable_proc { |_e| [200, {}, ["ok"]] },
        binds: [12345]
      )
    end
  end

  def test_single_process_dual_tcp_and_tcp_plus_unix_listeners
    Dir.mktmpdir do |dir|
      app = Ractor.shareable_proc do |env|
        [200, { "content-type" => "text/plain" }, ["port=#{env['SERVER_PORT']} path=#{env['PATH_INFO']}"]]
      end

      # Part A: Dual TCP ports in single process
      srv_tcp = Ferrox::Server.new(
        app,
        binds: ["tcp://127.0.0.1:0", "tcp://127.0.0.1:0"],
        workers: 2
      )
      srv_tcp.start
      assert_equal 2, srv_tcp.ports.size
      p1, p2 = srv_tcp.ports
      assert_operator p1, :>, 0
      assert_operator p2, :>, 0
      refute_equal p1, p2

      r1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{p1}/one"))
      r2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{p2}/two"))
      assert_equal "200", r1.code
      assert_includes r1.body, "path=/one"
      assert_equal "200", r2.code
      assert_includes r2.body, "path=/two"
      srv_tcp.stop
      srv_tcp = nil

      # Part B: TCP + Unix domain socket simultaneously
      sock_path = File.join(dir, "multi-single.sock")
      srv_mix = Ferrox::Server.new(
        app,
        binds: ["tcp://127.0.0.1:0", "unix://#{sock_path}"],
        workers: 2
      )
      srv_mix.start
      assert_equal 2, srv_mix.ports.size
      assert_operator srv_mix.ports[0], :>, 0
      assert_equal 0, srv_mix.ports[1]
      assert File.socket?(sock_path)

      tcp_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv_mix.ports[0]}/via-tcp"))
      unix_res = unix_http_get(sock_path, "/via-unix")
      assert_equal "200", tcp_res.code
      assert_includes tcp_res.body, "/via-tcp"
      assert_includes unix_res, "200 OK"
      assert_includes unix_res, "/via-unix"

      srv_mix.stop
      srv_mix = nil
      refute File.exist?(sock_path), "Unix socket should be cleaned up on server.stop"
    ensure
      srv_tcp&.stop
      srv_mix&.stop
    end
  end

  def test_multiprocess_multi_bind_survives_phased_restart_without_errors
    Dir.mktmpdir do |dir|
      sock_path = File.join(dir, "multi-cluster.sock")
      app = Ractor.shareable_proc do |env|
        [200, { "content-type" => "text/plain" }, ["pid=#{Process.pid} path=#{env['PATH_INFO']}"]]
      end

      server = Ferrox::Server.new(
        app,
        binds: ["tcp://127.0.0.1:0", "unix://#{sock_path}"],
        processes: 2,
        workers: 1
      )
      server.start
      assert_equal 2, server.ports.size
      tcp_port = server.ports[0]
      assert_operator tcp_port, :>, 0
      assert_equal 0, server.ports[1]
      old_pids = server.child_pids.dup

      stop_load = false
      errors = []
      mu = Mutex.new
      t_tcp = Thread.new do
        until stop_load
          begin
            r = Net::HTTP.get_response(URI("http://127.0.0.1:#{tcp_port}/tcp"))
            mu.synchronize { errors << "tcp:#{r.code}" } unless r.code == "200"
          rescue StandardError => e
            mu.synchronize { errors << "tcp:#{e.class}:#{e.message}" }
          end
        end
      end
      t_unix = Thread.new do
        until stop_load
          begin
            raw = unix_http_get(sock_path, "/unix")
            mu.synchronize { errors << "unix:bad" } unless raw.include?("200 OK") && raw.include?("path=/unix")
          rescue StandardError => e
            mu.synchronize { errors << "unix:#{e.class}:#{e.message}" }
          end
        end
      end

      assert_equal true, server.phased_restart
      stop_load = true
      t_tcp.join
      t_unix.join

      assert_empty errors
      assert_empty(old_pids & server.child_pids)

      r_after_tcp = Net::HTTP.get_response(URI("http://127.0.0.1:#{tcp_port}/after"))
      r_after_unix = unix_http_get(sock_path, "/after-unix")
      answered_pid = r_after_tcp.body[/pid=(\d+)/, 1].to_i
      assert_includes server.child_pids, answered_pid
      assert_includes r_after_unix, "path=/after-unix"

      server.stop
      refute File.exist?(sock_path), "Multiprocess master must remove extra unix socket on stop"
    ensure
      server&.stop
    end
  end
end
