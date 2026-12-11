# frozen_string_literal: true

require_relative "test_helper"
require "json"
require "rbconfig"
require "socket"
require "tmpdir"

class HotRestartTest < Minitest::Test
  def find_free_port
    srv = TCPServer.new("127.0.0.1", 0)
    port = srv.addr[1]
    srv.close
    port
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def wait_until(timeout: 12.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.02
    end
  end

  def control_req(port, method, path, token: nil)
    Net::HTTP.start("127.0.0.1", port, open_timeout: 2, read_timeout: 5) do |http|
      req = (method == :post ? Net::HTTP::Post : Net::HTTP::Get).new(path)
      req["Authorization"] = "Bearer #{token}" if token
      http.request(req)
    end
  end

  def test_configuration_and_missing_command_validation
    cfg = Ferrox::Configuration.new do
      restart_command "bundle exec ferrox -C config/ferrox.rb"
      before_hot_restart { |_s| nil }
    end
    h = cfg.to_h
    assert_equal "bundle exec ferrox -C config/ferrox.rb", h[:restart_command]
    assert_respond_to h[:before_hot_restart], :call

    app = Ractor.shareable_proc { |_e| [200, {}, ["ok"]] }
    srv = Ferrox::Server.new(app, port: 0, workers: 1)
    assert_raises(ArgumentError) { srv.hot_restart }
  end

  def test_zero_downtime_master_exec_hot_upgrade_and_control_plane_auth
    Dir.mktmpdir("ferrox_hot_upgrade") do |dir|
      http_port = find_free_port
      ctrl_port = find_free_port
      pidfile = File.join(dir, "master.pid")
      script_path = File.join(dir, "master.rb")
      lib_dir = File.expand_path("../lib", __dir__)

      render_master = lambda do |tag|
        <<~RUBY
          require "ferrox"
          app = Ractor.shareable_proc do |_env|
            [200, { "content-type" => "text/plain" }, ["master=#{tag}:\#{Process.pid}"]]
          end
          srv = Ferrox::Server.new(
            app,
            host: "127.0.0.1",
            port: #{http_port},
            processes: 2,
            workers: 1,
            mode: :threaded,
            pidfile: #{pidfile.inspect},
            control_bind: "127.0.0.1:#{ctrl_port}",
            control_token: "hot-tok",
            restart_command: [#{RbConfig.ruby.inspect}, "-I#{lib_dir}", #{script_path.inspect}]
          )
          srv.run
        RUBY
      end

      File.write(script_path, render_master.call("v1"))
      old_pid = Process.spawn(RbConfig.ruby, "-I#{lib_dir}", script_path, out: File::NULL, err: File::NULL)
      new_pid = nil

      begin
        ready = wait_until(timeout: 12.0) do
          control_req(ctrl_port, :get, "/ready").code == "200"
        rescue StandardError
          false
        end
        assert ready, "v1 master failed to become ready"
        assert_equal old_pid, File.read(pidfile).strip.to_i

        # Auth & method guards on /hot-restart
        assert_equal "405", control_req(ctrl_port, :get, "/hot-restart", token: "hot-tok").code
        assert_equal "401", control_req(ctrl_port, :post, "/hot-restart", token: "wrong").code

        # Continuous paced HTTP traffic across the entire master replacement
        File.write(script_path, render_master.call("v2"))
        stop_load = false
        errors = []
        seen = []
        mu = Mutex.new
        loader = Thread.new do
          until stop_load
            begin
              res = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/"))
              if res.code == "200"
                mu.synchronize { seen << res.body }
              else
                mu.synchronize { errors << "status=#{res.code}" }
              end
            rescue StandardError => e
              mu.synchronize { errors << "#{e.class}: #{e.message}" }
            end
            sleep 0.005
          end
        end

        assert wait_until { mu.synchronize { seen.any? { |b| b.start_with?("master=v1:") } } }

        accepted = control_req(ctrl_port, :post, "/hot-restart", token: "hot-tok")
        assert_equal "202", accepted.code
        assert_equal({ "status" => "hot_restarting" }, JSON.parse(accepted.body))

        assert wait_until(timeout: 15.0) {
          cur_pid = File.exist?(pidfile) ? File.read(pidfile).strip.to_i : 0
          if cur_pid > 0 && cur_pid != old_pid && !process_alive?(old_pid)
            new_pid = cur_pid
            true
          else
            # Reap old_pid if zombie so process_alive? turns false
            Process.waitpid(old_pid, Process::WNOHANG) rescue nil
            false
          end
        }, "expected new master to take over pidfile and old master #{old_pid} to exit"

        assert wait_until(timeout: 8.0) {
          mu.synchronize { seen.any? { |b| b.start_with?("master=v2:") } }
        }, "expected v2 responses after master hot restart"

        ctrl_back = wait_until(timeout: 5.0) do
          control_req(ctrl_port, :get, "/ready").code == "200"
        rescue StandardError
          false
        end
        assert ctrl_back, "new master control plane did not become ready"

        stop_load = true
        loader.join
        assert_empty errors
      ensure
        stop_load = true
        loader&.join
        [old_pid, new_pid].compact.uniq.each do |pid|
          Process.kill("TERM", pid) rescue nil
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
          loop do
            reaped = begin
              !!Process.waitpid(pid, Process::WNOHANG)
            rescue Errno::ECHILD
              !process_alive?(pid)
            end
            break if reaped

            if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
              Process.kill("KILL", pid) rescue nil
              Process.waitpid(pid) rescue nil
              break
            end
            sleep 0.05
          end
        end
      end
    end
  end

  def test_single_process_unix_and_tcp_hot_restart_and_bad_binary_rollback
    Dir.mktmpdir("ferrox_hot_single") do |dir|
      sock_path = File.join(dir, "app.sock")
      v2_script = File.join(dir, "v2.rb")
      lib_dir = File.expand_path("../lib", __dir__)
      before_hook_called = false

      app_v1 = Ractor.shareable_proc do |_env|
        [200, { "content-type" => "text/plain" }, ["single=v1"]]
      end

      srv = Ferrox::Server.new(
        app_v1,
        binds: ["tcp://127.0.0.1:0", "unix://#{sock_path}"],
        workers: 2,
        mode: :ractor,
        control_bind: "127.0.0.1:0",
        control_token: "single-tok",
        before_hot_restart: ->(_s) { before_hook_called = true }
      ).start

      port = srv.port
      new_pid = nil

      begin
        # Rollback when new master command fails before signaling readiness
        refute srv.hot_restart(command: [RbConfig.ruby, "-e", "exit 1"], boot_timeout: 5.0)
        refute before_hook_called
        assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/")).code
        assert_equal "200", control_req(srv.control_port, :get, "/ready").code

        File.write(v2_script, <<~RUBY)
          require "ferrox"
          app = Ractor.shareable_proc do |_env|
            [200, { "content-type" => "text/plain" }, ["single=v2"]]
          end
          s = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 2, mode: :ractor).start
          trap("TERM") { Thread.new { s.stop } }
          s.wait
        RUBY

        new_pid = srv.hot_restart(command: [RbConfig.ruby, "-I#{lib_dir}", v2_script], boot_timeout: 10.0)
        assert_kind_of Integer, new_pid
        assert before_hook_called
        assert File.socket?(sock_path), "unix socket #{sock_path} must stay intact across hot_restart"

        tcp_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/"))
        assert_equal "200", tcp_res.code
        assert_equal "single=v2", tcp_res.body

        UNIXSocket.open(sock_path) do |usock|
          usock.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          resp = usock.read
          assert_includes resp, "single=v2"
        end
      ensure
        srv&.stop
        if new_pid
          Process.kill("TERM", new_pid) rescue nil
          Process.waitpid(new_pid) rescue nil
        end
      end
    end
  end
end
