# frozen_string_literal: true

require "test_helper"
require "json"
require "net/http"
require "open3"
require "rbconfig"
require "socket"
require "stringio"
require "tmpdir"

class ControlCliAndStatePathTest < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  LIB_DIR = File.join(ROOT, "lib")
  BIN_FERROX = File.join(ROOT, "exe", "ferrox")
  BIN_FERROXCTL = File.join(ROOT, "exe", "ferroxctl")

  def find_free_port
    srv = TCPServer.new("127.0.0.1", 0)
    port = srv.addr[1]
    srv.close
    port
  end

  def run_ctl(*argv, env: {})
    out = StringIO.new
    err = StringIO.new
    code = Ferrox::ControlCLI.run(argv, env, stdout: out, stderr: err)
    [code, out.string, err.string]
  end

  def wait_until(timeout: 12.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.02
    end
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def test_state_path_permissions_json_ephemeral_port_and_foreign_pid_preservation
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "nested", "ferrox.state")
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :ractor,
        control_bind: "127.0.0.1:0",
        control_token: "state-secret",
        state_path: state_file
      ).start

      assert File.exist?(state_file), "expected state file to exist after start"
      mode = File.stat(state_file).mode & 0o777
      assert_equal 0o600, mode

      data = JSON.parse(File.read(state_file))
      assert_equal Process.pid, data["pid"]
      assert_equal Ferrox::VERSION, data["version"]
      assert_equal "ractor", data["mode"]
      assert_equal 1, data["processes"]
      assert_equal 2, data["workers"]
      assert_equal server.port, data["port"]
      assert_equal "tcp://127.0.0.1:#{server.control_port}", data["control_bind"]
      assert_equal "state-secret", data["control_token"]
      assert_includes data["binds"], "tcp://127.0.0.1:#{server.port}"
      refute_nil data["started_at"]

      # Overwrite state file PID to simulate a hot-restarted replacement owner
      data["pid"] = Process.pid + 999_999
      File.write(state_file, "#{JSON.generate(data)}\n")

      server.stop
      assert File.exist?(state_file), "stop must preserve state file owned by another PID"

      # Normal owned cleanup removes state file
      state_file2 = File.join(dir, "ferrox2.state")
      server2 = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        state_path: state_file2
      ).start
      assert File.exist?(state_file2)
      server2.stop
      refute File.exist?(state_file2), "stop must remove state file owned by this PID"
    ensure
      server&.stop
      server2&.stop
    end
  end

  def test_tcp_control_cli_commands_and_scale_via_state_file
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "ferrox.state")
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["tcp ok"]] }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        max_workers: 4,
        mode: :ractor,
        control_bind: "127.0.0.1:0",
        control_token: "tcp-secret",
        state_path: state_file
      )
      run_thread = Thread.new { server.run }
      assert wait_until { File.exist?(state_file) && server.control_port.to_i > 0 }

      code, out, err = run_ctl("-S", state_file, "status")
      assert_equal 0, code, "status failed: #{err}"
      assert_includes out, "Ferrox is running (ready"
      assert_includes out, "mode=ractor"
      assert_includes out, "workers=1"

      code, out, _ = run_ctl("-S", state_file, "live")
      assert_equal 0, code
      assert_includes out, "\"live\""

      code, out, _ = run_ctl("-S", state_file, "ready")
      assert_equal 0, code
      assert_includes out, "\"ready\""

      # Override with bad token should fail 401
      code, _out, err = run_ctl("-S", state_file, "-T", "wrong-token", "stats")
      assert_equal 1, code
      assert_includes err, "401"

      code, out, _ = run_ctl("-S", state_file, "--pretty", "stats")
      assert_equal 0, code
      stats = JSON.parse(out)
      assert_equal 1, stats["workers"]
      assert_includes out, "\n  "

      code, out, _ = run_ctl("-S", state_file, "metrics")
      assert_equal 0, code
      assert_includes out, "ferrox_requests_total"

      code, out, _ = run_ctl("-S", state_file, "scale", "workers", "3")
      assert_equal 0, code
      assert_equal 3, JSON.parse(out)["workers"]
      assert wait_until { server.workers == 3 && JSON.parse(File.read(state_file))["workers"] == 3 }

      code, out, _ = run_ctl("-S", state_file, "add-worker")
      assert_equal 0, code
      assert_equal 4, JSON.parse(out)["workers"]
      assert wait_until { server.workers == 4 }

      code, out, _ = run_ctl("-S", state_file, "remove-worker")
      assert_equal 0, code
      assert_equal 3, JSON.parse(out)["workers"]
      assert wait_until { server.workers == 3 }

      code, out, err = run_ctl("-S", state_file, "stop")
      assert_equal 0, code, "stop failed: #{err}"
      assert_equal "stopping", JSON.parse(out)["status"]

      refute_nil run_thread.join(5.0)
      refute File.exist?(state_file)
    ensure
      server&.stop
      run_thread&.join(1.0)
    end
  end

  def test_unix_socket_control_cli_and_immediate_halt
    sock_path = "/tmp/fxctl-#{Process.pid}-#{rand(100_000)}.sock"
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "ferrox.state")
      entered = Queue.new
      app = lambda do |env|
        if env["PATH_INFO"] == "/slow"
          entered << true
          sleep 8.0
        end
        [200, { "content-type" => "text/plain" }, ["unix ok"]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :threaded,
        shutdown_timeout: 15.0,
        control_bind: "unix://#{sock_path}",
        state_path: state_file
      )
      run_thread = Thread.new { server.run }
      assert wait_until { File.exist?(state_file) && File.socket?(sock_path) }

      code, out, err = run_ctl("-C", "unix://#{sock_path}", "status")
      assert_equal 0, code, "unix status failed: #{err}"
      assert_includes out, "Ferrox is running (ready"

      code, out, _ = run_ctl("-S", state_file, "stats")
      assert_equal 0, code
      assert_equal "threaded", JSON.parse(out)["mode"]

      code, out, _ = run_ctl("-S", state_file, "metrics")
      assert_equal 0, code
      assert_includes out, "ferrox_requests_total"

      client = TCPSocket.new("127.0.0.1", server.port)
      client.write("GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      entered.pop

      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      code, out, err = run_ctl("-S", state_file, "halt")
      assert_equal 0, code, "halt failed: #{err}"
      assert_equal "halting", JSON.parse(out)["status"]

      refute_nil run_thread.join(3.0), "expected halt to abort 15s shutdown_timeout promptly"
      assert_operator (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0), :<, 2.5
      refute File.exist?(state_file)
    ensure
      client&.close rescue nil
      server&.halt
      run_thread&.join(1.0)
      File.delete(sock_path) if File.exist?(sock_path)
    end
  end

  def test_multiprocess_phased_restart_scale_and_child_non_deletion_of_state_file
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "cluster.state")
      http_port = find_free_port
      ctl_port = find_free_port
      ru_path = File.join(dir, "config.ru")
      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["cluster pid=\#{Process.pid}"]] }
      RUBY

      pid = Process.spawn(
        RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX,
        "-o", "127.0.0.1", "-p", http_port.to_s, "-n", "2", "-w", "1", "-m", "ractor",
        "--no-preload",
        "--control-bind", "127.0.0.1:#{ctl_port}",
        "--control-token", "cluster-tok",
        "-S", state_file,
        ru_path,
        out: File::NULL, err: File::NULL
      )

      assert wait_until { File.exist?(state_file) && run_ctl("-S", state_file, "ready").first == 0 }

      code, out, _ = run_ctl("-S", state_file, "stats")
      assert_equal 0, code
      initial = JSON.parse(out)
      assert_equal 2, initial["processes"]
      old_pids = initial["pids"]
      assert_equal 2, old_pids.size

      # Killing one child should NOT cause child to delete master's state file
      Process.kill("TERM", old_pids.first)
      assert wait_until { File.exist?(state_file) }

      code, out, err = run_ctl("-S", state_file, "phased-restart")
      assert_equal 0, code, "phased-restart failed: #{err}"
      assert_equal "restarting", JSON.parse(out)["status"]

      assert(wait_until(timeout: 10.0) do
        c, o, = run_ctl("-S", state_file, "stats")
        if c == 0
          s = JSON.parse(o)
          s["phased_restarts"] >= 1 && !s["phased_restarting"] && (s["pids"] & old_pids).empty?
        else
          false
        end
      end)

      code, out, err = run_ctl("-S", state_file, "scale", "processes=3")
      assert_equal 0, code, "scale processes failed: #{err}"
      assert_equal 3, JSON.parse(out)["processes"]
      assert(wait_until do
        c, o, = run_ctl("-S", state_file, "stats")
        c == 0 && JSON.parse(o)["processes"] == 3 && JSON.parse(o)["pids"].size == 3
      end)
      assert_equal 3, JSON.parse(File.read(state_file))["processes"]

      code, out, _ = run_ctl("-S", state_file, "add-worker")
      assert_equal 0, code
      assert_equal 4, JSON.parse(out)["processes"]
      assert(wait_until do
        c, o, = run_ctl("-S", state_file, "stats")
        c == 0 && JSON.parse(o)["processes"] == 4 && JSON.parse(o)["pids"].size == 4
      end)

      code, out, _ = run_ctl("-S", state_file, "remove-worker")
      assert_equal 0, code
      assert_equal 3, JSON.parse(out)["processes"]
      assert(wait_until do
        c, o, = run_ctl("-S", state_file, "stats")
        c == 0 && JSON.parse(o)["processes"] == 3 && JSON.parse(o)["pids"].size == 3
      end)

      code, out, err = run_ctl("-S", state_file, "stop")
      assert_equal 0, code, "cluster stop failed: #{err}"
      assert_equal "stopping", JSON.parse(out)["status"]

      _, status = Process.wait2(pid)
      assert status.success?
      refute File.exist?(state_file)
    ensure
      if pid && process_alive?(pid)
        Process.kill("KILL", pid) rescue nil
        Process.waitpid(pid) rescue nil
      end
    end
  end

  def test_hot_restart_via_ferroxctl_transfers_state_file_to_new_master
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "hot.state")
      pid_file = File.join(dir, "hot.pid")
      cfg_file = File.join(dir, "ferrox.rb")
      ru_path = File.join(dir, "config.ru")
      http_port = find_free_port
      ctl_port = find_free_port

      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["hot ok"]] }
      RUBY
      File.write(cfg_file, <<~RUBY)
        bind "tcp://127.0.0.1:#{http_port}"
        processes 2
        workers 1
        mode :ractor
        pidfile #{pid_file.inspect}
        state_path #{state_file.inspect}
        control_bind "tcp://127.0.0.1:#{ctl_port}"
        control_token "hot-secret"
        restart_command #{[RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX, "-C", cfg_file, ru_path].inspect}
      RUBY

      old_pid = Process.spawn(
        RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX,
        "-C", cfg_file, ru_path,
        out: File::NULL, err: File::NULL
      )
      assert wait_until { File.exist?(state_file) && run_ctl("-S", state_file, "ready").first == 0 }
      assert_equal old_pid, JSON.parse(File.read(state_file))["pid"]

      code, out, err = run_ctl("-S", state_file, "hot-restart")
      assert_equal 0, code, "hot-restart failed: #{err}"
      assert_equal "hot_restarting", JSON.parse(out)["status"]

      new_pid = nil
      assert(wait_until(timeout: 15.0) do
        if File.exist?(state_file)
          cur_pid = (JSON.parse(File.read(state_file))["pid"] rescue nil)
          if cur_pid && cur_pid != old_pid
            new_pid = cur_pid
            run_ctl("-S", state_file, "ready").first == 0
          end
        end
      end)
      refute_nil new_pid
      refute_equal old_pid, new_pid
      assert(wait_until(timeout: 8.0) do
        Process.waitpid(old_pid, Process::WNOHANG) rescue nil
        !process_alive?(old_pid)
      end)

      # Retiring old master must NOT delete the replacement master's state file
      assert File.exist?(state_file)
      assert_equal new_pid, JSON.parse(File.read(state_file))["pid"]

      code, _out, err = run_ctl("-S", state_file, "stop")
      assert_equal 0, code, "stop new master failed: #{err}"
      assert wait_until(timeout: 8.0) { !process_alive?(new_pid) }
      refute File.exist?(state_file)
    ensure
      [old_pid, new_pid].compact.uniq.each do |p|
        if process_alive?(p)
          Process.kill("KILL", p) rescue nil
        end
        Process.waitpid(p, Process::WNOHANG) rescue nil
      end
    end
  end

  def test_pid_fallback_for_signals_when_no_control_url_configured
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "pidonly.state")
      pid_file = File.join(dir, "pidonly.pid")
      ru_path = File.join(dir, "config.ru")
      http_port = find_free_port

      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["pid ok"]] }
      RUBY

      read_err, write_err = IO.pipe
      pid = Process.spawn(
        RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX,
        "-o", "127.0.0.1", "-p", http_port.to_s, "-w", "1", "-m", "ractor",
        "-P", pid_file, "-S", state_file, ru_path,
        out: File::NULL, err: write_err
      )
      write_err.close

      assert wait_until { File.exist?(state_file) && File.exist?(pid_file) }
      assert(wait_until do
        Net::HTTP.get(URI("http://127.0.0.1:#{http_port}/")) == "pid ok"
      rescue SystemCallError, EOFError
        false
      end)

      code, out, _ = run_ctl("-S", state_file, "status")
      assert_equal 0, code
      assert_includes out, "pid=#{pid}"

      code, out, _ = run_ctl("-P", pid_file, "live")
      assert_equal 0, code
      assert_includes out, "\"live\""

      code, out, _ = run_ctl("-p", pid.to_s, "stats")
      assert_equal 0, code
      assert_includes out, "SIGUSR1"

      code, _out, _ = run_ctl("-S", state_file, "add-worker")
      assert_equal 0, code
      code, _out, _ = run_ctl("-S", state_file, "remove-worker")
      assert_equal 0, code

      # hot-restart and metrics require control URL
      code, _out, err = run_ctl("-P", pid_file, "metrics")
      assert_equal 1, code
      assert_includes err, "requires a control URL"
      code, _out, err = run_ctl("-P", pid_file, "hot-restart")
      assert_equal 1, code
      assert_includes err, "requires a control URL"

      code, out, _ = run_ctl("-P", pid_file, "stop")
      assert_equal 0, code
      assert_includes out, "SIGTERM"

      _, status = Process.wait2(pid)
      assert status.success?
      refute File.exist?(pid_file)
      refute File.exist?(state_file)

      stderr_output = read_err.read
      assert_includes stderr_output, "[ferrox]"

      # Test SIGQUIT fallback (`halt`) with another process
      http_port2 = find_free_port
      pid2 = Process.spawn(
        RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX,
        "-o", "127.0.0.1", "-p", http_port2.to_s, "-w", "1", "-m", "ractor",
        "-P", pid_file, ru_path,
        out: File::NULL, err: File::NULL
      )
      assert wait_until { File.exist?(pid_file) && File.read(pid_file).strip.to_i == pid2 }
      code, out, _ = run_ctl("-P", pid_file, "halt")
      assert_equal 0, code
      assert_includes out, "SIGQUIT"
      _, status2 = Process.wait2(pid2)
      assert status2.success?
    ensure
      read_err&.close rescue nil
      [pid, pid2].compact.each do |p|
        if process_alive?(p)
          Process.kill("KILL", p) rescue nil
        end
        Process.waitpid(p, Process::WNOHANG) rescue nil
      end
    end
  end

  def test_config_file_and_default_auto_discovery_and_subprocess_executables
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "config"))
      FileUtils.mkdir_p(File.join(dir, "tmp", "pids"))
      state_file = File.join(dir, "tmp", "pids", "ferrox.state")
      cfg_file = File.join(dir, "config", "ferrox.rb")

      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["auto ok"]] }
      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        control_bind: "127.0.0.1:0",
        control_token: "auto-tok",
        state_path: state_file
      ).start

      File.write(cfg_file, <<~RUBY)
        control_bind "127.0.0.1:0"
        control_token "auto-tok"
        state_path #{state_file.inspect}
      RUBY

      # -F resolves state_path & ephemeral control port cleanly
      code, out, err = run_ctl("-F", cfg_file, "status")
      assert_equal 0, code, "config discovery failed: #{err}"
      assert_includes out, "Ferrox is running (ready"

      # Auto-discovery inside temp working directory (config/ferrox.rb -> tmp/pids/ferrox.state)
      out_cmd, err_cmd, st_cmd = Open3.capture3(
        RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROXCTL, "status",
        chdir: dir
      )
      assert st_cmd.success?, "exe/ferroxctl failed: #{err_cmd}"
      assert_includes out_cmd, "Ferrox is running (ready"

      out_sub, err_sub, st_sub = Open3.capture3(
        RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX, "ctl", "--pretty", "stats",
        chdir: dir
      )
      assert st_sub.success?, "exe/ferrox ctl failed: #{err_sub}"
      assert_equal "ractor", JSON.parse(out_sub)["mode"]

      out_ver, _, st_ver = Open3.capture3(RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROXCTL, "--version")
      assert st_ver.success?
      assert_equal "ferroxctl #{Ferrox::VERSION}\n", out_ver
    ensure
      server&.stop
    end
  end
end
