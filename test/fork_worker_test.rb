# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "ferrox/control_cli"
require "json"
require "net/http"
require "open3"
require "rbconfig"
require "socket"
require "stringio"
require "tmpdir"

class ForkWorkerTest < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  LIB_DIR = File.join(ROOT, "lib")

  def ctl_get(port, path, token: nil)
    uri = URI("http://127.0.0.1:#{port}#{path}")
    req = Net::HTTP::Get.new(uri)
    req["Authorization"] = "Bearer #{token}" if token
    res = Net::HTTP.start("127.0.0.1", port) { |http| http.request(req) }
    assert_equal "200", res.code, "Expected 200 for GET #{path}, got #{res.code}: #{res.body}"
    res.body
  end

  def http_request_raw(port, raw_req)
    sock = TCPSocket.new("127.0.0.1", port)
    sock.write(raw_req)
    sock.close_write
    sock.read
  ensure
    sock&.close
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def wait_until(timeout: 15.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "Timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.03
    end
  end

  def test_configuration_and_cli_fork_worker_and_nakayoshi_options
    cfg = Ferrox::Configuration.new do
      processes 3
      nakayoshi_fork true
      fork_worker 50
      before_refork { |_idx| nil }
      after_refork { |_idx| nil }
    end
    h = cfg.to_h
    assert_equal true, h[:nakayoshi_fork]
    assert_equal 50, h[:fork_worker]
    assert_respond_to h[:before_refork], :call
    assert_respond_to h[:after_refork], :call

    cfg_bool = Ferrox::Configuration.new { fork_worker true }
    assert_equal 1000, cfg_bool.to_h[:fork_worker]

    cfg_zero = Ferrox::Configuration.new { fork_worker 0 }
    assert_equal 0, cfg_zero.to_h[:fork_worker]

    cfg_off = Ferrox::Configuration.new { fork_worker false }
    assert_equal false, cfg_off.to_h[:fork_worker]

    assert_raises(ArgumentError) { Ferrox::Configuration.new { fork_worker(-1) } }
    assert_raises(ArgumentError) { Ferrox::Configuration.new { fork_worker "invalid" } }

    parsed = Ferrox::CLI.parse(%w[--nakayoshi-fork --fork-worker=50 app.ru], {})
    assert_equal true, parsed[:nakayoshi_fork]
    assert_equal 50, parsed[:fork_worker]

    parsed_default = Ferrox::CLI.parse(%w[--no-nakayoshi-fork --fork-worker app.ru], {})
    assert_equal false, parsed_default[:nakayoshi_fork]
    assert_equal 1000, parsed_default[:fork_worker]

    parsed_off = Ferrox::CLI.parse(%w[--no-fork-worker app.ru], {})
    assert_equal false, parsed_off[:fork_worker]
  end

  def test_refork_validation_and_control_error_responses
    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      processes: 1,
      control_bind: "127.0.0.1:0",
      control_token: "secret"
    ).start

    assert_raises(ArgumentError) { server.refork }

    resp_get = http_request_raw(
      server.control_port,
      "GET /refork HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n"
    )
    assert_includes resp_get, "405"

    resp_unauth = http_request_raw(
      server.control_port,
      "POST /refork HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )
    assert_includes resp_unauth, "401"

    resp_disabled = http_request_raw(
      server.control_port,
      "POST /refork HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n"
    )
    assert_includes resp_disabled, "400"
  ensure
    server&.stop
  end

  def test_nakayoshi_fork_multiprocess_boots_serves_and_stops
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["nakayoshi:#{Process.pid}"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :ractor,
      preload_app: true,
      nakayoshi_fork: true,
      shutdown_timeout: 5.0
    ).start

    pids = server.child_pids.dup
    assert_equal 2, pids.size

    seen = {}
    24.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
      assert_equal "200", res.code
      seen[res.body.split(":").last.to_i] = true
    end
    refute_empty seen

    server.stop
    wait_until { pids.none? { |pid| process_alive?(pid) } }
  ensure
    server&.stop
  end

  def test_fork_worker_manual_refork_warmup_hooks_and_continuous_load
    Dir.mktmpdir do |dir|
      hook_log = File.join(dir, "hooks.log")
      log_mu = Mutex.new
      $ferrox_test_warm_tag = "cold"

      app = lambda do |env|
        if env["PATH_INFO"] == "/slow"
          sleep 0.15
        end
        [200, { "content-type" => "text/plain" }, ["pid=#{Process.pid};tag=#{$ferrox_test_warm_tag}"]]
      end

      record_hook = lambda do |event, idx|
        log_mu.synchronize do
          File.open(hook_log, "a") { |f| f.puts("#{event}:#{idx}:#{Process.pid}") }
        end
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        processes: 3,
        workers: 2,
        mode: :threaded,
        preload_app: true,
        nakayoshi_fork: true,
        fork_worker: 0,
        before_refork: lambda do |*args|
          idx = args.last || 0
          $ferrox_test_warm_tag = "warm-from-#{Process.pid}"
          record_hook.call("before_refork", idx)
        end,
        after_refork: lambda do |*args|
          idx = args.last || 0
          record_hook.call("after_refork", idx)
        end,
        shutdown_timeout: 5.0
      ).start

      pids_before = server.child_pids.dup
      assert_equal 3, pids_before.size
      worker0_pid = pids_before[0]
      old_siblings = pids_before[1..2]

      # Launch in-flight slow requests + continuous Keep-Alive & fresh connection load across refork
      slow_results = []
      slow_threads = 2.times.map do
        Thread.new do
          res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/slow"))
          slow_results << [res.code, res.body]
        end
      end
      sleep 0.04

      stop_load = false
      errors = []
      load_mu = Mutex.new
      monotonic_samples = []

      client_threads = 4.times.map do |tid|
        Thread.new do
          if tid.even?
            Net::HTTP.start("127.0.0.1", server.port) do |http|
              until stop_load
                begin
                  res = http.get("/fast")
                  load_mu.synchronize { errors << "bad status #{res.code}" } unless res.code == "200"
                rescue StandardError => e
                  load_mu.synchronize { errors << "#{e.class}: #{e.message}" } unless stop_load
                end
              end
            end
          else
            until stop_load
              begin
                res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/fast"))
                load_mu.synchronize { errors << "bad status #{res.code}" } unless res.code == "200"
              rescue StandardError => e
                load_mu.synchronize { errors << "#{e.class}: #{e.message}" } unless stop_load
              end
              sleep 0.005
            end
          end
        end
      end

      sampler = Thread.new do
        until stop_load
          monotonic_samples << server.stats[:requests_total]
          sleep 0.02
        end
      end

      assert_equal true, server.refork(timeout: 30.0)
      sleep 0.05
      stop_load = true
      client_threads.each(&:join)
      sampler.join
      slow_threads.each(&:join)

      assert_empty errors, "Expected zero dropped/failed requests during refork, got: #{errors.inspect}"
      assert_equal 2, slow_results.size
      slow_results.each { |code, _body| assert_equal "200", code }

      monotonic_samples.each_cons(2) do |a, b|
        assert b >= a, "Expected requests_total to be monotonic (#{a} -> #{b})"
      end

      pids_after = server.child_pids.dup
      assert_equal 3, pids_after.size
      assert_equal worker0_pid, pids_after[0], "Worker 0 PID must be preserved across refork"
      new_siblings = pids_after[1..2]
      assert_empty(new_siblings & old_siblings, "Siblings must have fresh PIDs after refork")
      wait_until { old_siblings.none? { |pid| process_alive?(pid) } }

      assert_operator server.stats[:reforks], :>=, 1

      # Verify warmed state from Worker 0 propagated into newly forked siblings
      seen_new_siblings = {}
      60.times do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/post"))
        assert_equal "200", res.code
        assert_includes res.body, "tag=warm-from-#{worker0_pid}"
        pid = res.body[/pid=(\d+)/, 1].to_i
        seen_new_siblings[pid] = true if new_siblings.include?(pid)
      end
      refute_empty seen_new_siblings

      hooks_lines = File.readlines(hook_log, chomp: true)
      assert hooks_lines.any? { |l| l == "before_refork:0:#{worker0_pid}" }, "Expected before_refork in Worker 0: #{hooks_lines}"
      assert(new_siblings.any? { |spid| hooks_lines.include?("after_refork:1:#{spid}") || hooks_lines.include?("after_refork:2:#{spid}") },
             "Expected after_refork in reforked sibling(s): #{hooks_lines}")

      server.stop
      wait_until { pids_after.none? { |pid| process_alive?(pid) } }
    ensure
      $ferrox_test_warm_tag = nil
      server&.stop
    end
  end

  def test_fork_worker_control_plane_cli_and_sigurg
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "ferrox.state")
      app = Ractor.shareable_proc do |_env|
        [200, { "content-type" => "text/plain" }, ["pid=#{Process.pid}"]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 1,
        mode: :ractor,
        preload_app: true,
        fork_worker: 0,
        state_path: state_file,
        control_bind: "127.0.0.1:0",
        control_token: "ctl-refork-tok",
        shutdown_timeout: 5.0
      ).start

      pids_0 = server.child_pids.dup
      assert_equal 2, pids_0.size
      worker0_pid = pids_0[0]

      stats_0 = JSON.parse(ctl_get(server.control_port, "/stats", token: "ctl-refork-tok"))
      assert_equal 0, stats_0["reforks"]
      metrics_0 = ctl_get(server.control_port, "/metrics", token: "ctl-refork-tok")
      assert_includes metrics_0, "ferrox_reforks_total 0"

      # POST /refork via Control Plane
      resp = http_request_raw(
        server.control_port,
        "POST /refork HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ctl-refork-tok\r\nContent-Length: 0\r\n\r\n"
      )
      assert_includes resp, "202"
      assert_includes resp, '"status":"reforking"'

      wait_until { server.stats[:reforks] >= 1 }
      pids_1 = server.child_pids.dup
      assert_equal worker0_pid, pids_1[0]
      refute_equal pids_0[1], pids_1[1]
      wait_until { !process_alive?(pids_0[1]) }

      stats_1 = JSON.parse(ctl_get(server.control_port, "/stats", token: "ctl-refork-tok"))
      assert_operator stats_1["reforks"], :>=, 1
      metrics_1 = ctl_get(server.control_port, "/metrics", token: "ctl-refork-tok")
      assert_includes metrics_1, "ferrox_reforks_total #{stats_1["reforks"]}"

      # ferroxctl -S <state_path> refork
      out = StringIO.new
      err = StringIO.new
      code = Ferrox::ControlCLI.run(["-S", state_file, "refork"], {}, stdout: out, stderr: err)
      assert_equal 0, code, "Expected ferroxctl refork to succeed, stderr: #{err.string}"
      assert_includes out.string, "reforking"

      wait_until { server.stats[:reforks] >= 2 }
      pids_2 = server.child_pids.dup
      assert_equal worker0_pid, pids_2[0]
      refute_equal pids_1[1], pids_2[1]
      wait_until { !process_alive?(pids_1[1]) }

      server.stop
      wait_until { pids_2.none? { |pid| process_alive?(pid) } }
    ensure
      server&.stop
    end

    # Verify SIGURG triggers refork in an isolated master process
    Dir.mktmpdir do |dir|
      state_file = File.join(dir, "sigurg.state")
      ready_tmp = File.join(dir, "ready.tmp")
      ready_file = File.join(dir, "ready")
      script = File.join(dir, "run_master.rb")
      File.write(script, <<~RUBY)
        require "ferrox"
        app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok:\#{Process.pid}"]] }
        srv = Ferrox::Server.new(
          app,
          host: "127.0.0.1",
          port: 0,
          processes: 2,
          workers: 1,
          mode: :ractor,
          preload_app: true,
          fork_worker: 0,
          state_path: #{state_file.inspect},
          control_bind: "127.0.0.1:0",
          shutdown_timeout: 5.0,
          after_boot: lambda { |s|
            File.write(#{ready_tmp.inspect}, "\#{s.control_port}\\n")
            File.rename(#{ready_tmp.inspect}, #{ready_file.inspect})
          }
        )
        srv.run
      RUBY

      _stdin, stdout_err, wait_thr = Open3.popen2e(RbConfig.ruby, "-I#{LIB_DIR}", script)
      master_pid = wait_thr.pid
      wait_until do
        raise "Master exited prematurely: #{stdout_err.read}" unless wait_thr.alive?
        File.exist?(ready_file)
      end
      ctl_port = File.read(ready_file).strip.to_i

      Process.kill("URG", master_pid)
      wait_until do
        body = Net::HTTP.get(URI("http://127.0.0.1:#{ctl_port}/stats"))
        JSON.parse(body)["reforks"].to_i >= 1
      rescue StandardError
        false
      end

      Process.kill("TERM", master_pid)
      wait_until { !process_alive?(master_pid) }
      wait_thr.value
    ensure
      stdout_err&.close
      if master_pid && process_alive?(master_pid)
        Process.kill("KILL", master_pid)
        wait_thr&.value
      end
    end
  end

  def test_fork_worker_auto_refork_threshold_and_halt
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["auto:#{Process.pid}"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 3,
      workers: 1,
      mode: :ractor,
      preload_app: true,
      fork_worker: 5,
      shutdown_timeout: 5.0
    ).start

    initial_pids = server.child_pids.dup
    assert_equal 3, initial_pids.size
    worker0_pid = initial_pids[0]

    # Send HTTP traffic until Worker 0 hits its 5-request threshold and triggers auto-refork
    observed_pids = []
    100.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
      assert_equal "200", res.code
      observed_pids << server.child_pids.dup
      break if server.stats[:reforks] >= 1
    end

    wait_until { server.stats[:reforks] >= 1 }
    after_pids = server.child_pids.dup
    assert_equal worker0_pid, after_pids[0]
    assert_empty(after_pids[1..2] & initial_pids[1..2], "Auto-refork should have replaced sibling processes")
    wait_until { initial_pids[1..2].none? { |pid| process_alive?(pid) } }

    all_seen_pids = (initial_pids + after_pids + observed_pids.flatten).uniq
    server.halt
    wait_until { all_seen_pids.none? { |pid| process_alive?(pid) } }
  ensure
    server&.halt
  end
end
