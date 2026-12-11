# frozen_string_literal: true

require_relative "test_helper"
require "json"
require "open3"
require "rbconfig"
require "tmpdir"

class ScalingTest < Minitest::Test
  SIMPLE_APP = Ractor.make_shareable(->(_env) { [200, { "content-type" => "text/plain" }, ["ok"]] })

  def simple_app
    SIMPLE_APP
  end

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

  def control_request(port, method, path, token: nil)
    Net::HTTP.start("127.0.0.1", port, open_timeout: 2, read_timeout: 5) do |http|
      req_class = case method
      when :post then Net::HTTP::Post
      when :get then Net::HTTP::Get
      else raise ArgumentError, "unsupported method #{method}"
      end
      req = req_class.new(path)
      req["Authorization"] = "Bearer #{token}" if token
      http.request(req)
    end
  end

  def wait_until(timeout: 5.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.02
    end
  end

  def test_configuration_and_validation
    cfg = Ferrox::Configuration.new do
      workers 2
      max_workers 8
      processes 2
      max_processes 6
    end
    assert_equal 8, cfg.to_h[:max_workers]
    assert_equal 6, cfg.to_h[:max_processes]

    assert_raises(ArgumentError) do
      Ferrox::Server.new(simple_app, workers: 4, max_workers: 2)
    end
    assert_raises(ArgumentError) do
      Ferrox::Server.new(simple_app, processes: 4, max_processes: 2)
    end

    single = Ferrox::Server.new(simple_app, workers: 2, max_workers: 4, port: 0)
    assert_equal 4, single.max_workers
    assert_equal 3, single.add_worker
    assert_equal 2, single.remove_worker
    assert_raises(ArgumentError) { single.scale_workers(0) }
    assert_raises(ArgumentError) { single.scale_workers(5) }
    assert_raises(ArgumentError) { single.scale_processes(2) }

    multi = Ferrox::Server.new(simple_app, processes: 2, max_processes: 4, workers: 1, port: 0)
    assert_equal 4, multi.max_processes
    assert_raises(ArgumentError) { multi.scale_workers(3) }
    assert_raises(ArgumentError) { multi.scale_processes(0) }
    assert_raises(ArgumentError) { multi.scale_processes(5) }
  end

  def test_single_process_scale_workers_up_and_down_under_load
    %i[ractor threaded].each do |mode|
      server = Ferrox::Server.new(
        simple_app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        max_workers: 6,
        mode: mode,
        control_bind: "127.0.0.1:0",
        control_token: "scale-secret"
      ).start

      stop_load = false
      errors = []
      ok_count = 0
      loader = Thread.new do
        Net::HTTP.start("127.0.0.1", server.port, open_timeout: 2, read_timeout: 5) do |http|
          until stop_load
            res = http.get("/")
            if res.code == "200" && res.body == "ok"
              ok_count += 1
            else
              errors << "unexpected #{res.code} #{res.body}"
            end
            sleep 0.002
          end
        end
      rescue StandardError => e
        errors << "#{e.class}: #{e.message}" unless stop_load
      end

      assert wait_until { ok_count >= 5 }, "expected initial requests to succeed in #{mode}"

      server.scale_workers(5)
      s_up = server.stats
      assert_equal 5, s_up[:workers]
      assert_equal 5, s_up[:ready_workers]
      assert_equal 0, s_up[:respawns]
      assert_equal 5, s_up[:worker_status].size

      ctrl_ready = control_request(server.control_port, :get, "/ready")
      assert_equal "200", ctrl_ready.code
      ctrl_stats = JSON.parse(control_request(server.control_port, :get, "/stats", token: "scale-secret").body)
      assert_equal 5, ctrl_stats["workers"]
      assert_equal 5, ctrl_stats["worker_status"].size

      assert_equal 6, server.add_worker
      assert_equal 6, server.stats[:ready_workers]
      assert_equal 5, server.remove_worker

      server.scale_workers(1)
      s_down = server.stats
      assert_equal 1, s_down[:workers]
      assert_equal 1, s_down[:ready_workers]
      assert_equal 0, s_down[:respawns]
      assert_equal 1, s_down[:worker_status].size

      # Continue serving on the remaining single worker
      before = ok_count
      assert wait_until { ok_count >= before + 10 }, "expected continued requests after scaling down to 1"

      stop_load = true
      loader.join
      assert_empty errors
    ensure
      stop_load = true
      loader&.join
      server&.stop
    end
  end

  def test_multiprocess_scale_processes_up_and_down_under_load
    server = Ferrox::Server.new(
      simple_app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      max_processes: 4,
      workers: 2,
      mode: :ractor,
      control_bind: "127.0.0.1:0",
      control_token: "mp-secret"
    ).start

    stop_load = false
    errors = []
    ok_count = 0
    loader = Thread.new do
      until stop_load
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
        if res.code == "200" && res.body == "ok"
          ok_count += 1
        else
          errors << "unexpected #{res.code}"
        end
        sleep 0.005
      end
    rescue StandardError => e
      errors << "#{e.class}: #{e.message}" unless stop_load
    end

    assert wait_until { ok_count >= 10 }
    initial_pids = server.stats[:pids].dup
    assert_equal 2, initial_pids.size

    # Scale UP: 2 -> 4
    server.scale_processes(4)
    up_stats = server.stats
    assert_equal 4, up_stats[:processes]
    assert_equal 4, up_stats[:alive_children]
    assert_equal 4, up_stats[:pids].size
    assert_equal 8, up_stats[:total_workers]
    assert_equal 0, up_stats[:respawns]
    ctrl_stats = JSON.parse(control_request(server.control_port, :get, "/stats", token: "mp-secret").body)
    assert_equal 4, ctrl_stats["processes"]
    assert_equal 8, ctrl_stats["total_workers"]
    total_before_down = up_stats[:requests_total]

    # Scale DOWN: 4 -> 1 (crosses below initial 2, verifying @multiprocess preservation)
    removed_pids = up_stats[:pids][1..]
    server.scale_processes(1)
    down_stats = server.stats
    assert_equal 1, down_stats[:processes]
    assert_equal 1, down_stats[:alive_children]
    assert_equal 1, down_stats[:pids].size
    assert_equal 2, down_stats[:total_workers]
    assert_equal 0, down_stats[:respawns]
    assert_operator down_stats[:requests_total], :>=, total_before_down
    assert wait_until { removed_pids.none? { |pid| process_alive?(pid) } }, "removed children should exit"

    # Scale BACK UP from 1 -> 2 via add_process, then back down via remove_process
    server.add_process
    reup_stats = server.stats
    assert_equal 2, reup_stats[:processes]
    assert_equal 2, reup_stats[:alive_children]
    assert_equal 0, reup_stats[:respawns]

    server.remove_process
    final_stats = server.stats
    assert_equal 1, final_stats[:processes]
    assert_equal 1, final_stats[:alive_children]
    assert_equal 0, final_stats[:respawns]

    before = ok_count
    assert wait_until { ok_count >= before + 10 }

    stop_load = true
    loader.join
    assert_empty errors
  ensure
    stop_load = true
    loader&.join
    server&.stop
  end

  def test_control_plane_scale_endpoint_single_and_multiprocess
    single = Ferrox::Server.new(
      simple_app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      max_workers: 5,
      mode: :ractor,
      control_bind: "127.0.0.1:0",
      control_token: "ctrl-tok"
    ).start

    assert_equal "405", control_request(single.control_port, :get, "/scale?workers=3", token: "ctrl-tok").code
    assert_equal "401", control_request(single.control_port, :post, "/scale?workers=3", token: "wrong").code
    assert_equal "400", control_request(single.control_port, :post, "/scale?processes=3", token: "ctrl-tok").code
    assert_equal "400", control_request(single.control_port, :post, "/scale?workers=99", token: "ctrl-tok").code
    assert_equal "400", control_request(single.control_port, :post, "/scale?workers=0", token: "ctrl-tok").code

    res_up = control_request(single.control_port, :post, "/scale?workers=4", token: "ctrl-tok")
    assert_equal "202", res_up.code
    assert_equal({ "status" => "scaling", "workers" => 4 }, JSON.parse(res_up.body))
    assert wait_until { single.stats[:workers] == 4 && single.stats[:ready_workers] == 4 }

    res_down = control_request(single.control_port, :post, "/scale?workers=1", token: "ctrl-tok")
    assert_equal "202", res_down.code
    assert wait_until { single.stats[:workers] == 1 && single.stats[:ready_workers] == 1 }
    assert_equal 0, single.stats[:respawns]
    single.stop

    multi = Ferrox::Server.new(
      simple_app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      max_processes: 4,
      workers: 1,
      mode: :threaded,
      control_bind: "127.0.0.1:0",
      control_token: "mp-tok"
    ).start

    assert_equal "400", control_request(multi.control_port, :post, "/scale?workers=3", token: "mp-tok").code
    assert_equal "400", control_request(multi.control_port, :post, "/scale?processes=9", token: "mp-tok").code

    res_mp_up = control_request(multi.control_port, :post, "/scale?processes=3", token: "mp-tok")
    assert_equal "202", res_mp_up.code
    assert_equal({ "status" => "scaling", "processes" => 3 }, JSON.parse(res_mp_up.body))
    assert wait_until(timeout: 8.0) { multi.stats[:processes] == 3 && multi.stats[:alive_children] == 3 }

    res_mp_down = control_request(multi.control_port, :post, "/scale?processes=1", token: "mp-tok")
    assert_equal "202", res_mp_down.code
    assert wait_until(timeout: 8.0) { multi.stats[:processes] == 1 && multi.stats[:alive_children] == 1 }
    assert_equal 0, multi.stats[:respawns]
  ensure
    single&.stop
    multi&.stop
  end

  def test_cli_sigttin_and_sigttou_scaling
    Dir.mktmpdir("ferrox_sig_scale") do |dir|
      ru_path = File.join(dir, "config.ru")
      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["sig-ok"]] }
      RUBY

      http_port = find_free_port
      ctrl_port = find_free_port
      exe_path = File.expand_path("../exe/ferrox", __dir__)
      lib_path = File.expand_path("../lib", __dir__)

      pid = Process.spawn(
        RbConfig.ruby, "-I#{lib_path}", exe_path,
        "-b", "127.0.0.1:#{http_port}",
        "-n", "2",
        "-w", "1",
        "--control-bind", "127.0.0.1:#{ctrl_port}",
        ru_path,
        out: File::NULL,
        err: File::NULL
      )

      begin
        ready = wait_until(timeout: 10.0) do
          control_request(ctrl_port, :get, "/ready").code == "200"
        rescue StandardError
          false
        end
        assert ready, "CLI server failed to become ready"

        init_stats = JSON.parse(control_request(ctrl_port, :get, "/stats").body)
        assert_equal 2, init_stats["processes"]

        Process.kill("TTIN", pid)
        assert wait_until(timeout: 8.0) {
          JSON.parse(control_request(ctrl_port, :get, "/stats").body)["processes"] == 3
        }, "SIGTTIN should increment processes from 2 to 3"

        Process.kill("TTOU", pid)
        assert wait_until(timeout: 8.0) {
          s = JSON.parse(control_request(ctrl_port, :get, "/stats").body)
          s["processes"] == 2 && s["alive_children"] == 2
        }, -> { "first SIGTTOU should decrement processes from 3 to 2 (got #{control_request(ctrl_port, :get, "/stats").body})" }

        Process.kill("TTOU", pid)
        assert wait_until(timeout: 8.0) {
          s = JSON.parse(control_request(ctrl_port, :get, "/stats").body)
          s["processes"] == 1 && s["alive_children"] == 1
        }, -> { "second SIGTTOU should decrement processes from 2 to 1 (got #{control_request(ctrl_port, :get, "/stats").body})" }

        # Further TTOU at minimum 1 must clamp cleanly without error or respawn
        Process.kill("TTOU", pid)
        sleep 0.2
        final_stats = JSON.parse(control_request(ctrl_port, :get, "/stats").body)
        assert_equal 1, final_stats["processes"]
        assert_equal 0, final_stats["respawns"]

        http_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/"))
        assert_equal "200", http_res.code
        assert_equal "sig-ok", http_res.body
      ensure
        Process.kill("TERM", pid) rescue nil
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
        loop do
          break if Process.waitpid(pid, Process::WNOHANG)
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
