# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "json"

class WatchdogAndRssTest < Minitest::Test
  def wait_until(timeout: 8.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.02
    end
  end

  def control_get(port, path, token: nil)
    Net::HTTP.start("127.0.0.1", port, open_timeout: 2, read_timeout: 5) do |http|
      req = Net::HTTP::Get.new(path)
      req["Authorization"] = "Bearer #{token}" if token
      http.request(req)
    end
  end

  def test_configuration_and_cli_validation
    cfg = Ferrox::Configuration.new do
      processes 2
      worker_timeout 12.5
      max_worker_rss "256MB"
    end
    h = cfg.to_h
    assert_in_delta 12.5, h[:worker_timeout], 0.001
    assert_equal 256 * 1024 * 1024, h[:max_worker_rss]

    assert_equal 1024 * 1024 * 1024, Ferrox::Configuration.validate_byte_size("max_worker_rss", "1GB")
    assert_equal 512 * 1024, Ferrox::Configuration.validate_byte_size("max_worker_rss", "512K")
    assert_equal 4096, Ferrox::Configuration.validate_byte_size("max_worker_rss", 4096)

    assert_raises(ArgumentError) { Ferrox::Configuration.validate_byte_size("max_worker_rss", "0MB") }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_byte_size("max_worker_rss", "bogus") }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_positive_float("worker_timeout", 0) }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_positive_float("worker_timeout", -1) }

    parsed = Ferrox::CLI.parse(%w[--worker-timeout 8.5 --max-worker-rss 512MB config.ru], {})
    assert_in_delta 8.5, parsed[:worker_timeout], 0.001
    assert_equal 512 * 1024 * 1024, parsed[:max_worker_rss]
  end

  def test_hung_worker_watchdog_kills_and_replaces_sigstop_frozen_child
    exited = []
    exit_mu = Mutex.new
    app = Ractor.shareable_proc do |_env|
      [200, { "content-type" => "text/plain" }, ["pid:#{Process.pid}"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :ractor,
      worker_timeout: 0.4,
      control_bind: "127.0.0.1:0",
      control_token: "wd-tok",
      on_worker_exit: ->(idx, cause) { exit_mu.synchronize { exited << [idx, cause] } }
    ).start

    initial_pids = server.stats[:pids].dup
    assert_equal 2, initial_pids.size
    frozen_pid = initial_pids[0]

    # Wait until initial heartbeat is recorded and freeze child 0 with SIGSTOP
    assert wait_until { server.stats[:children][0][:heartbeat_seq] >= 1 }
    Process.kill("STOP", frozen_pid)

    assert wait_until(timeout: 6.0) {
      s = server.stats
      s[:watchdog_kills] >= 1 && s[:pids][0] && s[:pids][0] != frozen_pid && s[:alive_children] == 2
    }, "watchdog should kill and replace SIGSTOP'd child #{frozen_pid}"

    s = server.stats
    assert_operator s[:watchdog_kills], :>=, 1
    assert_operator s[:respawns], :>=, 1
    assert_equal [[0, :worker_timeout]], exit_mu.synchronize { exited.dup }
    assert wait_until {
      begin
        Process.kill(0, frozen_pid)
        false
      rescue Errno::ESRCH
        true
      end
    }, "frozen PID #{frozen_pid} should be reaped"

    ctrl_stats = JSON.parse(control_get(server.control_port, "/stats", token: "wd-tok").body)
    assert_operator ctrl_stats["watchdog_kills"], :>=, 1
    assert_equal 2, ctrl_stats["alive_children"]

    metrics = control_get(server.control_port, "/metrics", token: "wd-tok").body
    assert_includes metrics, "ferrox_watchdog_kills_total #{ctrl_stats['watchdog_kills']}\n"

    # Healthy requests still work via both replacement child and sibling
    5.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
      assert_equal "200", res.code
    end
  ensure
    Process.kill("KILL", frozen_pid) rescue nil if defined?(frozen_pid) && frozen_pid
    server&.stop
  end

  def test_hung_worker_watchdog_kills_stuck_request_handler
    app = Ractor.shareable_proc do |env|
      if env["PATH_INFO"] == "/hang"
        sleep 5
      end
      [200, { "content-type" => "text/plain" }, ["ok:#{Process.pid}"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :threaded,
      worker_timeout: 0.4,
      request_timeout: 10.0,
      control_bind: "127.0.0.1:0"
    ).start

    initial_pids = server.stats[:pids].dup

    hang_thread = Thread.new do
      Net::HTTP.start("127.0.0.1", server.port, open_timeout: 2, read_timeout: 4) do |http|
        http.get("/hang")
      end
    rescue StandardError
      nil
    end

    assert wait_until(timeout: 6.0) {
      s = server.stats
      s[:watchdog_kills] >= 1 && s[:pids] != initial_pids && s[:alive_children] == 2
    }, "watchdog should replace child executing stuck /hang request"

    hang_thread.join(2.0)

    4.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ok"))
      assert_equal "200", res.code
    end
  ensure
    hang_thread&.kill rescue nil
    server&.stop
  end

  def test_max_worker_rss_graceful_zero_downtime_rotation
    bloat_flag = Ractor.make_shareable([false].freeze)
    _ = bloat_flag
    app = Ractor.shareable_proc do |env|
      if env["PATH_INFO"] == "/bloat"
        # Retain ~32 MB in child Ruby heap so RSS exceeds threshold reliably on macOS & Linux
        Thread.current[:ferrox_test_bloat] ||= []
        Thread.current[:ferrox_test_bloat] << ("B" * (32 * 1024 * 1024))
      end
      [200, { "content-type" => "text/plain" }, ["ok:#{Process.pid}"]]
    end

    # First boot a quick probe or measure baseline RSS directly after start?
    # Note: we cannot know OS baseline Ruby RSS statically across macOS/Linux (typically 20-45MB),
    # so we start a tiny probe probe or measure with a generous high limit? Even simpler:
    # boot server once with control plane to measure child baseline RSS, stop it, then start
    # with max_worker_rss = baseline_rss + 12 MB!
    probe = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :threaded,
      max_worker_rss: "4GB"
    ).start
    baseline_rss = probe.stats[:children].map { |c| c[:rss_bytes] }.max
    probe.stop
    assert_operator baseline_rss, :>, 1_000_000

    rss_limit = baseline_rss + (12 * 1024 * 1024)
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :threaded,
      max_worker_rss: rss_limit,
      control_bind: "127.0.0.1:0",
      control_token: "rss-tok"
    ).start

    initial_pids = server.stats[:pids].dup
    stop_load = false
    errors = []
    ok_count = 0
    loader = Thread.new do
      until stop_load
        begin
          res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ok"))
          if res.code == "200" && res.body.start_with?("ok:")
            ok_count += 1
          else
            errors << "unexpected #{res.code}"
          end
        rescue StandardError => e
          errors << "#{e.class}: #{e.message}" unless stop_load
        end
        sleep 0.01
      end
    end

    assert wait_until { ok_count >= 5 }

    # Trigger bloat in whichever child handles /bloat (send twice to reliably hit bloated child)
    2.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/bloat"))
      assert_equal "200", res.code
    end

    req_before = server.stats[:requests_total]
    assert wait_until(timeout: 8.0) {
      s = server.stats
      s[:rss_rotations] >= 1 && s[:pids] != initial_pids && s[:alive_children] == 2
    }, "expected bloated child to be gracefully rotated when RSS exceeded #{rss_limit} bytes"

    after = server.stats
    assert_operator after[:rss_rotations], :>=, 1
    assert_equal 0, after[:respawns]
    assert_equal 0, after[:watchdog_kills]
    assert_operator after[:requests_total], :>=, req_before

    ctrl_stats = JSON.parse(control_get(server.control_port, "/stats", token: "rss-tok").body)
    assert_equal after[:rss_rotations], ctrl_stats["rss_rotations"]
    assert(ctrl_stats["children"].all? { |c| c["rss_bytes"] > 0 })

    metrics = control_get(server.control_port, "/metrics", token: "rss-tok").body
    assert_includes metrics, "ferrox_rss_rotations_total #{after[:rss_rotations]}\n"
    assert_includes metrics, "ferrox_child_rss_bytes{child=\"0\"}"

    stop_load = true
    loader.join
    assert_empty errors
  ensure
    stop_load = true
    loader&.join
    server&.stop
  end
end
