# frozen_string_literal: true

require "test_helper"
require "json"
require "net/http"
require "socket"
require "tmpdir"

class ControlPlaneTest < Minitest::Test
  def control_request(port, path, method: "GET", headers: {})
    Net::HTTP.start("127.0.0.1", port, open_timeout: 2, read_timeout: 2) do |http|
      req = case method
      when "HEAD" then Net::HTTP::Head.new(path)
      when "POST" then Net::HTTP::Post.new(path)
      else Net::HTTP::Get.new(path)
      end
      headers.each { |k, v| req[k] = v }
      http.request(req)
    end
  end

  def unix_http_get(sock_path, path)
    UNIXSocket.open(sock_path) do |sock|
      sock.write("GET #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      raw = sock.read
      head, body = raw.split("\r\n\r\n", 2)
      status = head.lines.first.split[1].to_i
      [status, body]
    end
  end

  def test_single_process_control_plane_probes_auth_stats_metrics_and_draining
    entered = Queue.new
    app = lambda do |env|
      case env["PATH_INFO"]
      when "/fast"
        [200, { "content-type" => "text/plain" }, ["fast"]]
      when "/slow"
        entered << true
        sleep 0.28
        [200, { "content-type" => "text/plain" }, ["slow"]]
      else
        [404, { "content-type" => "text/plain" }, ["missing"]]
      end
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :threaded,
      fiber_scheduler: false,
      control_bind: "127.0.0.1:0",
      control_token: "top-secret"
    ).start

    cport = server.control_port
    assert_operator cport, :>, 0
    assert_equal cport, server.stats[:control_port]

    # /live and /ready do not require auth even when control_token is configured
    live = control_request(cport, "/live")
    assert_equal "200", live.code
    assert_equal({ "status" => "live" }, JSON.parse(live.body))

    live_head = control_request(cport, "/live", method: "HEAD")
    assert_equal "200", live_head.code
    assert_operator live_head["content-length"].to_i, :>, 0
    assert_nil live_head.body

    ready = control_request(cport, "/ready")
    assert_equal "200", ready.code
    assert_equal({ "status" => "ready" }, JSON.parse(ready.body))

    # Auth enforcement on /stats and /metrics
    assert_equal "401", control_request(cport, "/stats").code
    assert_equal "401", control_request(cport, "/metrics", headers: { "Authorization" => "Bearer wrong" }).code
    assert_equal "404", control_request(cport, "/unknown").code
    assert_equal "405", control_request(cport, "/live", method: "POST").code

    5.times do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/fast"))
      assert_equal "200", res.code
    end

    # Occupy BOTH Ruby workers so GVL / worker pool is 100% busy
    slow_threads = 2.times.map do
      Thread.new { Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/slow")) }
    end
    2.times { entered.pop }

    # Native Rust control plane must still respond immediately while workers are busy
    stats_res = control_request(cport, "/stats", headers: { "Authorization" => "bearer top-secret" })
    assert_equal "200", stats_res.code
    stats_json = JSON.parse(stats_res.body)
    assert_equal "running", stats_json["state"]
    assert_equal "threaded", stats_json["mode"]
    assert_operator stats_json["rss_bytes"], :>=, 0
    assert_equal 0, stats_json["responses_aborted"]
    assert_operator stats_json["max_worker_busy_ms"], :>, 0.0
    assert_equal 2, stats_json["workers"]
    assert_operator stats_json["requests_total"], :>=, 7
    assert_operator stats_json["queue_wait_count"], :>=, 7
    assert_equal 2, stats_json["worker_status"].size
    assert stats_json["worker_status"].any? { |w| w["in_flight"] >= 1 && w["busy_ms"] > 0.0 },
           "expected at least one worker reporting active busy_ms, got #{stats_json['worker_status'].inspect}"

    metrics_res = control_request(cport, "/metrics", headers: { "Authorization" => "Bearer top-secret" })
    assert_equal "200", metrics_res.code
    assert_includes metrics_res["content-type"], "text/plain"
    assert_includes metrics_res.body, "# HELP ferrox_up"
    assert_includes metrics_res.body, "# HELP ferrox_request_queue_seconds"
    assert_includes metrics_res.body, "ferrox_up 1"
    assert_includes metrics_res.body, "ferrox_ready 1"
    assert_includes metrics_res.body, "ferrox_uptime_seconds"
    assert_includes metrics_res.body, "ferrox_process_resident_memory_bytes"
    assert_includes metrics_res.body, "ferrox_requests_total"
    assert_includes metrics_res.body, "ferrox_responses_aborted_total"
    assert_includes metrics_res.body, 'ferrox_request_queue_seconds_bucket{le="0.00005"}'
    assert_includes metrics_res.body, 'ferrox_request_queue_seconds_bucket{le="+Inf"}'
    assert_includes metrics_res.body, "ferrox_request_queue_seconds_sum"
    assert_includes metrics_res.body, "ferrox_request_queue_seconds_count"
    assert_includes metrics_res.body, 'ferrox_worker_requests_total{worker="0"}'
    assert_includes metrics_res.body, 'ferrox_worker_busy_ms{worker="0"}'

    slow_threads.each do |t|
      assert_equal "200", t.value.code
    end

    # Verify /ready transitions to 503 draining during graceful shutdown
    drain_req = Thread.new { Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/slow")) }
    entered.pop
    stop_thread = Thread.new { server.stop }

    saw_draining = false
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      begin
        r = control_request(cport, "/ready")
        if r.code == "503" && JSON.parse(r.body)["status"] == "draining"
          saw_draining = true
          break
        end
      rescue SystemCallError, EOFError
        break
      end
      sleep 0.01
    end

    stop_thread.join
    assert_equal "200", drain_req.value.code
    assert saw_draining, "expected control /ready to report 503 draining during server.stop"
  ensure
    server&.stop
  end

  def test_control_plane_unix_socket_and_cleanup
    Dir.mktmpdir do |dir|
      sock_path = File.join(dir, "ferrox-control.sock")
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :ractor,
        control_bind: "unix://#{sock_path}"
      ).start

      assert_equal 0, server.control_port
      assert File.socket?(sock_path)

      s1, b1 = unix_http_get(sock_path, "/live")
      assert_equal 200, s1
      assert_equal({ "status" => "live" }, JSON.parse(b1))

      s2, b2 = unix_http_get(sock_path, "/stats")
      assert_equal 200, s2
      assert_equal "running", JSON.parse(b2)["state"]

      s3, b3 = unix_http_get(sock_path, "/metrics")
      assert_equal 200, s3
      assert_includes b3, "ferrox_ready 1"

      server.stop
      refute File.exist?(sock_path), "expected control unix socket to be removed on stop"
    end
  end

  def test_multiprocess_master_control_plane
    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["mp:#{Process.pid}"]] }

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      mode: :ractor,
      control_bind: "127.0.0.1:0",
      control_token: "mp-secret"
    ).start

    cport = server.control_port
    assert_operator cport, :>, 0

    assert_equal "200", control_request(cport, "/live").code
    ready = control_request(cport, "/ready")
    assert_equal "200", ready.code
    assert_equal({ "status" => "ready" }, JSON.parse(ready.body))

    # Exercise requests across both children and verify shared-memory cluster aggregation
    threads = 30.times.map do
      Thread.new do
        r = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
        assert_equal "200", r.code
      end
    end
    threads.each(&:join)

    assert_equal "401", control_request(cport, "/stats").code
    stats_res = control_request(cport, "/stats", headers: { "Authorization" => "Bearer mp-secret" })
    assert_equal "200", stats_res.code
    stats_json = JSON.parse(stats_res.body)
    assert_equal "running", stats_json["state"]
    assert_equal 2, stats_json["processes"]
    assert_equal 1, stats_json["workers"]
    assert_equal 2, stats_json["total_workers"]
    assert_equal 2, stats_json["alive_children"]
    assert_equal 0, stats_json["respawns"]
    assert_equal server.child_pids.sort, stats_json["pids"].sort
    assert_operator stats_json["requests_total"], :>=, 30
    assert_operator stats_json["queue_wait_count"], :>=, 30
    assert_equal 2, stats_json["children"].size
    assert_equal stats_json["requests_total"], stats_json["children"].sum { |c| c["requests_total"] }

    rb_stats = server.stats
    assert_operator rb_stats[:requests_total], :>=, 30
    assert_equal 2, rb_stats[:children].size

    metrics_res = control_request(cport, "/metrics", headers: { "Authorization" => "Bearer mp-secret" })
    assert_equal "200", metrics_res.code
    assert_includes metrics_res.body, "# HELP ferrox_child_requests_total"
    assert_includes metrics_res.body, "ferrox_processes 2"
    assert_includes metrics_res.body, "ferrox_alive_children 2"
    assert_includes metrics_res.body, "ferrox_workers 2"
    assert_includes metrics_res.body, "ferrox_respawns_total 0"
    assert_includes metrics_res.body, 'ferrox_child_requests_total{child="0"}'
    assert_includes metrics_res.body, 'ferrox_child_requests_total{child="1"}'
    assert_includes metrics_res.body, 'ferrox_request_queue_seconds_bucket{le="+Inf"}'

    # Verify strict counter monotonicity when a child process is killed and respawned
    before_total = stats_json["requests_total"]
    doomed = server.child_pids.first
    Process.kill("KILL", doomed)

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      cur = server.stats
      break if cur[:respawns] >= 1 && cur[:alive_children] == 2 && !cur[:pids].include?(doomed)

      sleep 0.02
    end

    threads2 = 20.times.map do
      Thread.new do
        r = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
        assert_equal "200", r.code
      end
    end
    threads2.each(&:join)

    after_json = JSON.parse(control_request(cport, "/stats", headers: { "Authorization" => "Bearer mp-secret" }).body)
    assert_operator after_json["respawns"], :>=, 1
    assert_operator after_json["requests_total"], :>=, before_total + 20
  ensure
    server&.stop
  end

  def test_control_plane_stalled_clients_do_not_block_probes
    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :ractor,
      control_bind: "127.0.0.1:0"
    ).start

    cport = server.control_port
    stalled = []
    3.times { stalled << TCPSocket.new("127.0.0.1", cport) }
    partial = TCPSocket.new("127.0.0.1", cport)
    partial.write("GET /sta")
    stalled << partial

    # With 4 stalled/partial clients open, non-blocking mio control plane must answer immediately
    assert_equal "200", control_request(cport, "/live").code
    assert_equal "200", control_request(cport, "/ready").code
    assert_equal "200", control_request(cport, "/stats").code
    assert_equal "200", control_request(cport, "/metrics").code
  ensure
    stalled&.each { |s| s.close rescue nil }
    server&.stop
  end

  def test_exe_ferrox_cli_with_control_bind_and_token
    root_dir = File.expand_path("..", __dir__)
    exe_path = File.join(root_dir, "exe", "ferrox")

    probe = TCPServer.new("127.0.0.1", 0)
    app_port = probe.addr[1]
    probe.close
    probe_ctl = TCPServer.new("127.0.0.1", 0)
    ctl_port = probe_ctl.addr[1]
    probe_ctl.close

    Dir.mktmpdir do |dir|
      ru_path = File.join(dir, "config.ru")
      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["cli ctl ok"]] }
      RUBY

      pid = Process.spawn(
        RbConfig.ruby, "-I#{File.join(root_dir, 'lib')}", exe_path,
        "-o", "127.0.0.1", "-p", app_port.to_s, "-n", "2", "-w", "1", "-m", "ractor",
        "--control-bind", "127.0.0.1:#{ctl_port}", "--control-token", "cli-secret",
        ru_path,
        out: File::NULL, err: File::NULL
      )

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10.0
      loop do
        break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

        begin
          r = control_request(ctl_port, "/ready")
          break if r.code == "200"
        rescue SystemCallError, EOFError
          sleep 0.03
        end
      end

      assert_equal "200", control_request(ctl_port, "/live").code
      assert_equal "200", control_request(ctl_port, "/ready").code
      assert_equal "401", control_request(ctl_port, "/stats").code

      10.times do
        assert_equal "cli ctl ok", Net::HTTP.get(URI("http://127.0.0.1:#{app_port}/"))
      end

      s = JSON.parse(control_request(ctl_port, "/stats", headers: { "Authorization" => "Bearer cli-secret" }).body)
      assert_equal 2, s["processes"]
      assert_operator s["requests_total"], :>=, 10

      m = control_request(ctl_port, "/metrics", headers: { "Authorization" => "Bearer cli-secret" })
      assert_equal "200", m.code
      assert_includes m.body, "ferrox_requests_total"

      Process.kill("TERM", pid)
      _, status = Process.wait2(pid)
      assert status.success?, "expected clean CLI exit, got #{status.inspect}"
    end
  end

  def test_control_plane_stop_endpoint_validates_auth_and_stops_server
    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :ractor,
      control_bind: "127.0.0.1:0",
      control_token: "stop-secret"
    )
    run_thread = Thread.new { server.run }
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
    sleep 0.02 until server.control_port || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    cport = server.control_port
    refute_nil cport

    assert_equal "405", control_request(cport, "/stop").code
    assert_equal "401", control_request(cport, "/stop", method: "POST").code
    assert_equal "401", control_request(cport, "/stop", method: "POST", headers: { "Authorization" => "Bearer wrong" }).code

    res = control_request(cport, "/stop", method: "POST", headers: { "Authorization" => "Bearer stop-secret" })
    assert_equal "202", res.code
    assert_equal "stopping", JSON.parse(res.body)["status"]

    refute_nil run_thread.join(5.0), "expected server.run to terminate after POST /stop"
  ensure
    server&.stop
    run_thread&.join(1.0)
  end

  def test_control_plane_halt_endpoint_aborts_slow_drain_immediately
    entered = Queue.new
    app = lambda do |env|
      if env["PATH_INFO"] == "/hang"
        entered << true
        sleep 8.0
      end
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      shutdown_timeout: 15.0,
      control_bind: "127.0.0.1:0",
      control_token: "halt-secret"
    )
    run_thread = Thread.new { server.run }
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
    sleep 0.02 until (server.control_port && server.port.to_i > 0) || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    cport = server.control_port
    app_port = server.port

    assert_equal "405", control_request(cport, "/halt").code
    assert_equal "401", control_request(cport, "/halt", method: "POST").code

    client = TCPSocket.new("127.0.0.1", app_port)
    client.write("GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    entered.pop

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    res = control_request(cport, "/halt", method: "POST", headers: { "Authorization" => "Bearer halt-secret" })
    assert_equal "202", res.code
    assert_equal "halting", JSON.parse(res.body)["status"]

    refute_nil run_thread.join(3.0), "expected server.run to halt promptly without waiting 15s shutdown_timeout"
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_operator elapsed, :<, 2.5
  ensure
    client&.close rescue nil
    server&.halt
    run_thread&.join(1.0)
  end
end
