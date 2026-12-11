# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "socket"
require "tmpdir"

class PhasedRestartTest < Minitest::Test
  def test_configuration_and_cli_preload_and_directory_options
    cfg = Ferrox::Configuration.new do
      processes 2
      preload_app false
      directory "/tmp/app"
      before_phased_restart { |_s| nil }
      after_phased_restart { |_s| nil }
    end
    h = cfg.to_h
    assert_equal false, h[:preload_app]
    assert_equal "/tmp/app", h[:directory]
    assert_respond_to h[:before_phased_restart], :call
    assert_respond_to h[:after_phased_restart], :call

    parsed = Ferrox::CLI.parse(%w[--no-preload --directory /srv/current app.ru], {})
    assert_equal false, parsed[:preload_app]
    assert_equal "/srv/current", parsed[:directory]

    parsed_on = Ferrox::CLI.parse(%w[--preload app.ru], {})
    assert_equal true, parsed_on[:preload_app]
  end

  def find_free_port
    srv = TCPServer.new("127.0.0.1", 0)
    port = srv.addr[1]
    srv.close
    port
  end

  def http_request_raw(port, raw_req)
    sock = TCPSocket.new("127.0.0.1", port)
    sock.write(raw_req)
    sock.close_write
    sock.read
  ensure
    sock&.close
  end

  def atomic_symlink(target, link_path)
    tmp_link = "#{link_path}.tmp.#{Process.pid}.#{Thread.current.object_id}"
    File.symlink(target, tmp_link)
    File.rename(tmp_link, link_path)
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def wait_until(timeout: 10.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "Timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.05
    end
  end

  def test_validation_and_single_process_rejects_phased_restart
    assert_raises(ArgumentError) { Ferrox::Server.new(nil) }
    assert_raises(ArgumentError) { Ferrox::Server.new(nil, app_loader: "not_callable") }

    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["single"]] }
    server = Ferrox::Server.new(app, port: 0, workers: 1, processes: 1, control_bind: "127.0.0.1:0")
    server.start

    assert_raises(ArgumentError) { server.phased_restart }
    resp = http_request_raw(server.control_port, "POST /phased-restart HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert_includes resp, "400 Bad Request"
    assert_includes resp, "multiprocess"
  ensure
    server&.stop
  end

  def test_inflight_slow_requests_continuous_load_and_monotonic_metrics
    hooks_seen = []
    app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/slow"
        sleep 0.35
        [200, { "content-type" => "text/plain" }, ["slow-ok:#{Process.pid}"]]
      else
        [200, { "content-type" => "text/plain" }, ["fast-ok:#{Process.pid}"]]
      end
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 2,
      before_phased_restart: ->(_srv) { hooks_seen << :before },
      after_phased_restart: ->(_srv) { hooks_seen << :after }
    )
    server.start
    old_pids = server.child_pids.dup
    assert_equal 2, old_pids.size

    # 1. Start slow in-flight requests right before rolling restart begins.
    slow_results = []
    slow_threads = 2.times.map do
      Thread.new do
        Net::HTTP.start("127.0.0.1", server.port) do |http|
          res = http.get("/slow")
          slow_results << [res.code, res.body]
        end
      end
    end

    # Give slow requests a moment to enter worker execution before signalling old child 0.
    sleep 0.08

    # 2. Run continuous Keep-Alive + fresh-connection client load across the rolling restart.
    stop_load = false
    errors = []
    load_mu = Mutex.new
    seen_fast_pids = {}
    monotonic_samples = []

    client_threads = 4.times.map do |tid|
      Thread.new do
        if tid.even?
          Net::HTTP.start("127.0.0.1", server.port) do |http|
            until stop_load
              begin
                res = http.get("/fast")
                if res.code == "200" && res.body.start_with?("fast-ok:")
                  load_mu.synchronize { seen_fast_pids[res.body.split(":").last.to_i] = true }
                else
                  load_mu.synchronize { errors << "bad status #{res.code}" }
                end
              rescue StandardError => e
                # Keep-alive idle socket closed by draining child on shutdown is expected if idle;
                # only record mid-request errors, or retry seamlessly like standard HTTP/1.1 clients.
                if e.is_a?(EOFError) || e.is_a?(Errno::ECONNRESET)
                  load_mu.synchronize { errors << "ka-err:#{e.class}" } unless stop_load
                else
                  load_mu.synchronize { errors << "#{e.class}: #{e.message}" }
                end
              end
            end
          end
        else
          until stop_load
            begin
              res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/fast"))
              if res.code == "200" && res.body.start_with?("fast-ok:")
                load_mu.synchronize { seen_fast_pids[res.body.split(":").last.to_i] = true }
              else
                load_mu.synchronize { errors << "bad status #{res.code}" }
              end
            rescue StandardError => e
              load_mu.synchronize { errors << "#{e.class}: #{e.message}" }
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

    assert_equal true, server.phased_restart(grace_timeout: 3.0)
    sleep 0.05
    stop_load = true
    client_threads.each(&:join)
    sampler.join
    slow_threads.each(&:join)

    # All slow in-flight requests must complete cleanly without reset or truncation.
    assert_equal 2, slow_results.size
    slow_results.each do |code, body|
      assert_equal "200", code
      assert_match(/\Aslow-ok:\d+\z/, body)
    end

    # Short connections must have 0 errors; re-check there were no non-ECONNRESET/dropped errors.
    assert_empty errors, "Expected zero HTTP errors during phased_restart, got: #{errors.inspect}"

    new_pids = server.child_pids.dup
    assert_equal 2, new_pids.size
    assert_empty(old_pids & new_pids, "Expected all child PIDs to roll over")
    old_pids.each { |pid| refute process_alive?(pid), "Old child #{pid} should have exited" }

    st = server.stats
    assert_equal 1, st[:phased_restarts]
    assert_equal 0, st[:respawns]
    assert_equal %i[before after], hooks_seen

    monotonic_samples.each_cons(2) do |prev_val, cur_val|
      assert_operator cur_val, :>=, prev_val, "requests_total dipped from #{prev_val} to #{cur_val}"
    end
  ensure
    server&.stop
  end

  def test_real_v1_to_v2_code_reload_via_symlink_directory_and_bad_release_rollback
    Dir.mktmpdir do |dir|
      v1_dir = File.join(dir, "releases", "v1")
      v2_dir = File.join(dir, "releases", "v2")
      FileUtils.mkdir_p(v1_dir)
      FileUtils.mkdir_p(v2_dir)

      File.write(File.join(v1_dir, "config.ru"), <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["release=v1 pid=\#{Process.pid}"]] }
      RUBY
      File.write(File.join(v2_dir, "config.ru"), <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["release=v2 pid=\#{Process.pid}"]] }
      RUBY

      current_link = File.join(dir, "current")
      atomic_symlink(v1_dir, current_link)

      server = Ferrox::Server.new(
        nil,
        rackup_file: "config.ru",
        directory: current_link,
        preload_app: false,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 2
      )
      server.start
      assert_equal false, server.preload_app

      # Confirm 100% v1 initially
      4.times do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
        assert_equal "200", res.code
        assert_includes res.body, "release=v1"
      end

      # Atomically switch symlink -> v2 while continuous traffic hits the cluster
      atomic_symlink(v2_dir, current_link)
      stop_load = false
      errors = []
      seen_releases = []
      mu = Mutex.new

      workers = 3.times.map do
        Thread.new do
          until stop_load
            begin
              res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
              if res.code == "200" && res.body =~ /\Arelease=(v[12]) pid=\d+\z/
                mu.synchronize { seen_releases << Regexp.last_match(1) }
              else
                mu.synchronize { errors << "#{res.code}:#{res.body}" }
              end
            rescue StandardError => e
              mu.synchronize { errors << "#{e.class}: #{e.message}" }
            end
            sleep 0.005
          end
        end
      end

      assert_equal true, server.phased_restart
      stop_load = true
      workers.each(&:join)

      assert_empty errors
      assert_includes seen_releases, "v2"
      8.times do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
        assert_equal "200", res.code
        assert_includes res.body, "release=v2"
      end

      # Now simulate a broken v3 release: phased_restart must fail cleanly WITHOUT killing healthy v2 workers!
      pids_before_bad = server.child_pids.dup
      v3_dir = File.join(dir, "releases", "v3")
      FileUtils.mkdir_p(v3_dir)
      File.write(File.join(v3_dir, "config.ru"), "raise 'broken release boom'\n")
      atomic_symlink(v3_dir, current_link)

      _, captured_err = capture_subprocess_io do
        assert_raises(RuntimeError) { server.phased_restart }
      end
      assert_kind_of String, captured_err

      assert_equal pids_before_bad, server.child_pids
      pids_before_bad.each { |pid| assert process_alive?(pid), "Healthy v2 child #{pid} must stay alive" }
      assert_equal 1, server.stats[:phased_restarts]

      4.times do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/"))
        assert_equal "200", res.code
        assert_includes res.body, "release=v2"
      end
    ensure
      server&.stop
    end
  end

  def test_control_plane_post_phased_restart_and_cli_sigusr2_end_to_end
    # Part A: Control plane POST /phased-restart + Bearer auth + /metrics
    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ctrl:#{Process.pid}"]] }
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      processes: 2,
      workers: 1,
      control_bind: "127.0.0.1:0",
      control_token: "deploy-secret"
    )
    server.start
    initial_pids = server.child_pids.dup

    unauth = http_request_raw(server.control_port, "POST /phased-restart HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert_includes unauth, "401 Unauthorized"

    wrong_method = http_request_raw(
      server.control_port,
      "GET /phased-restart HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer deploy-secret\r\n\r\n"
    )
    assert_includes wrong_method, "405 Method Not Allowed"

    accepted = http_request_raw(
      server.control_port,
      "POST /phased-restart HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer deploy-secret\r\n\r\n"
    )
    assert_includes accepted, "202 Accepted"

    wait_until(timeout: 10.0) { server.stats[:phased_restarts] == 1 }
    rolled_pids = server.child_pids.dup
    assert_empty(initial_pids & rolled_pids)

    metrics_resp = http_request_raw(
      server.control_port,
      "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer deploy-secret\r\n\r\n"
    )
    assert_includes metrics_resp, "ferrox_phased_restarts_total 1\n"
    server.stop
    server = nil

    # Part B: Real exe/ferrox subprocess with --no-preload + SIGUSR2
    Dir.mktmpdir do |dir|
      ru_path = File.join(dir, "config.ru")
      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["cli=v1 pid=\#{Process.pid}"]] }
      RUBY

      http_port = find_free_port
      ctrl_port = find_free_port
      exe_path = File.expand_path("../exe/ferrox", __dir__)

      pid = Process.spawn(
        RbConfig.ruby,
        exe_path,
        "-n", "2",
        "-w", "1",
        "--no-preload",
        "-b", "tcp://127.0.0.1:#{http_port}",
        "--control-bind", "127.0.0.1:#{ctrl_port}",
        ru_path,
        out: File::NULL,
        err: File::NULL
      )

      begin
        wait_until(timeout: 15.0) do
          res = http_request_raw(ctrl_port, "GET /ready HTTP/1.1\r\nHost: localhost\r\n\r\n")
          res.include?("200 OK")
        rescue StandardError
          false
        end

        stats_before = JSON.parse(
          http_request_raw(ctrl_port, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").split("\r\n\r\n", 2)[1]
        )
        cli_old_pids = stats_before["pids"]
        assert_equal 2, cli_old_pids.size

        res_v1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/"))
        assert_equal "200", res_v1.code
        assert_includes res_v1.body, "cli=v1"

        File.write(ru_path, <<~RUBY)
          run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["cli=v2 pid=\#{Process.pid}"]] }
        RUBY

        stop_load = false
        cli_errors = []
        cli_mu = Mutex.new
        load_thread = Thread.new do
          until stop_load
            begin
              r = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/"))
              cli_mu.synchronize { cli_errors << r.code } unless r.code == "200"
            rescue StandardError => e
              cli_mu.synchronize { cli_errors << "#{e.class}: #{e.message}" }
            end
            sleep 0.005
          end
        end

        Process.kill("USR2", pid)
        wait_until(timeout: 15.0) do
          raw = http_request_raw(ctrl_port, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
          body = raw.split("\r\n\r\n", 2)[1]
          parsed = JSON.parse(body)
          parsed["phased_restarts"] >= 1
        end

        stop_load = true
        load_thread.join
        assert_empty cli_errors

        stats_after = JSON.parse(
          http_request_raw(ctrl_port, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").split("\r\n\r\n", 2)[1]
        )
        cli_new_pids = stats_after["pids"]
        assert_equal 2, cli_new_pids.size
        assert_empty(cli_old_pids & cli_new_pids)

        res_v2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{http_port}/"))
        assert_equal "200", res_v2.code
        assert_includes res_v2.body, "cli=v2"
      ensure
        Process.kill("TERM", pid) rescue nil
        _, status = Process.waitpid2(pid) rescue [nil, nil]
        assert status&.exited?, "Expected clean SIGTERM exit"
      end
    end
  ensure
    server&.stop
  end
end
