# frozen_string_literal: true

require "test_helper"
require "json"
require "net/http"

class FatalCrashForTest < Exception; end # rubocop:disable Lint/InheritException

class HooksAndSupervisionTest < Minitest::Test
  def drain_queue(q)
    items = []
    items << q.pop until q.empty?
    items
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def test_lifecycle_hooks_and_on_error_in_threaded_fiber_and_direct_modes
    [true, false].each do |use_sched|
      events = Queue.new
      errors = Queue.new

      app = lambda do |env|
        raise "boom-#{env['PATH_INFO']}" if env["PATH_INFO"] == "/boom"

        [200, { "content-type" => "text/plain" }, ["ok"]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :threaded,
        fiber_scheduler: use_sched,
        after_boot: ->(srv) { events << [:after_boot, srv.port] },
        after_worker_boot: ->(wid) { events << [:after_worker_boot, wid] },
        after_request_complete: ->(env, status) { events << [:after_request, env["PATH_INFO"], status] },
        on_error: ->(err, env) { errors << [err.class, err.message, env["PATH_INFO"]] },
        before_shutdown: ->(_srv) { events << [:before_shutdown] }
      ).start

      r1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ok"))
      assert_equal "200", r1.code

      r2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/boom"))
      assert_equal "500", r2.code

      server.stop

      ev = drain_queue(events)
      errs = drain_queue(errors)

      assert_includes ev, [:after_boot, server.port]
      assert_includes ev, [:after_worker_boot, 0]
      assert_includes ev, [:after_worker_boot, 1]
      assert_includes ev, [:after_request, "/ok", 200]
      assert_includes ev, [:after_request, "/boom", 500]
      assert_includes ev, [:before_shutdown]
      assert_equal [[RuntimeError, "boom-/boom", "/boom"]], errs
    end
  end

  def test_lifecycle_hooks_and_error_isolation_in_ractor_mode
    bad_cb = ->(_err, _env) { "not shareable #{self.class}" }
    local_var = +"mutable"
    unshareable_proc = proc { |_err, _env| local_var << "!" }
    assert_raises(Ractor::IsolationError) do
      Ferrox::Server.new(
        Ractor.shareable_proc { |_env| [200, {}, ["ok"]] },
        workers: 1,
        mode: :ractor,
        on_error: unshareable_proc
      )
    end
    _ = bad_cb

    cache = Ferrox::Cache.new(max_entries: 64)
    app = Ractor.shareable_proc do |env|
      raise "ractor-err" if env["PATH_INFO"] == "/err"

      [200, { "content-type" => "text/plain" }, ["ractor-ok"]]
    end

    # Even if hooks themselves raise StandardError, worker isolation keeps serving requests
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :ractor,
      fiber_scheduler: true,
      after_worker_boot: Ractor.shareable_proc { |wid|
        cache.write("boot:#{wid}", "1")
        raise "ignored boot hook err" if wid == 0
      },
      after_request_complete: Ractor.shareable_proc { |env, status|
        cache.write("req:#{env['PATH_INFO']}", status.to_s)
        raise "ignored req hook err"
      },
      on_error: Ractor.shareable_proc { |err, env|
        cache.write("err:#{env['PATH_INFO']}", err.message)
        raise "ignored on_error hook err"
      }
    ).start

    r1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/hello"))
    assert_equal "200", r1.code
    assert_equal "ractor-ok", r1.body

    r2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/err"))
    assert_equal "500", r2.code

    r3 = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/hello"))
    assert_equal "200", r3.code

    server.stop

    assert_equal "1", cache.read("boot:0")
    assert_equal "1", cache.read("boot:1")
    assert_equal "200", cache.read("req:/hello")
    assert_equal "500", cache.read("req:/err")
    assert_equal "ractor-err", cache.read("err:/err")
  ensure
    server&.stop
    cache&.destroy
  end

  def test_crash_backoff_unit_behavior
    backoff = Ferrox::Server::CrashBackoff.new
    backoff.record_boot(0)
    assert_in_delta 0.1, backoff.next_delay(0), 0.001
    assert_in_delta 0.2, backoff.next_delay(0), 0.001
    assert_in_delta 0.4, backoff.next_delay(0), 0.001

    sleep 1.05
    assert_in_delta 0.0, backoff.next_delay(0), 0.001
  end

  def test_single_process_threaded_and_ractor_worker_crash_respawn
    [[:threaded, false], [:threaded, true], [:ractor, true]].each do |mode, sched|
      exits = Queue.new
      cache = Ferrox::Cache.new(max_entries: 64)
      app = Ractor.shareable_proc do |env|
        raise FatalCrashForTest, "fatal-#{env['PATH_INFO']}" if env["PATH_INFO"] == "/fatal"

        [200, { "content-type" => "text/plain" }, ["alive:#{Ractor.current.object_id}"]]
      end

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: sched,
        after_worker_boot: Ractor.shareable_proc { |wid|
          prev = cache.read("boots:#{wid}").to_i
          cache.write("boots:#{wid}", (prev + 1).to_s)
        },
        on_error: Ractor.shareable_proc { |err, _env|
          cache.write("last_err", err.class.name)
        },
        on_worker_exit: ->(wid, cause) { exits << [wid, cause.to_s] }
      ).start

      assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ok")).code

      Net::HTTP.start("127.0.0.1", server.port, read_timeout: 5) do |http|
        res = http.get("/fatal")
        assert_equal "500", res.code
      end

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 4.0
      until Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        s = server.stats
        break if s[:respawns] >= 1 && s[:ready_workers] == 1 && cache.read("boots:0").to_i >= 2

        sleep 0.02
      end

      assert_operator server.stats[:respawns], :>=, 1, "expected respawn in #{mode} (sched=#{sched})"
      assert_equal 1, server.stats[:ready_workers]
      assert_operator cache.read("boots:0").to_i, :>=, 2
      assert_equal "FatalCrashForTest", cache.read("last_err")

      exit_ev = exits.pop(true) rescue nil
      assert exit_ev, "expected on_worker_exit to fire for #{mode}"
      assert_equal 0, exit_ev[0]
      assert_includes exit_ev[1], "FatalCrashForTest"

      recovery = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ok"))
      assert_equal "200", recovery.code
      assert_operator recovery.body, :start_with?, "alive:"
    ensure
      server&.stop
      cache&.destroy
    end
  end

  def test_multiprocess_child_sigkill_respawn_and_control_plane_updates
    exits = Queue.new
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
      control_bind: "127.0.0.1:0",
      on_worker_exit: ->(idx, status) { exits << [idx, status] }
    ).start

    orig_pids = server.child_pids.dup
    doomed = orig_pids.first
    survivor = orig_pids.last

    Process.kill("KILL", doomed)

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
    replacement = nil
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      st = server.stats
      if st[:respawns] >= 1 && st[:alive_children] == 2 && !st[:pids].include?(doomed)
        replacement = (st[:pids] - [survivor]).first
        break
      end
      sleep 0.02
    end

    assert replacement, "expected supervisor to respawn killed child #{doomed}"
    refute_equal doomed, replacement
    assert process_alive?(replacement)

    exit_ev = exits.pop(true) rescue nil
    assert exit_ev
    assert_equal 0, exit_ev[0]
    assert exit_ev[1].signaled?

    ctrl_res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.control_port}/stats"))
    assert_equal "200", ctrl_res.code
    ctrl_json = JSON.parse(ctrl_res.body)
    assert_equal 2, ctrl_json["alive_children"]
    assert_operator ctrl_json["respawns"], :>=, 1

    seen_pids = Queue.new
    threads = 24.times.map do
      Thread.new do
        body = Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))
        seen_pids << body.split(":")[1].to_i
      end
    end
    threads.each(&:join)

    observed = drain_queue(seen_pids).uniq.sort
    assert_equal [survivor, replacement].sort, observed

    all_tracked = (orig_pids + [replacement]).uniq
    server.stop
    all_tracked.each { |pid| refute process_alive?(pid), "orphan child #{pid} still alive after stop" }
  ensure
    server&.stop
  end

  def test_hook_arities_main_hook_error_isolation_and_backoff_respawn
    seen = Queue.new
    app = lambda do |env|
      raise "single-arg-err" if env["PATH_INFO"] == "/err"

      [200, { "content-type" => "text/plain" }, ["ok"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      fiber_scheduler: true,
      after_boot: -> { seen << :boot0 },
      after_worker_boot: -> { seen << :wboot0 },
      after_request_complete: ->(env) { seen << [:req1, env["PATH_INFO"]] },
      on_error: ->(err) { seen << [:err1, err.message] },
      before_shutdown: -> {
        seen << :shut0
        raise "ignored shutdown hook error"
      }
    ).start

    assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/ok")).code
    assert_equal "500", Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/err")).code
    server.stop

    items = drain_queue(seen)
    assert_includes items, :boot0
    assert_includes items, :wboot0
    assert_includes items, [:req1, "/ok"]
    assert_includes items, [:req1, "/err"]
    assert_includes items, [:err1, "single-arg-err"]
    assert_includes items, :shut0
  end
end
