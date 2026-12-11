# frozen_string_literal: true

require "test_helper"
require "net/http"
require "socket"

class OutOfBandTest < Minitest::Test
  def wait_until(timeout: 5.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return true if yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.015
    end
  end

  def test_out_of_band_runs_after_request_and_does_not_spin_while_idle
    mu = Mutex.new
    events = []
    oob_count = 0

    app = lambda do |_env|
      mu.synchronize { events << :req }
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: :threaded,
      out_of_band: -> { mu.synchronize { oob_count += 1; events << :oob } }
    ).start

    assert_equal "ok", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))
    assert wait_until { mu.synchronize { oob_count == 1 } }, "expected out_of_band to run once after request"

    # Must not fire again repeatedly while idle
    sleep 0.2
    assert_equal 1, mu.synchronize { oob_count }
    assert_equal %i[req oob], mu.synchronize { events.dup }

    # Next request marks server dirty again -> fires once more
    assert_equal "ok", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))
    assert wait_until { mu.synchronize { oob_count == 2 } }
    sleep 0.15
    assert_equal 2, mu.synchronize { oob_count }
  ensure
    server&.stop
  end

  def test_out_of_band_waits_for_concurrent_in_flight_drain_and_serializes
    mu = Mutex.new
    oob_count = 0
    active_oob = 0
    max_concurrent_oob = 0
    slow_entered = Queue.new
    slow_release = Queue.new

    app = lambda do |env|
      if env["PATH_INFO"] == "/slow"
        slow_entered << true
        slow_release.pop
      end
      [200, { "content-type" => "text/plain" }, ["done"]]
    end

    oob = lambda do |_worker_id|
      mu.synchronize do
        active_oob += 1
        max_concurrent_oob = active_oob if active_oob > max_concurrent_oob
        oob_count += 1
      end
      sleep 0.03
    ensure
      mu.synchronize { active_oob -= 1 }
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 4,
      mode: :threaded,
      out_of_band: oob
    ).start

    t1 = Thread.new { Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/slow")) }
    t2 = Thread.new { Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/slow")) }
    2.times { slow_entered.pop }

    # While /slow requests remain in flight, even completed /fast requests must not run OOB
    assert_equal "done", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/fast"))
    sleep 0.12
    assert_equal 0, mu.synchronize { oob_count }, "OOB must not run while other requests are in flight"

    2.times { slow_release << true }
    assert_equal "done", t1.value
    assert_equal "done", t2.value

    assert wait_until { mu.synchronize { oob_count >= 1 } }
    assert_equal 1, max_concurrent_oob

    # Burst of concurrent fast requests must still never overlap OOB execution
    before_burst = mu.synchronize { oob_count }
    burst = Array.new(12) { Thread.new { Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/fast")) } }
    burst.each(&:join)
    assert wait_until { mu.synchronize { oob_count > before_burst } }
    assert_equal 1, max_concurrent_oob
  ensure
    2.times { slow_release << true } rescue nil
    server&.stop
  end

  [true, false].each do |use_sched|
    define_method("test_out_of_band_works_in_ractor_mode_scheduler_#{use_sched}") do
      oob_port = Ractor::Port.new
      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ractor ok"]] }
      oob = Ractor.shareable_proc { |wid| oob_port << wid }

      server = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :ractor,
        fiber_scheduler: use_sched,
        out_of_band: oob
      ).start

      assert_equal "ractor ok", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))
      wid = oob_port.receive
      assert_includes [0, 1], wid
    ensure
      server&.stop
      oob_port&.close rescue nil
    end
  end

  def test_out_of_band_configuration_chaining_and_exception_isolation
    seen = []
    mu = Mutex.new

    cfg = Ferrox::Configuration.new do
      out_of_band { raise "boom in first oob" }
      out_of_band { |wid| mu.synchronize { seen << wid } }
    end
    assert_equal 2, cfg.to_h[:out_of_band].size

    app = ->(_env) { [200, { "content-type" => "text/plain" }, ["isolated ok"]] }
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: :threaded,
      **cfg.to_h
    ).start

    old_stderr = $stderr
    $stderr = StringIO.new
    assert_equal "isolated ok", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))
    assert wait_until { mu.synchronize { seen.size == 1 } }
    assert_equal [0], mu.synchronize { seen.dup }
    assert_includes $stderr.string, "out_of_band hook failed"
    assert_equal "isolated ok", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))
  ensure
    $stderr = old_stderr if old_stderr
    server&.stop
  end
end
