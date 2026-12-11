# frozen_string_literal: true

require "minitest/autorun"
require "net/http"
require "socket"
require "ferrox"

class ConcurrencyShutdownTest < Minitest::Test
  module Work
    def self.fib(n) = n < 2 ? n : fib(n - 1) + fib(n - 2)
  end

  def build_isolation_app
    Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/boom"
        raise RuntimeError, "intentional worker error"
      when "/ok"
        [200, { "content-type" => "text/plain" }, ["alive"]]
      else
        [404, { "content-type" => "text/plain" }, ["missing"]]
      end
    end
  end

  def assert_exception_isolation(mode:, fiber_scheduler:)
    app = build_isolation_app
    # Single worker proves the exact same worker survives the exception and serves subsequent requests
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 1,
      mode: mode,
      fiber_scheduler: fiber_scheduler
    )
    server.start

    Net::HTTP.start("127.0.0.1", server.port) do |http|
      res_ok1 = http.get("/ok")
      assert_equal "200", res_ok1.code
      assert_equal "alive", res_ok1.body

      res_err1 = http.get("/boom")
      assert_equal "500", res_err1.code
      assert_equal "Internal Server Error\n", res_err1.body

      res_ok2 = http.get("/ok")
      assert_equal "200", res_ok2.code
      assert_equal "alive", res_ok2.body

      res_err2 = http.get("/boom")
      assert_equal "500", res_err2.code

      res_ok3 = http.get("/ok")
      assert_equal "200", res_ok3.code
      assert_equal "alive", res_ok3.body
    end
  ensure
    server&.stop
  end

  def test_exception_isolation_ractor_fiber_true
    assert_exception_isolation(mode: :ractor, fiber_scheduler: true)
  end

  def test_exception_isolation_ractor_fiber_false
    assert_exception_isolation(mode: :ractor, fiber_scheduler: false)
  end

  def test_exception_isolation_threaded
    assert_exception_isolation(mode: :threaded, fiber_scheduler: true)
  end

  # --- Fiber Scheduler Unit Tests ---

  def test_scheduler_kernel_sleep_zero_and_min_deadline_ordering
    order = []
    ready_timeout_observed = nil
    min_deadline_observed = nil

    t = Thread.new do
      sched = Ferrox::Scheduler.new
      assert_equal 50_000, sched.next_timeout_us(50_000)
      refute sched.has_pending?

      Fiber.set_scheduler(sched)
      begin
        # 1) kernel_sleep(0) yields via @ready queue and resumes in order
        f1 = Fiber.new(blocking: false) do
          order << :f1_before
          sleep(0)
          order << :f1_after
        end
        f2 = Fiber.new(blocking: false) do
          order << :f2_before
          sleep(0)
          order << :f2_after
        end
        f1.resume
        f2.resume
        assert f1.alive? && f2.alive?
        assert sched.has_pending?
        ready_timeout_observed = sched.next_timeout_us(50_000)
        sched.resume_due_work!
        assert_equal %i[f1_before f2_before f1_after f2_after], order

        # 2) kernel_sleep(duration) tracks min_deadline regardless of insertion order
        order.clear
        Fiber.new(blocking: false) do
          sleep(0.09)
          order << :slow_90ms
        end.resume
        Fiber.new(blocking: false) do
          sleep(0.015)
          order << :fast_15ms
        end.resume
        Fiber.new(blocking: false) do
          sleep(0.045)
          order << :mid_45ms
        end.resume

        min_deadline_observed = sched.next_timeout_us(50_000)
        sched.close
      ensure
        Fiber.set_scheduler(nil)
      end
    end
    t.join

    assert_equal 0, ready_timeout_observed
    assert_operator min_deadline_observed, :>, 0
    assert_operator min_deadline_observed, :<=, 20_000, "Expected min_deadline <= 20ms, got #{min_deadline_observed}us"
    assert_equal %i[fast_15ms mid_45ms slow_90ms], order
  end

  def test_scheduler_io_wait_non_blocking_pipe_unit
    r1, w1 = IO.pipe
    r2, w2 = IO.pipe
    r1.sync = true
    r2.sync = true
    results = []

    t = Thread.new do
      sched = Ferrox::Scheduler.new
      Fiber.set_scheduler(sched)
      begin
        Fiber.new(blocking: false) do
          r1.wait_readable
          results << [:f1, r1.read_nonblock(4)]
        end.resume
        Fiber.new(blocking: false) do
          r2.wait_readable
          results << [:f2, r2.read_nonblock(4)]
        end.resume

        # Write to pipe 2 first so fiber 2 completes before fiber 1
        writer = Thread.new do
          sleep 0.015
          w2.write("two!")
          w2.close
          sleep 0.015
          w1.write("one!")
          w1.close
        end

        sched.close
        writer.join
      ensure
        Fiber.set_scheduler(nil)
      end
    end
    t.join

    assert_equal [[:f2, "two!"], [:f1, "one!"]], results
  ensure
    [r1, w1, r2, w2].each { |io| io&.close unless io&.closed? }
  end

  def test_scheduler_block_unblock_across_threads_with_queue_and_mutex
    wake_calls = 0
    mock_worker = Object.new
    mock_worker.define_singleton_method(:wake) { wake_calls += 1 }

    q = Thread::Queue.new
    mutex = Mutex.new
    popped = nil
    mutex_acquired = false
    timed_out_pop = :unset

    t = Thread.new do
      sched = Ferrox::Scheduler.new(mock_worker)
      Fiber.set_scheduler(sched)
      begin
        # Fiber parked on Queue#pop -> block/unblock across threads
        Fiber.new(blocking: false) do
          popped = q.pop
        end.resume

        # Helper thread owns mutex, parks a Fiber trying to lock it, then unlocks it
        locked_q = Thread::Queue.new
        mutex_holder = Thread.new do
          mutex.lock
          locked_q.push(true)
          sleep 0.03
          mutex.unlock
        end
        locked_q.pop

        Fiber.new(blocking: false) do
          mutex.synchronize do
            mutex_acquired = true
          end
        end.resume

        # Fiber parked with timeout on Queue#pop(timeout: 0.015)
        Fiber.new(blocking: false) do
          timed_out_pop = q.pop(timeout: 0.015)
        end.resume

        unblocker = Thread.new do
          sleep 0.03
          q.push(:from_thread)
        end

        sched.close
        mutex_holder.join
        unblocker.join
      ensure
        Fiber.set_scheduler(nil)
      end
    end
    t.join

    assert_equal :from_thread, popped
    assert mutex_acquired
    assert_nil timed_out_pop
    assert_operator wake_calls, :>=, 1
  end

  # --- Fiber Scheduler Integration Tests inside 1-Worker Server ---

  def test_server_single_worker_concurrent_io_pipe_and_queue_fibers
    app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/pipe_io"
        r, w = IO.pipe
        Thread.new(w) do |writer|
          sleep 0.04
          writer.write("pipe-ok")
          writer.close
        end
        r.wait_readable
        data = r.read_nonblock(7)
        r.close
        [200, { "content-type" => "text/plain" }, [data]]
      when "/queue_unblock"
        q = Thread::Queue.new
        Thread.new(q) do |queue|
          sleep 0.04
          queue.push("queue-ok")
        end
        val = q.pop
        [200, { "content-type" => "text/plain" }, [val]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end

    server = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 1, mode: :ractor, fiber_scheduler: true)
    server.start

    # 6 concurrent /pipe_io on 1 worker: sequential would take >= 240ms; Fiber io_wait runs them concurrently
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    pipe_threads = 6.times.map do
      Thread.new do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/pipe_io"))
        assert_equal "200", res.code
        assert_equal "pipe-ok", res.body
      end
    end
    pipe_threads.each(&:join)
    pipe_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_operator pipe_elapsed, :<, 0.20, "Expected concurrent pipe io_wait < 200ms, took #{(pipe_elapsed * 1000).round(1)}ms"

    # 6 concurrent /queue_unblock on 1 worker: sequential would take >= 240ms; block/unblock runs concurrently
    t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    q_threads = 6.times.map do
      Thread.new do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/queue_unblock"))
        assert_equal "200", res.code
        assert_equal "queue-ok", res.body
      end
    end
    q_threads.each(&:join)
    q_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t1
    assert_operator q_elapsed, :<, 0.20, "Expected concurrent queue unblock < 200ms, took #{(q_elapsed * 1000).round(1)}ms"
  ensure
    server&.stop
  end

  # --- Mixed Concurrent Workload Across :ractor and :threaded ---

  def run_mixed_workload(mode:)
    large_size = 512 * 1024
    app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/io"
        sleep 0.03
        [200, { "content-type" => "text/plain" }, ["io-ok"]]
      when "/cpu"
        [200, { "content-type" => "text/plain" }, [Work.fib(18).to_s]]
      when "/large"
        [200, { "content-type" => "application/octet-stream" }, ["M" * 524_288]]
      when "/err"
        raise RuntimeError, "mixed workload error"
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end

    server = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 4, mode: mode)
    server.start

    threads = 16.times.map do |i|
      Thread.new do
        Net::HTTP.start("127.0.0.1", server.port) do |http|
          4.times do |j|
            case (i + j) % 4
            when 0
              r = http.get("/io")
              assert_equal "200", r.code
              assert_equal "io-ok", r.body
            when 1
              r = http.get("/cpu")
              assert_equal "200", r.code
              assert_equal "2584", r.body
            when 2
              r = http.get("/large")
              assert_equal "200", r.code
              assert_equal large_size, r.body.bytesize
            when 3
              r = http.get("/err")
              assert_equal "500", r.code
            end
          end
        end
      end
    end
    threads.each(&:join)
  ensure
    server&.stop
  end

  def test_mixed_concurrent_workload_ractor
    run_mixed_workload(mode: :ractor)
  end

  def test_mixed_concurrent_workload_threaded
    run_mixed_workload(mode: :threaded)
  end

  # --- Graceful Shutdown Tests ---

  def assert_graceful_shutdown(mode:, fiber_scheduler:)
    state_cache = Ferrox::Cache.new(max_entries: 16)
    app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/fast"
        [200, { "content-type" => "text/plain" }, ["fast-ok"]]
      when "/slow"
        state_cache.write("in_flight", "1")
        sleep 0.12
        [200, { "content-type" => "text/plain" }, ["slow-complete"]]
      else
        [404, { "content-type" => "text/plain" }, ["not-found"]]
      end
    end

    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: 2,
      mode: mode,
      fiber_scheduler: fiber_scheduler
    )
    server.start
    port = server.port

    # 1) Open an idle keep-alive socket and verify it works first
    idle_sock = TCPSocket.new("127.0.0.1", port)
    idle_sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    idle_sock.write("GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    idle_sock.flush
    assert idle_sock.wait_readable(2.0)
    first_resp = idle_sock.readpartial(4096)
    assert_includes first_resp, "fast-ok"

    # 2) Start an in-flight slow request
    slow_result = nil
    slow_thread = Thread.new do
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/slow"))
      slow_result = [res.code, res.body]
    end

    # Wait deterministically until the slow request is actively executing inside Ruby
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
    until state_cache.read("in_flight") == "1"
      flunk("Slow request did not reach Ruby handler in time") if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.005
    end

    # 3) Stop server while slow request is in flight and idle_sock is open
    t_stop = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    server.stop
    stop_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_stop

    assert_operator stop_elapsed, :<, 3.0, "Graceful stop exceeded 3s: #{stop_elapsed}s"
    slow_thread.join(3.0)
    assert_equal ["200", "slow-complete"], slow_result

    # 4) Verify idle keep-alive socket was terminated cleanly
    assert idle_sock.wait_readable(2.0), "Expected idle keep-alive socket to close on shutdown"
    begin
      assert_nil idle_sock.read(1), "Expected EOF on idle keep-alive socket after stop"
    rescue Errno::ECONNRESET
      assert true
    end
  ensure
    idle_sock&.close unless idle_sock&.closed?
    server&.stop
    state_cache&.destroy
  end

  def test_graceful_shutdown_ractor_fiber_true
    assert_graceful_shutdown(mode: :ractor, fiber_scheduler: true)
  end

  def test_graceful_shutdown_ractor_fiber_false
    assert_graceful_shutdown(mode: :ractor, fiber_scheduler: false)
  end

  def test_graceful_shutdown_threaded
    assert_graceful_shutdown(mode: :threaded, fiber_scheduler: true)
  end

  # --- Ferrox::Cache & Ferrox::CacheStore Comprehensive Tests ---

  def test_cache_unknown_and_destroyed_id_behavior
    # Unknown native cache ID
    unknown_id = 999_999_999
    assert_nil Ferrox::Native.cache_read(unknown_id, "k")
    assert_equal false, Ferrox::Native.cache_write(unknown_id, "k", "v", nil)
    assert_equal false, Ferrox::Native.cache_delete(unknown_id, "k")
    assert_equal false, Ferrox::Native.cache_exist?(unknown_id, "k")
    assert_equal 0, Ferrox::Native.cache_size(unknown_id)
    assert_equal false, Ferrox::Native.cache_clear(unknown_id)
    assert_equal false, Ferrox::Native.cache_destroy(unknown_id)

    # Destroyed Ferrox::Cache instance
    cache = Ferrox::Cache.new(max_entries: 16)
    assert cache.write("alpha", "123")
    assert_equal "123", cache.read("alpha")
    assert_equal 1, cache.size

    assert_equal true, cache.destroy
    assert_equal false, cache.destroy

    assert_nil cache.read("alpha")
    assert_equal false, cache.write("beta", "456")
    assert_equal false, cache.delete("alpha")
    assert_equal false, cache.exist?("alpha")
    assert_equal 0, cache.size
    assert_equal false, cache.clear
  end

  def test_cache_crud_ttl_fetch_and_max_entries_eviction
    cache = Ferrox::Cache.new(max_entries: 32)
    assert Ractor.shareable?(cache)

    # exist?, write, read, delete, clear, size
    refute cache.exist?("missing")
    assert_equal false, cache.delete("missing")
    assert_equal 0, cache.size

    assert cache.write("k1", "v1")
    assert cache.exist?("k1")
    assert_equal "v1", cache.read("k1")
    assert_equal 1, cache.size

    # Overwriting existing key does not increment size
    assert cache.write("k1", "v1-updated")
    assert_equal "v1-updated", cache.read("k1")
    assert_equal 1, cache.size

    assert_equal true, cache.delete("k1")
    refute cache.exist?("k1")
    assert_nil cache.read("k1")
    assert_equal 0, cache.size

    # fetch: computes on miss, skips block on hit, skips storing nil
    calls = 0
    v = cache.fetch("computed") do
      calls += 1
      "res"
    end
    assert_equal "res", v
    assert_equal 1, calls

    v2 = cache.fetch("computed") do
      calls += 1
      "should-not-run"
    end
    assert_equal "res", v2
    assert_equal 1, calls

    nil_res = cache.fetch("nil-key") { nil }
    assert_nil nil_res
    refute cache.exist?("nil-key")

    # TTL expiration updates read, exist?, and size
    cache.clear
    assert_equal 0, cache.size
    cache.write("ttl-key", "ephemeral", expires_in: 0.03)
    assert cache.exist?("ttl-key")
    assert_equal "ephemeral", cache.read("ttl-key")
    assert_equal 1, cache.size

    sleep 0.05
    refute cache.exist?("ttl-key")
    assert_nil cache.read("ttl-key")
    assert_equal 0, cache.size

    # max_entries eviction: expired entries purged first, then shard entries evicted
    cache.clear
    32.times { |i| cache.write("exp:#{i}", "old", expires_in: 0.02) }
    sleep 0.04
    100.times { |i| cache.write("live:#{i}", "val:#{i}") }
    # Each shard evicts on insert once global count >= max_entries (32 shards -> max <= max_entries + 31)
    assert_operator cache.size, :<=, 63
    assert_operator cache.size, :>, 0

    cache.clear
    assert_equal 0, cache.size
  ensure
    cache&.destroy
  end

  def test_cache_store_serialization_raw_fetch_ttl_versioning_and_ractor
    assert_equal true, Ferrox::CacheStore.supports_cache_versioning?

    store = Ferrox::CacheStore.new(max_entries: 64)
    assert Ractor.shareable?(store)

    # Complex Ruby object serialization via Marshal
    complex = { user: :alice, roles: %w[admin dev], meta: { active: true, score: 42.5 } }
    assert store.write(:complex, complex)
    assert_equal complex, store.read(:complex)
    assert store.exist?(:complex)
    assert_equal 1, store.size

    # raw: true bypasses Marshal
    assert store.write("raw:num", 12_345, raw: true)
    assert_equal "12345", store.read("raw:num", raw: true)

    # fetch with force: true, missing block, nil return
    assert_nil store.fetch("no-block-miss")
    assert_nil store.fetch("nil-block") { nil }
    refute store.exist?("nil-block")

    assert_equal "first", store.fetch("forced") { "first" }
    assert_equal "first", store.fetch("forced") { "ignored" }
    assert_equal "second", store.fetch("forced", force: true) { "second" }
    assert_equal "second", store.read("forced")

    # ActiveSupport-like versioned cache entries
    assert store.write("record/1", { name: "v1-data" }, version: 1)
    assert_equal({ name: "v1-data" }, store.read("record/1", version: 1))
    assert_equal({ name: "v1-data" }, store.read("record/1"))
    assert_nil store.read("record/1", version: 2)
    assert store.exist?("record/1", version: 1)
    refute store.exist?("record/1", version: 2)

    fetched_v2 = store.fetch("record/1", version: 2) { { name: "v2-data" } }
    assert_equal({ name: "v2-data" }, fetched_v2)
    assert_equal({ name: "v2-data" }, store.read("record/1", version: 2))
    assert_nil store.read("record/1", version: 1)

    # TTL expiration on CacheStore
    store.write("temp", [1, 2, 3], expires_in: 0.03)
    assert_equal [1, 2, 3], store.read("temp")
    sleep 0.05
    assert_nil store.read("temp")
    refute store.exist?("temp")

    # delete, clear, mute, silence!, logger
    assert store.delete("forced")
    refute store.exist?("forced")
    assert_equal "muted-ok", store.mute { "muted-ok" }
    assert_same store, store.silence!
    assert_nil store.logger

    # Multi-Ractor concurrency on CacheStore
    ractors = 4.times.map do |idx|
      Ractor.new(store, idx) do |s, i|
        s.write("ractor:#{i}", { worker: i, items: [1, 2, i] }, version: i + 1)
        [
          s.read("ractor:#{i}", version: i + 1),
          s.read(:complex)
        ]
      end
    end
    ractors.each_with_index do |r, idx|
      own, shared = r.value
      assert_equal({ worker: idx, items: [1, 2, idx] }, own)
      assert_equal complex, shared
    end

    store.clear
    assert_equal 0, store.size
  end
end
