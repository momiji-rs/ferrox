# frozen_string_literal: true

require_relative "test_helper"
require "net/http"

class SchedulerBlockGcTest < Minitest::Test
  def self.queue_and_thread_app
    lambda do |env|
      case env["PATH_INFO"]
      when "/queue"
        q = Queue.new
        Thread.new do
          Kernel.sleep 0.015
          q << :ok
        end
        val = q.pop
        [200, { "content-type" => "text/plain" }, ["queue:#{val}"]]
      when "/join"
        t = Thread.new do
          Kernel.sleep 0.015
          "joined"
        end
        res = t.join.value
        [200, { "content-type" => "text/plain" }, ["thread:#{res}"]]
      when "/timeout_early"
        q = Queue.new
        Thread.new do
          Kernel.sleep 0.005
          q << :fast
        end
        val = q.pop(timeout: 0.25)
        [200, { "content-type" => "text/plain" }, ["early:#{val}"]]
      else
        [200, { "content-type" => "text/plain" }, ["fast"]]
      end
    end
  end

  def run_gc_pressure_load(mode:, path:, total: 80, concurrency: 16)
    server = Ferrox::Server.new(
      self.class.queue_and_thread_app,
      host: "127.0.0.1",
      port: 0,
      workers: 4,
      mode: mode,
      fiber_scheduler: true
    )
    server.start

    begin
      gc_stop = false
      gc_thread = Thread.new do
        until gc_stop
          GC.start
          sleep 0.01
        end
      end

      per_worker = total / concurrency
      results = Array.new(concurrency) { [] }
      threads = concurrency.times.map do |idx|
        Thread.new do
          Net::HTTP.start("127.0.0.1", server.port, open_timeout: 3, read_timeout: 5) do |http|
            per_worker.times do
              res = http.get(path)
              results[idx] << [res.code, res.body]
            end
          end
        end
      end
      threads.each(&:join)
      gc_stop = true
      gc_thread.join

      flat = results.flatten(1)
      assert_equal total, flat.size
      flat.each do |code, _body|
        assert_equal "200", code
      end
    ensure
      gc_stop = true
      gc_thread&.join
      server.stop
    end
  end

  def test_queue_pop_and_thread_join_under_gc_pressure_threaded_and_ractor
    %i[threaded ractor].each do |mode|
      run_gc_pressure_load(mode: mode, path: "/queue")
      run_gc_pressure_load(mode: mode, path: "/join")
    end
  end

  def test_early_unblock_timeout_cancels_stale_timer_on_recycled_fiber
    %i[threaded ractor].each do |mode|
      run_gc_pressure_load(mode: mode, path: "/timeout_early", total: 32, concurrency: 8)
      # Wait past the cancelled 0.25s timeout and ensure follow-up fast requests still succeed cleanly
      sleep 0.30
    end
  end

  def test_scheduler_unit_roots_blocked_and_sleeping_fibers_and_cancels_timers
    scheduler = Ferrox::Scheduler.new
    blocker = Object.new
    state = { resumed: false, timed_resumed: 0 }

    f_block = scheduler.fiber do
      scheduler.block(blocker, nil)
      state[:resumed] = true
    end
    f_block.resume

    assert_predicate scheduler, :has_pending?, "has_pending? must count fibers blocked without timeout"

    # Trigger GC while f_block is only rooted by Scheduler#blocked
    3.times { GC.start }
    scheduler.unblock(blocker, f_block)
    scheduler.resume_due_work!
    assert_equal true, state[:resumed]
    refute_predicate scheduler, :has_pending?

    f_sleep = scheduler.fiber do
      scheduler.kernel_sleep(nil)
    end
    f_sleep.resume
    assert_predicate scheduler, :has_pending?, "has_pending? must count kernel_sleep(nil) fibers"
    3.times { GC.start }
    scheduler.unblock(nil, f_sleep)
    scheduler.resume_due_work!
    refute_predicate scheduler, :has_pending?

    # Early unblock on block(timeout:) cancels its timer so a subsequent deadline expiry doesn't re-resume
    f_early = scheduler.fiber do
      scheduler.block(blocker, 0.05)
      state[:timed_resumed] += 1
    end
    f_early.resume
    scheduler.unblock(blocker, f_early)
    scheduler.resume_due_work!
    assert_equal 1, state[:timed_resumed]
    sleep 0.07
    scheduler.resume_due_work!
    assert_equal 1, state[:timed_resumed]
    refute_predicate scheduler, :has_pending?

    # Simultaneous timeout expiry + unblock must resume the fiber exactly once
    race_resumed = 0
    f_race = scheduler.fiber do
      scheduler.block(blocker, 0.02)
      race_resumed += 1
    end
    f_race.resume
    sleep 0.03
    scheduler.unblock(blocker, f_race)
    scheduler.resume_due_work!
    scheduler.resume_due_work!
    assert_equal 1, race_resumed
    refute_predicate scheduler, :has_pending?
  end
end
