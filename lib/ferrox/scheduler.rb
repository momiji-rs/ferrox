# frozen_string_literal: true

module Ferrox
  class Scheduler
    def initialize(worker = nil)
      @worker = worker
      @mu = Mutex.new
      @timers = []
      @min_deadline = nil
      @ready = []
      @ready_set = {}.compare_by_identity
      @waiting_ios = []
      @blocked = {}.compare_by_identity
      @batch_pending = false
    end

    def fiber(&block)
      Fiber.new(blocking: false, &block)
    end

    def kernel_sleep(duration = nil)
      if duration.nil?
        fiber = Fiber.current
        @mu.synchronize { @blocked[fiber] = true }
        begin
          Fiber.yield
        ensure
          @mu.synchronize { @blocked.delete(fiber) }
        end
        return
      end

      secs = duration.to_f
      if secs <= 0.0
        fiber = Fiber.current
        @mu.synchronize do
          unless @ready_set[fiber]
            @ready_set[fiber] = true
            @ready << fiber
          end
        end
        Fiber.yield
        return
      end

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + secs
      timer_entry = [deadline, Fiber.current, true]
      @mu.synchronize do
        @timers << timer_entry
        @min_deadline = deadline if @min_deadline.nil? || deadline < @min_deadline
      end
      begin
        Fiber.yield
      ensure
        @mu.synchronize { timer_entry[2] = false }
      end
    end

    def io_wait(io, events, timeout)
      deadline = timeout ? Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout.to_f : nil
      @waiting_ios << [io, events, deadline, Fiber.current]
      Fiber.yield
    end

    def block(_blocker, timeout = nil)
      fiber = Fiber.current
      timer_entry = nil
      @mu.synchronize do
        if timeout
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout.to_f
          timer_entry = [deadline, fiber, true]
          @timers << timer_entry
          @min_deadline = deadline if @min_deadline.nil? || deadline < @min_deadline
          @blocked[fiber] = timer_entry
        else
          @blocked[fiber] = true
        end
      end
      begin
        Fiber.yield
      ensure
        @mu.synchronize do
          @blocked.delete(fiber)
          timer_entry[2] = false if timer_entry
        end
      end
    end

    def unblock(_blocker, fiber)
      should_wake = false
      @mu.synchronize do
        entry = @blocked[fiber]
        return unless entry

        entry[2] = false if entry.is_a?(Array)
        unless @ready_set[fiber]
          @ready_set[fiber] = true
          @ready << fiber
        end
        @blocked.delete(fiber)
        should_wake = true
      end
      @worker&.wake if should_wake
    end

    def fiber_interrupt(fiber, exception)
      fiber.raise(exception)
    end

    def has_pending?
      @mu.synchronize do
        @batch_pending || !@timers.empty? || !@ready.empty? || !@waiting_ios.empty? || !@blocked.empty?
      end
    end

    def next_timeout_us(default_us = 50_000)
      min_deadline = @mu.synchronize do
        return 0 unless @ready.empty?
        return 500 unless @waiting_ios.empty?

        @min_deadline
      end
      return default_us unless min_deadline

      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      diff_us = ((min_deadline - now) * 1_000_000.0).ceil
      if diff_us <= 0
        0
      elsif diff_us < default_us
        diff_us
      else
        default_us
      end
    end

    def next_timeout_ms(default_ms = 50)
      (next_timeout_us(default_ms * 1000) / 1000.0).ceil
    end

    def resume_due_work!
      batch = nil
      @mu.synchronize do
        min_dl = @min_deadline
        if min_dl && !@timers.empty?
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if now >= min_dl
            remaining = []
            new_min = nil

            @timers.each do |entry|
              next unless entry[2]

              d = entry[0]
              if d <= now
                entry[2] = false
                fiber = entry[1]
                @blocked.delete(fiber)
                unless @ready_set[fiber]
                  @ready_set[fiber] = true
                  @ready << fiber
                end
              else
                remaining << entry
                new_min = d if new_min.nil? || d < new_min
              end
            end

            @timers = remaining
            @min_deadline = new_min
          end
        end

        unless @ready.empty?
          batch = @ready.dup
          @ready.clear
          @ready_set.clear
        end
      end

      if batch
        len = batch.length
        i = 0
        begin
          while i < len
            @batch_pending = (i + 1) < len
            f = batch[i]
            f.resume if f.alive?
            i += 1
          end
        ensure
          @batch_pending = false
        end
      end

      resume_ready_ios! unless @waiting_ios.empty?
    end

    def close
      while has_pending?
        resume_due_work!
        if has_pending?
          ms = next_timeout_ms(10)
          Kernel.sleep(ms / 1000.0) if ms.positive?
        end
      end
    end

    private

    def resume_ready_ios!
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      reads = []
      writes = []
      @waiting_ios.each do |io, events, _deadline, _f|
        reads << io unless (events & IO::READABLE).zero?
        writes << io unless (events & IO::WRITABLE).zero?
      end

      r_ready, w_ready, = IO.select(reads, writes, nil, 0) unless reads.empty? && writes.empty?
      r_set = r_ready || []
      w_set = w_ready || []

      to_resume = []
      still_waiting = []
      @waiting_ios.each do |entry|
        io, events, deadline, fiber = entry
        ready_events = 0
        ready_events |= IO::READABLE if !(events & IO::READABLE).zero? && r_set.include?(io)
        ready_events |= IO::WRITABLE if !(events & IO::WRITABLE).zero? && w_set.include?(io)

        if ready_events.nonzero?
          to_resume << [fiber, ready_events]
        elsif deadline && deadline <= now
          to_resume << [fiber, 0]
        else
          still_waiting << entry
        end
      end

      @waiting_ios = still_waiting
      len = to_resume.length
      i = 0
      while i < len
        fiber, ev = to_resume[i]
        @batch_pending = (i + 1) < len
        fiber.resume(ev) if fiber.alive?
        i += 1
      end
    ensure
      @batch_pending = false
    end
  end
end
