# frozen_string_literal: true

require "shellwords"

module Ferrox
  # Supervises external sidecar commands (`Process.spawn`) and forked Ruby workers (`Process.fork`).
  class SidecarSupervisor
    class CrashBackoff
      RAPID_WINDOW = 1.0
      BASE_DELAY = 0.1
      MAX_DELAY = 5.0

      def initialize
        @booted_at = nil
        @count = 0
      end

      def record_boot
        @booted_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def next_delay
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if @booted_at && (now - @booted_at) < RAPID_WINDOW
          delay = [BASE_DELAY * (2**@count), MAX_DELAY].min
          @count += 1
          delay
        else
          @count = 0
          0.0
        end
      end
    end

    def initialize(external_reaper: false, child_cleanup: nil)
      @external_reaper = external_reaper
      @child_cleanup = child_cleanup
      @mutex = Mutex.new
      @cv = ConditionVariable.new
      @entries = []
      @stopping = false
      @monitor_thread = nil
    end

    def add_and_start(spec)
      name = spec.fetch(:name).to_sym
      command = spec[:command]
      block = spec[:block]
      if (command.nil? || (command.respond_to?(:empty?) && command.empty?)) && !block.respond_to?(:call)
        raise ArgumentError, "supervise #{name.inspect} requires either :command or a block"
      end

      entry = {
        name: name,
        command: command,
        env: normalize_env(spec[:env]),
        chdir: spec[:chdir]&.to_s,
        block: block,
        respawn: spec.key?(:respawn) ? !!spec[:respawn] : true,
        max_restarts: spec[:max_restarts]&.then { |v| Integer(v) },
        grace_timeout: Float(spec[:grace_timeout] || 10.0),
        pid: nil,
        restarts: 0,
        state: :starting,
        last_exit_status: nil,
        respawn_at: nil,
        backoff: CrashBackoff.new
      }

      pid = spawn_entry(entry)
      @mutex.synchronize do
        entry[:pid] = pid
        entry[:state] = :running
        entry[:backoff].record_boot
        @entries << entry
        start_monitor_locked
      end
      entry
    end

    def handle_reaped_pid(pid, status)
      return false unless pid

      handled = false
      @mutex.synchronize do
        entry = @entries.find { |e| e[:pid] == pid }
        if entry
          mark_exited_locked(entry, status)
          @cv.broadcast
          handled = true
        end
      end
      handled
    end

    def stop_all(force: false)
      monitor = nil
      @mutex.synchronize do
        @stopping = true
        monitor = @monitor_thread
        @monitor_thread = nil
        @cv.broadcast
      end
      monitor&.join

      pids_with_grace = @mutex.synchronize do
        @entries.filter_map do |e|
          next unless e[:pid]

          [e, e[:pid], e[:grace_timeout]]
        end
      end

      return if pids_with_grace.empty?

      max_grace = pids_with_grace.map { |(_, _, g)| g }.max || 10.0
      unless force
        pids_with_grace.each do |(_, pid, _)|
          Process.kill("TERM", pid)
        rescue Errno::ESRCH, Errno::ECHILD
          nil
        end

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + max_grace
        remaining = pids_with_grace.dup
        until remaining.empty? || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
          remaining.reject! do |(entry, pid, _)|
            reaped = begin
              Process.waitpid(pid, Process::WNOHANG)
            rescue Errno::ECHILD
              pid
            end
            if reaped
              @mutex.synchronize do
                entry[:pid] = nil
                entry[:state] = :stopped
              end
              true
            else
              false
            end
          end
          sleep 0.02 unless remaining.empty?
        end
      else
        remaining = pids_with_grace
      end

      remaining.each do |(entry, pid, _)|
        begin
          Process.kill("KILL", pid)
        rescue Errno::ESRCH, Errno::ECHILD
          nil
        end
        begin
          Process.waitpid(pid)
        rescue Errno::ECHILD, Errno::EINTR
          nil
        end
        @mutex.synchronize do
          entry[:pid] = nil
          entry[:state] = :stopped
        end
      end
    end

    def status
      @mutex.synchronize do
        @entries.map do |e|
          pid = e[:pid]
          {
            name: e[:name],
            pid: pid,
            alive: !pid.nil? && process_alive?(pid),
            restarts: e[:restarts],
            state: e[:state]
          }
        end
      end
    end

    def empty?
      @mutex.synchronize { @entries.empty? }
    end

    private

    def normalize_env(env)
      return {} unless env

      env.each_with_object({}) do |(k, v), out|
        out[k.to_s] = v.nil? ? nil : v.to_s
      end
    end

    def spawn_entry(entry)
      if entry[:command]
        cmd_ary = case entry[:command]
        when String
          Shellwords.split(entry[:command])
        when Array
          entry[:command].map(&:to_s)
        else
          raise ArgumentError, "invalid sidecar command: #{entry[:command].inspect}"
        end
        raise ArgumentError, "sidecar command cannot be empty" if cmd_ary.empty?

        spawn_opts = { close_others: true }
        spawn_opts[:chdir] = entry[:chdir] if entry[:chdir] && !entry[:chdir].empty?
        Process.spawn(entry[:env], *cmd_ary, **spawn_opts)
      else
        Process.fork do
          @child_cleanup&.call
          %w[INT TERM QUIT HUP USR1 USR2 TTIN TTOU URG].each do |sig|
            Signal.trap(sig, "DEFAULT") if Signal.list.key?(sig)
          end
          Dir.chdir(entry[:chdir]) if entry[:chdir] && !entry[:chdir].empty?
          entry[:env].each { |k, v| v.nil? ? ENV.delete(k) : (ENV[k] = v) }
          entry[:block].call
          exit!(0)
        rescue Exception => e # rubocop:disable Lint/RescueException
          warn("[ferrox] sidecar #{entry[:name]} error: #{e.class}: #{e.message}")
          exit!(1)
        end
      end
    end

    def mark_exited_locked(entry, status)
      entry[:pid] = nil
      entry[:last_exit_status] = status
      return entry[:state] = :stopped if @stopping

      within_limit = entry[:max_restarts].nil? || entry[:restarts] < entry[:max_restarts]
      if entry[:respawn] && within_limit
        entry[:restarts] += 1
        delay = entry[:backoff].next_delay
        entry[:respawn_at] = Process.clock_gettime(Process::CLOCK_MONOTONIC) + delay
        entry[:state] = :restarting
      else
        entry[:respawn_at] = nil
        entry[:state] = (status&.success? ? :stopped : :failed)
      end
    end

    def start_monitor_locked
      return if @monitor_thread&.alive?

      @monitor_thread = Thread.new { monitor_loop }
    end

    def monitor_loop
      loop do
        due_entries = []
        @mutex.synchronize do
          break if @stopping

          unless @external_reaper
            @entries.each do |entry|
              pid = entry[:pid]
              next unless pid

              reaped_pid, status = begin
                Process.waitpid2(pid, Process::WNOHANG)
              rescue Errno::ECHILD
                [pid, nil]
              end
              mark_exited_locked(entry, status) if reaped_pid
            end
          end

          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          next_wait = 0.05
          @entries.each do |entry|
            next unless entry[:state] == :restarting && entry[:respawn_at]

            if entry[:respawn_at] <= now
              entry[:state] = :starting
              entry[:respawn_at] = nil
              due_entries << entry
            else
              rem = entry[:respawn_at] - now
              next_wait = rem if rem < next_wait
            end
          end

          @cv.wait(@mutex, next_wait) if due_entries.empty? && !@stopping
        end

        break if @mutex.synchronize { @stopping }

        due_entries.each do |entry|
          break if @mutex.synchronize { @stopping }

          begin
            new_pid = spawn_entry(entry)
            kill_after = false
            @mutex.synchronize do
              if @stopping
                kill_after = true
              else
                entry[:pid] = new_pid
                entry[:state] = :running
                entry[:backoff].record_boot
              end
            end
            if kill_after
              Process.kill("TERM", new_pid) rescue nil
              Process.waitpid(new_pid) rescue nil
            end
          rescue StandardError => e
            warn("[ferrox] failed to respawn sidecar #{entry[:name]}: #{e.class}: #{e.message}")
            @mutex.synchronize { entry[:state] = :failed }
          end
        end
      end
    end

    def process_alive?(pid)
      Process.kill(0, pid)
      true
    rescue Errno::ESRCH
      false
    rescue Errno::EPERM
      true
    end
  end

  # Lightweight Puma-compatible plugin registry, event adapter, and master launcher.
  module Plugin
    class UnknownPluginError < ArgumentError; end

    @registry = {}
    @registry_mutex = Mutex.new
    @loading_name = nil

    class Base
      attr_reader :name, :options

      def initialize(name: nil, options: {})
        @name = name
        @options = options || {}
        @launcher = nil
      end

      def attach_launcher(launcher)
        @launcher = launcher
      end

      def config(_dsl); end

      def start(_launcher); end

      def stop; end

      def in_background(&block)
        raise "plugin#in_background called before plugin#start" unless @launcher

        @launcher.in_background(&block)
      end
    end

    class Events
      def initialize
        @booted = []
        @stopped = []
        @restart = []
        @before_shutdown = []
      end

      def on_booted(&block)
        @booted << block if block
      end

      def on_stopped(&block)
        @stopped << block if block
      end

      def on_restart(&block)
        @restart << block if block
      end

      def before_shutdown(&block)
        @before_shutdown << block if block
      end

      def fire_booted(*args)
        invoke(@booted, *args)
      end

      def fire_stopped(*args)
        invoke(@stopped, *args)
      end

      def fire_restart(*args)
        invoke(@restart, *args)
      end

      def fire_before_shutdown(*args)
        invoke(@before_shutdown, *args)
      end

      private

      def invoke(hooks, *args)
        hooks.each do |cb|
          cb.arity.zero? ? cb.call : cb.call(*args)
        rescue StandardError => e
          warn("[ferrox] plugin event hook error: #{e.class}: #{e.message}")
        end
      end
    end

    class Launcher
      attr_reader :server, :events

      def initialize(server, sidecar_supervisor)
        @server = server
        @sidecar_supervisor = sidecar_supervisor
        @events = Events.new
        @bg_threads = []
        @bg_mutex = Mutex.new
      end

      def stopping?
        @server.instance_variable_get(:@stopping)
      end

      def log_writer
        self
      end

      def log(msg)
        $stderr.puts("[ferrox] #{msg}")
      end

      def error(msg)
        warn("[ferrox] #{msg}")
      end

      def on_booted(&block) = @events.on_booted(&block)
      def on_stopped(&block) = @events.on_stopped(&block)
      def before_shutdown(&block) = @events.before_shutdown(&block)
      def on_restart(&block) = @events.on_restart(&block)

      def in_background(&block)
        return nil unless block

        t = Thread.new do
          block.call
        rescue StandardError => e
          warn("[ferrox] plugin background thread error: #{e.class}: #{e.message}")
        end
        @bg_mutex.synchronize { @bg_threads << t }
        t
      end

      def supervise(name, command: nil, env: {}, chdir: nil, respawn: true, max_restarts: nil, grace_timeout: 10.0, &block)
        @sidecar_supervisor.add_and_start(
          name: name,
          command: command,
          env: env,
          chdir: chdir,
          respawn: respawn,
          max_restarts: max_restarts,
          grace_timeout: grace_timeout,
          block: block
        )
      end

      def stop = @server.stop
      def halt = @server.halt
      def phased_restart = @server.phased_restart
      def refork = @server.refork
      def reopen_logs = @server.reopen_logs
      def stats = @server.stats

      def fire_booted! = @events.fire_booted(self)
      def fire_before_shutdown! = @events.fire_before_shutdown(self)
      def fire_stopped! = @events.fire_stopped(self)
      def fire_restart! = @events.fire_restart(self)

      def stop_background_threads!(force: false)
        threads = @bg_mutex.synchronize do
          list = @bg_threads.dup
          @bg_threads.clear
          list
        end
        threads.each do |t|
          if force
            unless t.join(0.05)
              t.kill rescue nil
              t.join(0.05)
            end
          else
            unless t.join(2.0)
              t.kill rescue nil
              t.join(0.05)
            end
          end
        end
      end
    end

    def self.create(name = nil, &block)
      klass = Class.new(Base)
      klass.class_eval(&block) if block
      target = name || @loading_name
      register(target, klass) if target
      klass
    end

    def self.register(name, klass)
      raise ArgumentError, "plugin name cannot be empty" if name.nil? || name.to_s.strip.empty?
      raise ArgumentError, "plugin class must respond to #new" unless klass.respond_to?(:new)

      sym = name.to_s.strip.downcase.to_sym
      @registry_mutex.synchronize { @registry[sym] = klass }
      klass
    end

    def self.registered?(name)
      sym = name.to_s.strip.downcase.to_sym
      @registry_mutex.synchronize { @registry.key?(sym) }
    end

    def self.unregister(name)
      sym = name.to_s.strip.downcase.to_sym
      @registry_mutex.synchronize { @registry.delete(sym) }
    end

    def self.find(name)
      raise UnknownPluginError, "plugin name cannot be empty" if name.nil? || name.to_s.strip.empty?

      sym = name.to_s.strip.downcase.to_sym
      found = @registry_mutex.synchronize { @registry[sym] }
      return found if found

      prev_loading = @loading_name
      @loading_name = sym
      begin
        begin
          require "ferrox/plugin/#{sym}"
        rescue LoadError
          nil
        end
      ensure
        @loading_name = prev_loading
      end

      found = @registry_mutex.synchronize { @registry[sym] }
      raise UnknownPluginError, "Unknown plugin: #{name.inspect}" unless found

      found
    end
  end
end
