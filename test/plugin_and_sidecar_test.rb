# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "net/http"
require "rbconfig"
require "tmpdir"

class PluginAndSidecarTest < Minitest::Test
  def wait_until(timeout: 5.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      res = yield
      return res if res
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.02
    end
    false
  end

  def pid_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def test_plugin_registry_autoload_configuration_and_cli
    assert_raises(Ferrox::Plugin::UnknownPluginError) do
      Ferrox::Plugin.find(:nonexistent_plugin_xyz)
    end

    Dir.mktmpdir("ferrox-plugin-path") do |dir|
      plugin_dir = File.join(dir, "ferrox", "plugin")
      FileUtils.mkdir_p(plugin_dir)
      File.write(
        File.join(plugin_dir, "demo_third_party.rb"),
        <<~RUBY
          Ferrox::Plugin.create do
            def config(dsl)
              dsl.workers 3 if options[:override_workers]
            end
          end
        RUBY
      )

      $LOAD_PATH.unshift(dir)
      begin
        cfg = Ferrox::Configuration.new do
          plugin :demo_third_party, override_workers: true
          plugin :tmp_restart, path: File.join(dir, "restart.txt")
          supervise :worker_cmd, command: [RbConfig.ruby, "-e", "sleep 1"], respawn: true
        end
        h = cfg.to_h
        assert_equal 3, h[:workers]
        assert_equal File.join(dir, "restart.txt"), h[:restart_file]
        assert_equal 2, h[:plugins].size
        assert_equal :demo_third_party, h[:plugins][0][:name]
        assert_equal 1, h[:sidecars].size
        assert_equal :worker_cmd, h[:sidecars][0][:name]
      ensure
        $LOAD_PATH.delete(dir)
        Ferrox::Plugin.unregister(:demo_third_party)
        $LOADED_FEATURES.reject! { |p| p.include?("demo_third_party.rb") }
      end
    end

    cli_opts = Ferrox::CLI.parse(%w[--plugin tmp_restart --plugin solid_queue config.ru], {})
    assert_equal [{ name: :tmp_restart, options: {} }, { name: :solid_queue, options: {} }], cli_opts[:plugins]

    srv_direct = Ferrox::Server.new(
      Ractor.shareable_proc { |_e| [200, {}, ["ok"]] },
      plugins: [:tmp_restart]
    )
    assert_equal "tmp/restart.txt", srv_direct.restart_file

    assert_raises(ArgumentError) do
      Ferrox::Configuration.new { supervise :bad_sidecar }
    end
  end

  def test_builtin_tmp_restart_plugin_triggers_single_process_reload
    Dir.mktmpdir("ferrox-tmp-restart-plugin") do |dir|
      ru_path = File.join(dir, "config.ru")
      restart_path = File.join(dir, "tmp", "restart.txt")
      FileUtils.mkdir_p(File.dirname(restart_path))
      File.write(ru_path, "run Ractor.shareable_proc { |_env| [200, { 'content-type' => 'text/plain' }, ['gen-one']] }\n")
      File.write(restart_path, "0\n")

      cfg = Ferrox::Configuration.new do
        host "127.0.0.1"
        port 0
        workers 1
        plugin :tmp_restart, path: restart_path
      end

      server = Ferrox::Server.new(nil, rackup_file: ru_path, **cfg.to_h).start
      assert_equal restart_path, server.restart_file
      assert_equal "gen-one", Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/"))

      # Touching restart file reloads app in single process
      sleep 0.05
      File.write(ru_path, "run Ractor.shareable_proc { |_env| [200, { 'content-type' => 'text/plain' }, ['gen-two']] }\n")
      File.write(restart_path, "1\n")
      future_time = Time.now + 2
      File.utime(future_time, future_time, restart_path)

      ok = wait_until(timeout: 5.0) do
        Net::HTTP.get(URI("http://127.0.0.1:#{server.port}/")) == "gen-two"
      rescue StandardError
        false
      end
      assert ok, "plugin :tmp_restart should reload app when restart file is touched"
    ensure
      server&.stop
    end
  end

  def test_custom_plugin_events_and_in_background_lifecycle
    events_log = []
    mutex = Mutex.new

    Ferrox::Plugin.create(:lifecycle_probe) do
      def config(_dsl)
        options[:log_mutex].synchronize { options[:log] << :config }
      end

      def start(launcher)
        log = options[:log]
        mu = options[:log_mutex]
        mu.synchronize { log << :start }

        launcher.events.on_booted { mu.synchronize { log << :on_booted } }
        launcher.events.on_stopped { mu.synchronize { log << :on_stopped } }

        stop_flag = options[:bg_stopped]
        in_background do
          mu.synchronize { log << :bg_started }
          sleep 0.01 until launcher.stopping?
          stop_flag[0] = true
          mu.synchronize { log << :bg_finished }
        end
      end

      def stop
        options[:log_mutex].synchronize { options[:log] << :stop }
      end
    end

    bg_stopped = [false]
    cfg = Ferrox::Configuration.new do
      host "127.0.0.1"
      port 0
      workers 1
      plugin :lifecycle_probe, log: events_log, log_mutex: mutex, bg_stopped: bg_stopped
    end

    app = Ractor.shareable_proc { |_e| [200, {}, ["ok"]] }
    server = Ferrox::Server.new(app, **cfg.to_h).start
    assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/")).code

    assert wait_until(timeout: 2.0) { mutex.synchronize { events_log.include?(:bg_started) } }
    server.stop
    server = nil

    assert_equal true, bg_stopped[0]
    assert_equal %i[config start on_booted bg_started stop bg_finished on_stopped], events_log
  ensure
    server&.stop
    Ferrox::Plugin.unregister(:lifecycle_probe)
  end

  def test_supervise_command_sidecar_crash_respawn_and_zero_orphan_shutdown
    Dir.mktmpdir("ferrox-sidecar-cmd") do |dir|
      pid_log = File.join(dir, "sidecar.pids")
      script = <<~RUBY
        STDOUT.sync = true
        File.open(#{pid_log.inspect}, "a") { |f| f.puts Process.pid }
        Signal.trap("TERM") { exit!(0) }
        loop { sleep 0.05 }
      RUBY

      app = Ractor.shareable_proc { |_e| [200, { "content-type" => "text/plain" }, ["pid=#{Process.pid}"]] }

      [1, 2].each do |proc_count|
        File.delete(pid_log) if File.exist?(pid_log)
        cfg = Ferrox::Configuration.new do
          host "127.0.0.1"
          port 0
          processes proc_count
          workers 1
          supervise :heartbeat, command: [RbConfig.ruby, "-e", script], respawn: true, grace_timeout: 2.0
        end

        server = Ferrox::Server.new(app, **cfg.to_h).start

        assert wait_until(timeout: 3.0) { File.exist?(pid_log) && File.readlines(pid_log).size >= 1 }
        first_pid = File.readlines(pid_log, chomp: true).first.to_i
        assert_operator first_pid, :>, 0
        assert pid_alive?(first_pid)

        sidecars = server.stats[:sidecars]
        refute_nil sidecars
        assert_equal 1, sidecars.size
        assert_equal :heartbeat, sidecars[0][:name]
        assert_equal first_pid, sidecars[0][:pid]
        assert_equal true, sidecars[0][:alive]
        assert_equal :running, sidecars[0][:state]

        # Crash sidecar with SIGKILL; HTTP stays healthy and supervisor respawns it
        Process.kill("KILL", first_pid)
        assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{server.port}/")).code

        respawned = wait_until(timeout: 4.0) do
          lines = File.exist?(pid_log) ? File.readlines(pid_log, chomp: true).map(&:to_i) : []
          lines.size >= 2 && lines.last != first_pid && pid_alive?(lines.last)
        end
        assert respawned, "expected sidecar to respawn in processes=#{proc_count}"
        second_pid = File.readlines(pid_log, chomp: true).last.to_i
        refute_equal first_pid, second_pid

        updated_stats = server.stats[:sidecars][0]
        assert_operator updated_stats[:restarts], :>=, 1
        assert_equal second_pid, updated_stats[:pid]

        port = server.port
        server.stop
        server = nil

        assert wait_until(timeout: 3.0) { !pid_alive?(second_pid) }, "sidecar should terminate on server.stop"
        assert_raises(Errno::ECONNREFUSED) { Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/")) }
      ensure
        server&.stop
      end
    end
  end

  def test_supervise_max_restarts_cap_and_solid_queue_plugin_multiprocess_isolation
    Dir.mktmpdir("ferrox-solid-queue") do |dir|
      # Part A: max_restarts limit stops respawning
      count_file = File.join(dir, "boot.count")
      short_script = "File.open(#{count_file.inspect}, 'a') { |f| f.puts Process.pid }; exit!(1)"
      app = Ractor.shareable_proc { |_e| [200, { "content-type" => "text/plain" }, ["master_only"]] }

      srv_cap = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        sidecars: [{ name: :flaky, command: [RbConfig.ruby, "-e", short_script], respawn: true, max_restarts: 1 }]
      ).start

      assert wait_until(timeout: 3.0) { srv_cap.stats[:sidecars][0][:state] == :failed }
      assert_equal 2, File.readlines(count_file, chomp: true).size
      assert_equal 1, srv_cap.stats[:sidecars][0][:restarts]
      srv_cap.stop
      srv_cap = nil

      # Part B: built-in :solid_queue plugin with mock SupervisorClass in multiprocess mode
      sq_pids_file = File.join(dir, "sq.pids")
      sq_term_file = File.join(dir, "sq.terminated")
      mock_sup = Class.new do
        @pids_file = sq_pids_file
        @term_file = sq_term_file

        def self.start(mode: :all, standalone: false)
          File.open(@pids_file, "a") { |f| f.puts "#{Process.pid}:#{mode}:#{standalone}" }
          Signal.trap("TERM") do
            File.write(@term_file, Process.pid.to_s)
            exit!(0)
          end
          loop { sleep 0.05 }
        end
      end

      srv_sq = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 1,
        plugins: [{ name: :solid_queue, options: { supervisor_class: mock_sup, mode: :all, standalone: false } }]
      ).start

      assert wait_until(timeout: 3.0) { File.exist?(sq_pids_file) && File.readlines(sq_pids_file).size >= 1 }
      sleep 0.15
      entries = File.readlines(sq_pids_file, chomp: true)
      # Must run ONCE in master only, never duplicated in worker children
      assert_equal 1, entries.size
      sq_pid = entries[0].split(":").first.to_i
      assert_includes entries[0], ":all:false"
      assert pid_alive?(sq_pid)

      port = srv_sq.port
      assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/")).code

      # Verify plugin graceful skip if SolidQueue::Supervisor is absent
      srv_skip = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 1, plugins: [:solid_queue]).start
      assert_equal "200", Net::HTTP.get_response(URI("http://127.0.0.1:#{srv_skip.port}/")).code
      srv_skip.stop
      srv_skip = nil

      srv_sq.stop
      srv_sq = nil

      assert wait_until(timeout: 3.0) { !pid_alive?(sq_pid) }
      assert File.exist?(sq_term_file), "solid_queue child should receive TERM and exit cleanly"
      assert_raises(Errno::ECONNREFUSED) { Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/")) }
    ensure
      srv_cap&.stop
      srv_skip&.stop
      srv_sq&.stop
    end
  end
end
