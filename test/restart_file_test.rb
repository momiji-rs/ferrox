# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "fileutils"
require "net/http"
require "tmpdir"

class RestartFileTest < Minitest::Test
  def wait_until(timeout: 5.0, message: "condition not met")
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      val = yield
      return val if val
      raise "#{message} (timed out after #{timeout}s)" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.02
    end
  end

  def http_get(port, path = "/")
    Net::HTTP.get_response(URI("http://127.0.0.1:#{port}#{path}"))
  end

  def test_configuration_dsl_and_cli_restart_file_options
    cfg = Ferrox::Configuration.new
    assert_nil cfg.to_h[:restart_file]

    ret = cfg.tmp_restart
    assert_equal cfg, ret
    assert_equal "tmp/restart.txt", cfg.to_h[:restart_file]

    cfg.restart_file("/var/run/ferrox.restart")
    assert_equal "/var/run/ferrox.restart", cfg.to_h[:restart_file]

    parsed = Ferrox::CLI.parse(%w[--restart-file tmp/custom.txt])
    assert_equal "tmp/custom.txt", parsed[:restart_file]
  end

  def test_single_process_rolling_reload_and_syntax_error_rollback
    Dir.mktmpdir("ferrox-restart-single") do |dir|
      ru_path = File.join(dir, "config.ru")
      restart_path = File.join(dir, "tmp", "restart.txt")
      FileUtils.mkdir_p(File.dirname(restart_path))

      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["v1"]] }
      RUBY

      server = Ferrox::Server.new(
        nil,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        mode: :ractor,
        rackup_file: ru_path,
        restart_file: restart_path
      )
      server.start

      begin
        res1 = http_get(server.port)
        assert_equal "200", res1.code
        assert_equal "v1", res1.body
        assert_equal 0, server.file_restarts
        assert_equal 0, server.stats[:respawns]
        assert_equal 0, server.stats[:file_restarts]

        # Update config.ru to v2 and touch restart.txt
        File.write(ru_path, <<~RUBY)
          run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["v2"]] }
        RUBY
        base_time = Time.now + 2
        File.write(restart_path, "reload-1\n")
        File.utime(base_time, base_time, restart_path)

        wait_until(message: "file_restarts did not reach 1") { server.file_restarts >= 1 }

        4.times do
          res2 = http_get(server.port)
          assert_equal "200", res2.code
          assert_equal "v2", res2.body
        end
        assert_equal 0, server.stats[:respawns]
        assert_equal 1, server.stats[:file_restarts]

        # Broken syntax must fail cleanly without disturbing live workers
        File.write(ru_path, "def (\n")
        bad_time = base_time + 2
        File.utime(bad_time, bad_time, restart_path)
        sleep 0.25

        res_still_v2 = http_get(server.port)
        assert_equal "200", res_still_v2.code
        assert_equal "v2", res_still_v2.body
        assert_equal 1, server.file_restarts
        assert_equal 0, server.stats[:respawns]

        # Subsequent valid update recovers cleanly to v3
        File.write(ru_path, <<~RUBY)
          run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["v3"]] }
        RUBY
        ok_time = base_time + 4
        File.utime(ok_time, ok_time, restart_path)

        wait_until(message: "file_restarts did not reach 2") { server.file_restarts >= 2 }

        4.times do
          res3 = http_get(server.port)
          assert_equal "200", res3.code
          assert_equal "v3", res3.body
        end
        assert_equal 0, server.stats[:respawns]
      ensure
        server.stop
      end
    end
  end

  def test_multiprocess_phased_restart_on_restart_file_touch
    Dir.mktmpdir("ferrox-restart-multi") do |dir|
      ru_path = File.join(dir, "config.ru")
      restart_path = File.join(dir, "tmp", "restart.txt")
      FileUtils.mkdir_p(File.dirname(restart_path))

      File.write(ru_path, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["mp-v1:#{Process.pid}"]] }
      RUBY

      server = Ferrox::Server.new(
        nil,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 1,
        preload_app: false,
        mode: :ractor,
        rackup_file: ru_path,
        directory: dir,
        restart_file: "tmp/restart.txt"
      )
      server.start

      begin
        res1 = http_get(server.port)
        assert_equal "200", res1.code
        assert_match(/\Amp-v1:\d+\z/, res1.body)
        old_pids = server.child_pids.dup
        assert_equal 2, old_pids.size

        File.write(ru_path, <<~RUBY)
          run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["mp-v2:#{Process.pid}"]] }
        RUBY
        t = Time.now + 2
        File.write(restart_path, "phased\n")
        File.utime(t, t, restart_path)

        wait_until(timeout: 10.0, message: "multiprocess restart_file did not complete") do
          server.file_restarts >= 1 && server.phased_restarts >= 1
        end

        new_pids = server.child_pids.dup
        assert_equal 2, new_pids.size
        assert_empty(old_pids & new_pids)
        assert_equal 1, server.stats[:file_restarts]

        4.times do
          res2 = http_get(server.port)
          assert_equal "200", res2.code
          assert_match(/\Amp-v2:\d+\z/, res2.body)
        end
      ensure
        server.stop
      end
    end
  end
end
