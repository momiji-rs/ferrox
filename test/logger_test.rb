# frozen_string_literal: true

require_relative "test_helper"
require "pathname"
require "tmpdir"

class LoggerTest < Minitest::Test
  def test_logger_subclass_compatibility_formatting_and_levels
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "app.log")
      logger = Ferrox::Logger.new(
        log_path,
        level: ::Logger::INFO,
        progname: "ferrox-test"
      )

      assert_kind_of ::Logger, logger
      assert_kind_of Ferrox::Logger::Device, logger.logdev
      assert_equal logger.logdev, logger.device

      logger.debug("should be ignored")
      logger.info("hello info")
      logger.warn { "lazy warn" }
      logger << "raw-line\n"
      logger.flush

      content = File.read(log_path)
      refute_includes content, "should be ignored"
      assert_includes content, "INFO -- ferrox-test: hello info"
      assert_includes content, "WARN -- ferrox-test: lazy warn"
      assert_includes content, "raw-line\n"

      st = logger.stats
      assert_equal 3, st[:written_lines]
      assert_equal 0, st[:dropped_lines]
      assert_equal false, logger.closed?

      logger.close
      assert_equal true, logger.closed?
    end
  end

  def test_ractor_shareable_logger_across_eight_ractors
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "ractor.log")
      logger = Ferrox::Logger.new(log_path, level: ::Logger::INFO, shareable: true)
      assert_equal true, Ractor.shareable?(logger)
      assert_equal true, Ractor.shareable?(logger.logdev)

      ractors = 8.times.map do |rid|
        Ractor.new(logger, rid) do |lg, id|
          50.times do |seq|
            lg.info("r=#{id} seq=#{seq}")
          end
          :ok
        end
      end
      results = ractors.map(&:value)
      assert_equal Array.new(8, :ok), results

      logger.flush
      lines = File.readlines(log_path)
      assert_equal 400, lines.size
      assert_equal 400, logger.stats[:written_lines]
      assert_equal 0, logger.stats[:dropped_lines]
      logger.close
    end
  end

  def test_reopen_after_logrotate_rename_and_backpressure_drops
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "rotate.log")
      rotated_path = File.join(dir, "rotate.log.1")
      logger = Ferrox::Logger.new(Pathname.new(log_path), level: ::Logger::DEBUG)

      logger.info("before rotation")
      logger.flush
      File.rename(log_path, rotated_path)
      logger.reopen

      logger.info("after rotation")
      logger.close

      assert_includes File.read(rotated_path), "before rotation"
      assert_includes File.read(log_path), "after rotation"

      small_path = File.join(dir, "tiny.log")
      tiny = Ferrox::Logger.new(small_path, max_queue_bytes: 32)
      10.times { tiny << ("X" * 64 + "\n") }
      tiny << "ok\n"
      tiny.flush

      assert_operator tiny.stats[:dropped_lines], :>=, 10
      tiny.close
      assert_equal true, tiny.closed?
      assert_equal "ok\n", File.read(small_path)
    end
  end

  def test_device_targets_and_validation
    dev_out = Ferrox::Logger::Device.new($stdout)
    assert_equal "stdout", dev_out.target
    assert_equal true, Ractor.shareable?(dev_out)
    dev_out.close

    dev_err = Ferrox::Logger::Device.new(:stderr)
    assert_equal "stderr", dev_err.target
    dev_err.close

    assert_raises(ArgumentError) { Ferrox::Logger::Device.new(Object.new) }
    assert_raises(ArgumentError) { Ferrox::Logger::Device.new("") }
    assert_raises(ArgumentError) { Ferrox::Logger::Device.new($stdout, max_queue_bytes: -1) }
  end

  def test_fork_safety_with_inherited_logger
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "fork.log")
      logger = Ferrox::Logger.new(log_path, level: ::Logger::INFO, shareable: true)
      logger.info("parent-pre")
      logger.flush

      pid = Process.fork do
        logger.info("child-msg")
        logger.flush
        exit!(0)
      end
      _, status = Process.waitpid2(pid)
      assert status.success?

      logger.info("parent-post")
      logger.close

      content = File.read(log_path)
      assert_includes content, "parent-pre"
      assert_includes content, "child-msg"
      assert_includes content, "parent-post"
    end
  end

  def test_server_ractor_mode_logs_concurrent_http_requests
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "server.log")
      logger = Ferrox::Logger.new(log_path, level: ::Logger::INFO, shareable: true)
      app = Ractor.shareable_proc do |env|
        logger.info("#{env['REQUEST_METHOD']} #{env['PATH_INFO']}")
        [200, { "content-type" => "text/plain" }, ["logged"]]
      end

      server = Ferrox::Server.new(app, port: 0, workers: 4, mode: :ractor)
      server.start
      port = server.port

      threads = 4.times.map do |tid|
        Thread.new do
          Net::HTTP.start("127.0.0.1", port) do |http|
            10.times do |i|
              res = http.get("/req-#{tid}-#{i}")
              assert_equal "200", res.code
              assert_equal "logged", res.body
            end
          end
        end
      end
      threads.each(&:join)
      server.stop

      logger.flush
      lines = File.readlines(log_path)
      assert_equal 40, lines.size
      logger.close
    end
  end
end
