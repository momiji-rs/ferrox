# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "net/http"

class ThreadedIsolationTest < Minitest::Test
  def capture_stderr
    old = $stderr
    io = StringIO.new
    $stderr = io
    yield
    io.string
  ensure
    $stderr = old
  end

  def with_stubbed_active_support(level)
    had_as = Object.const_defined?(:ActiveSupport, false)
    as_mod = had_as ? ActiveSupport : Object.const_set(:ActiveSupport, Module.new)
    had_ies = as_mod.const_defined?(:IsolatedExecutionState, false)
    old_ies = had_ies ? as_mod.const_get(:IsolatedExecutionState, false) : nil

    stub = Module.new do
      define_singleton_method(:isolation_level) { level }
    end
    as_mod.send(:remove_const, :IsolatedExecutionState) if had_ies
    as_mod.const_set(:IsolatedExecutionState, stub)
    yield
  ensure
    if as_mod
      as_mod.send(:remove_const, :IsolatedExecutionState) if as_mod.const_defined?(:IsolatedExecutionState, false)
      as_mod.const_set(:IsolatedExecutionState, old_ies) if had_ies
    end
    Object.send(:remove_const, :ActiveSupport) unless had_as
  end

  def test_fiber_scheduler_defaults_by_resolved_mode_and_cli_flags
    shareable_app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }
    non_shareable_app = lambda do |_env|
      _captured = Object.new
      -> { _captured }
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end

    assert_equal true, Ferrox::Server.new(shareable_app, mode: :ractor).fiber_scheduler
    assert_equal false, Ferrox::Server.new(shareable_app, mode: :threaded).fiber_scheduler
    assert_equal false, Ferrox::Server.new(non_shareable_app, mode: :auto).fiber_scheduler
    assert_equal true, Ferrox::Server.new(shareable_app, mode: :auto).fiber_scheduler

    assert_equal true, Ferrox::Server.new(shareable_app, mode: :threaded, fiber_scheduler: true).fiber_scheduler
    assert_equal false, Ferrox::Server.new(shareable_app, mode: :ractor, fiber_scheduler: false).fiber_scheduler

    parsed_on = Ferrox::CLI.parse(%w[--fiber-scheduler])
    assert_equal true, parsed_on[:fiber_scheduler]

    parsed_off = Ferrox::CLI.parse(%w[--no-fiber-scheduler])
    assert_equal false, parsed_off[:fiber_scheduler]

    parsed_default = Ferrox::CLI.parse(%w[])
    refute parsed_default.key?(:fiber_scheduler)
  end

  def test_threaded_default_isolates_per_thread_request_state_under_load
    # Reproduces Issue #2: Thread.current-backed state (like Rails CurrentAttributes
    # with default isolation_level = :thread) must never cross between concurrent requests.
    app = lambda do |env|
      want = env["QUERY_STRING"]
      Thread.current[:ferrox_test_tenant] = want
      sleep 0.02
      got = Thread.current[:ferrox_test_tenant]
      Thread.current[:ferrox_test_tenant] = nil
      [200, { "content-type" => "text/plain" }, ["want=#{want} got=#{got}"]]
    end

    server = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 5, mode: :threaded)
    refute server.fiber_scheduler
    server.start

    begin
      mismatches = []
      mu = Mutex.new
      threads = 20.times.map do |tid|
        Thread.new do
          Net::HTTP.start("127.0.0.1", server.port, open_timeout: 3, read_timeout: 5) do |http|
            3.times do |iter|
              token = "req-#{tid}-#{iter}"
              res = http.get("/?#{token}")
              unless res.code == "200" && res.body == "want=#{token} got=#{token}"
                mu.synchronize { mismatches << "#{token} => #{res.code}:#{res.body}" }
              end
            end
          end
        end
      end
      threads.each(&:join)

      assert_empty mismatches, "Expected zero cross-request Thread.current leaks in default :threaded mode"
    ensure
      server.stop
    end
  end

  def test_warns_when_fiber_scheduler_enabled_with_activesupport_thread_isolation
    app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }

    with_stubbed_active_support(:thread) do
      warn_on = capture_stderr do
        Ferrox::Server.new(app, mode: :threaded, fiber_scheduler: true)
      end
      assert_includes warn_on, "isolation_level"
      assert_includes warn_on, ":fiber"

      warn_off = capture_stderr do
        Ferrox::Server.new(app, mode: :threaded)
      end
      assert_equal "", warn_off
    end

    with_stubbed_active_support(:fiber) do
      warn_fiber = capture_stderr do
        Ferrox::Server.new(app, mode: :threaded, fiber_scheduler: true)
      end
      assert_equal "", warn_fiber
    end
  end
end
