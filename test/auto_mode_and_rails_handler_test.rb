# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "net/http"
require "tmpdir"

class AutoModeAndRailsHandlerTest < Minitest::Test
  # Exact Issue #10 Repro 1: closure + mutable Hash visited before the closure
  class CounterWithClosureApp
    attr_reader :counts

    def initialize
      @counts = Hash.new(0)
      @on_hit = -> { @counts }
    end

    def call(env)
      @counts[env["PATH_INFO"]] += 1
      [200, { "content-type" => "text/plain" }, ["#{env['PATH_INFO']}=#{@counts[env['PATH_INFO']]}"]]
    end
  end

  # Exact Issue #10 Repro 2: Mutex raises Ractor::Error (not Ractor::IsolationError)
  class MutexHolderApp
    def initialize
      @lock = Mutex.new
      @hits = 0
    end

    def call(_env)
      n = @lock.synchronize { @hits += 1 }
      [200, { "content-type" => "text/plain" }, ["mutex:#{n}"]]
    end
  end

  class DefaultProcHashApp
    def initialize
      @cache = Hash.new { |h, k| h[k] = [] }
    end

    def call(env)
      @cache[env["PATH_INFO"]] << :hit
      [200, { "content-type" => "text/plain" }, ["dp:#{@cache[env['PATH_INFO']].size}"]]
    end
  end

  class DeepBlockerApp
    def initialize
      @hits = []
      leaf = Mutex.new
      26.times { leaf = [leaf] }
      @deep = leaf
    end

    def call(env)
      @hits << env["PATH_INFO"]
      [200, { "content-type" => "text/plain" }, ["deep:#{@hits.size}"]]
    end
  end

  def test_mode_auto_precheck_avoids_partial_freeze_and_handles_ractor_error
    # 1. CounterWithClosureApp must NOT have @counts frozen during fallback
    counter_app = CounterWithClosureApp.new
    srv1 = Ferrox::Server.new(counter_app, host: "127.0.0.1", port: 0, workers: 2, mode: :auto)
    assert_equal :threaded, srv1.mode
    assert_equal false, srv1.fiber_scheduler
    refute_predicate counter_app.counts, :frozen?, "@counts must not be partially frozen by mode :auto"
    srv1.start
    begin
      r1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv1.port}/a"))
      assert_equal "200", r1.code
      assert_equal "/a=1", r1.body
      r2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv1.port}/a"))
      assert_equal "200", r2.code
      assert_equal "/a=2", r2.body
    ensure
      srv1.stop
    end

    # 2. MutexHolderApp (Ractor::Error) falls back cleanly to :threaded
    srv2 = Ferrox::Server.new(MutexHolderApp.new, host: "127.0.0.1", port: 0, workers: 2, mode: :auto)
    assert_equal :threaded, srv2.mode
    srv2.start
    begin
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv2.port}/"))
      assert_equal "200", res.code
      assert_equal "mutex:1", res.body
    ensure
      srv2.stop
    end

    # 3. Hash#default_proc is detected non-destructively without freezing the Hash
    srv3 = Ferrox::Server.new(DefaultProcHashApp.new, host: "127.0.0.1", port: 0, workers: 1, mode: :auto)
    assert_equal :threaded, srv3.mode
    srv3.start
    begin
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv3.port}/x"))
      assert_equal "200", res.code
      assert_equal "dp:1", res.body
    ensure
      srv3.stop
    end

    # 4. Shareable app in mode :auto still runs in :ractor mode
    shareable = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ractor-ok"]] }
    srv4 = Ferrox::Server.new(shareable, host: "127.0.0.1", port: 0, workers: 1, mode: :auto)
    assert_equal :ractor, srv4.mode
    assert_equal true, srv4.fiber_scheduler
  end

  def test_mode_auto_reloads_via_app_loader_or_raises_if_partially_frozen_without_loader
    # Deep (>24) blocker slips past Check depth bound, so Ractor.make_shareable raises Ractor::Error:
    # - With app_loader: Server reloads a pristine instance and serves 200 in :threaded mode.
    srv = Ferrox::Server.new(nil, app_loader: -> { DeepBlockerApp.new }, host: "127.0.0.1", port: 0, workers: 1, mode: :auto)
    assert_equal :threaded, srv.mode
    srv.start
    begin
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{srv.port}/"))
      assert_equal "200", res.code
      assert_equal "deep:1", res.body
    ensure
      srv.stop
    end

    # - Without app_loader or rackup_file: refuses to serve a corrupted half-frozen object.
    assert_raises(Ractor::Error) do
      Ferrox::Server.new(DeepBlockerApp.new, host: "127.0.0.1", port: 0, workers: 1, mode: :auto)
    end
  end

  def with_stubbed_rails
    had_rails = Object.const_defined?(:Rails, false)
    old_rails = had_rails ? Object.const_get(:Rails, false) : nil
    Object.send(:remove_const, :Rails) if had_rails
    Object.const_set(:Rails, Module.new)
    yield
  ensure
    Object.send(:remove_const, :Rails) if Object.const_defined?(:Rails, false)
    Object.const_set(:Rails, old_rails) if had_rails
  end

  def capture_stderr
    old = $stderr
    io = StringIO.new
    $stderr = io
    yield
    io.string
  ensure
    $stderr = old
  end

  def test_rackup_handler_defaults_to_threaded_under_rails_and_loads_config_ferrox_rb
    Dir.mktmpdir("ferrox-rails-handler") do |dir|
      FileUtils.mkdir_p(File.join(dir, "config"))

      # 1. Under Rails without config/ferrox.rb, non-shareable app boots cleanly in :threaded mode
      with_stubbed_rails do
        Dir.chdir(dir) do
          started_server = nil
          th = Thread.new do
            Rackup::Handler::Ferrox.run(MutexHolderApp.new, Host: "127.0.0.1", Port: 0, Workers: 1) do |srv|
              started_server = srv
            end
          end

          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
          until started_server&.port&.positive? && started_server.stats[:ready_workers] >= 1
            raise "Rackup handler failed to start under Rails" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

            sleep 0.01
          end

          assert_equal :threaded, started_server.mode
          assert_equal false, started_server.fiber_scheduler
          res = Net::HTTP.get_response(URI("http://127.0.0.1:#{started_server.port}/"))
          assert_equal "200", res.code
          assert_equal "mutex:1", res.body
        ensure
          started_server&.stop
          th&.join(3)
        end
      end

      # 2. config/ferrox.rb is auto-loaded by Rackup::Handler::Ferrox and respected even under Rails
      File.write(File.join(dir, "config", "ferrox.rb"), <<~RUBY)
        workers 3
        mode :ractor
      RUBY
      with_stubbed_rails do
        Dir.chdir(dir) do
          shareable = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["cfg-ok"]] }
          started_server = nil
          th = Thread.new do
            Rackup::Handler::Ferrox.run(shareable, Host: "127.0.0.1", Port: 0) do |srv|
              started_server = srv
            end
          end

          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
          until started_server&.port&.positive? && started_server.stats[:ready_workers] >= 3
            raise "Rackup handler with config/ferrox.rb failed to start" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

            sleep 0.01
          end

          assert_equal :ractor, started_server.mode
          assert_equal 3, started_server.workers
          res = Net::HTTP.get_response(URI("http://127.0.0.1:#{started_server.port}/"))
          assert_equal "200", res.code
          assert_equal "cfg-ok", res.body
        ensure
          started_server&.stop
          th&.join(3)
        end
      end
    end
  end

  def test_cli_and_handler_print_actionable_hint_on_ractor_error
    Dir.mktmpdir("ferrox-ractor-hint") do |dir|
      ru_path = File.join(dir, "app.ru")
      File.write(ru_path, <<~RUBY)
        class Unshareable
          def initialize = (@m = Mutex.new)
          def call(_env) = [200, { "content-type" => "text/plain" }, ["ok"]]
        end
        run Unshareable.new
      RUBY

      err_io = StringIO.new
      out_io = StringIO.new
      rc = Ferrox::CLI.run(["-m", "ractor", ru_path], {}, stdout: out_io, stderr: err_io)
      assert_equal 1, rc
      assert_includes err_io.string, "-m threaded"
      assert_includes err_io.string, "ferrox --check"

      handler_err = capture_stderr do
        assert_raises(Ractor::Error) do
          Rackup::Handler::Ferrox.run(MutexHolderApp.new, Host: "127.0.0.1", Port: 0, Mode: :ractor)
        end
      end
      assert_includes handler_err, "-m threaded"
      assert_includes handler_err, "ferrox --check"
    end
  end
end
