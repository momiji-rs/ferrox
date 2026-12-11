# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "logger"
require "stringio"
require "tmpdir"

class CheckTest < Minitest::Test
  CleanMiddleware = Struct.new(:inner, :prefix) do
    def call(env)
      inner.call(env)
    end
  end

  class CleanApp
    def initialize
      @label = +"clean-unfrozen"
      @routes = { "/" => "ok" }
    end

    def call(_env)
      [200, { "content-type" => "text/plain" }, [@label]]
    end
  end

  class LeakyBase
    @shared_cache = {}
  end

  class LeakySubclass < LeakyBase
    def call(_env)
      [200, {}, ["leaky"]]
    end
  end

  class NestedBlockerApp
    def initialize(logger, io)
      @logger = logger
      @items = ["ok", Mutex.new, io]
      @meta = { queue: Thread::Queue.new }
    end

    def call(_env)
      [200, {}, ["blocked"]]
    end
  end

  class CyclicNode
    attr_accessor :next_node, :tag

    def initialize(tag)
      @tag = +tag
      @next_node = nil
    end
  end

  def test_clean_shareable_proc_and_non_destructive_object_analysis
    proc_app = Ractor.shareable_proc { |_env| [200, {}, ["ok"]] }
    res = Ferrox::Check.analyze(proc_app)
    assert_equal true, res.shareable?
    assert_equal true, res.ok?
    assert_empty res.issues
    assert_includes res.to_s, "✓"

    obj_app = CleanApp.new
    res2 = Ferrox::Check.analyze(obj_app)
    assert_equal true, res2.shareable?
    assert_empty res2.issues
    # Critical: Ferrox::Check.analyze must never freeze or mutate the inspected app.
    assert_equal false, obj_app.frozen?
    refute_empty res2.warnings
  end

  def test_detects_closure_receiver_and_closure_local_with_source_location
    mutable_buf = +"secret"
    captured_lock = Mutex.new
    fn = ->(_env) { [200, {}, [mutable_buf, captured_lock.object_id.to_s]] }

    res = Ferrox::Check.analyze(fn)
    assert_equal false, res.shareable?
    kinds = res.issues.map(&:kind)
    assert_includes kinds, :closure_receiver
    assert_includes kinds, :closure_var

    loc_issue = res.issues.find { |i| i.kind == :closure_var }
    refute_nil loc_issue.location
    assert_includes loc_issue.location, "check_test.rb"
    assert_includes res.to_s, "✗ Found"
    assert_includes Ferrox::Check.report(fn), "Ractor.shareable_proc"
  end

  def test_detects_nested_mutex_io_queue_and_stdlib_logger_with_paths
    Dir.mktmpdir do |dir|
      stdlib_logger = ::Logger.new(File.join(dir, "std.log"))
      r_io, w_io = IO.pipe
      wrapped = CleanMiddleware.new(NestedBlockerApp.new(stdlib_logger, r_io), +"/api")

      res = Ferrox::Check.analyze(wrapped)
      assert_equal false, res.shareable?

      paths = res.issues.map(&:path)
      assert_includes paths, "app.inner.@logger"
      assert_includes paths, "app.inner.@items[1]"
      assert_includes paths, "app.inner.@items[2]"
      assert_includes paths, "app.inner.@meta[:queue]"

      logger_issue = res.issues.find { |i| i.path == "app.inner.@logger" }
      assert_equal :stdlib_logger, logger_issue.kind
      assert_includes logger_issue.hint, "Ferrox::Logger"
    ensure
      stdlib_logger&.close
      r_io&.close
      w_io&.close
    end
  end

  def test_detects_class_and_inherited_module_instance_variable_trap
    app = LeakySubclass.new
    res = Ferrox::Check.analyze(app)
    assert_equal false, res.shareable?

    class_issue = res.issues.find { |i| i.kind == :class_ivar }
    refute_nil class_issue
    assert_includes class_issue.path, "@shared_cache"
    assert_includes class_issue.hint, "Ferrox::Cache"
  end

  def test_handles_cyclic_object_graphs_safely
    a = CyclicNode.new("a")
    b = CyclicNode.new("b")
    a.next_node = b
    b.next_node = a

    res = Ferrox::Check.analyze(a)
    assert_equal true, res.shareable?
    assert_empty res.issues
  end

  def test_cli_check_flag_exit_codes_for_shareable_and_unshareable_rackups
    Dir.mktmpdir do |dir|
      clean_ru = File.join(dir, "clean.ru")
      File.write(clean_ru, <<~RUBY)
        run Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["ok"]] }
      RUBY

      bad_ru = File.join(dir, "bad.ru")
      File.write(bad_ru, <<~RUBY)
        LOCK = Mutex.new unless defined?(LOCK)
        class BadRuApp
          def initialize
            @lock = Mutex.new
          end
          def call(_env)
            [200, {}, ["no"]]
          end
        end
        run BadRuApp.new
      RUBY

      out1 = StringIO.new
      err1 = StringIO.new
      assert_equal 0, Ferrox::CLI.run(["--check", clean_ru], {}, stdout: out1, stderr: err1)
      assert_includes out1.string, "✓ App is Ractor-shareable"
      assert_empty err1.string

      out2 = StringIO.new
      err2 = StringIO.new
      assert_equal 1, Ferrox::CLI.run(["--check", bad_ru], {}, stdout: out2, stderr: err2)
      assert_includes out2.string, "✗ Found"
      assert_includes out2.string, "app.@lock"
      assert_empty err2.string

      help_out = StringIO.new
      assert_equal 0, Ferrox::CLI.run(["--help"], {}, stdout: help_out, stderr: StringIO.new)
      assert_includes help_out.string, "--check"
    end
  end
end
