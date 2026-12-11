# frozen_string_literal: true

require_relative "test_helper"
require "objspace"

class GcAndRactorSafetyTest < Minitest::Test
  def test_gc_audit_info_and_typed_data_properties
    audit = Ferrox::Native.gc_audit_info
    assert_equal true, audit[:ractor_safe_ext]
    assert_equal true, audit[:pinned_env_strings]

    classes = audit[:typed_data_classes]
    assert_operator classes.size, :>=, 1
    classes.each do |entry|
      assert_equal true, entry[:free_immediately], "#{entry[:class_name]} must enable free_immediately"
      assert_equal true, entry[:wb_protected], "#{entry[:class_name]} must enable wb_protected"
      assert_equal true, entry[:size_reporting], "#{entry[:class_name]} must implement dsize"
      assert_equal true, entry[:send_sync], "#{entry[:class_name]} must be Send + Sync"
      assert_equal false, entry[:holds_ruby_values], "#{entry[:class_name]} must not retain raw Ruby VALUEs"
      assert_equal true, entry[:thread_safe_free_ready], "#{entry[:class_name]} must be RUBY_TYPED_THREAD_SAFE_FREE ready"
    end
  end

  def test_native_worker_memsize_reporting_and_explicit_gc_drop_cleanup
    sid, _bound_port = Ferrox::Native.server_start("127.0.0.1", 0, 2, [], {})
    Ferrox::Native.init_env_cache(
      "127.0.0.1",
      "0",
      Ferrox::EmptyInput::INSTANCE,
      Ferrox::ErrorsStream::INSTANCE,
      Ferrox::StringInput,
      Ferrox::FileInput
    )

    worker = Ferrox::Native::Worker.new(sid, 0, false)
    assert_equal false, worker.shutdown?
    mem = ObjectSpace.memsize_of(worker)
    assert_operator mem, :>=, 64, "Expected Native::Worker dsize >= 64 bytes, got #{mem}"

    stats_before = Ferrox::Native.server_stats(sid)
    assert_equal 1, stats_before[:ready_workers]

    # Release worker reference and trigger full GC sweep to verify Drop cleans up cleanly
    worker = nil
    3.times { GC.start(full_mark: true, immediate_sweep: true) }
    GC.compact if GC.respond_to?(:compact)

    stats_after = Ferrox::Native.server_stats(sid)
    assert_equal 0, stats_after[:ready_workers]
    Ferrox::Native.server_stop(sid)
    sid = nil
  ensure
    Ferrox::Native.server_stop(sid) if sid
  end

  def test_eight_ractors_survive_aggressive_gc_and_compaction_under_http_load
    app = Ractor.shareable_proc do |env|
      GC.start(full_mark: false) if (env["PATH_INFO"].byteslice(-1).to_i % 5).zero?
      shareable_keys = %w[
        REQUEST_METHOD PATH_INFO QUERY_STRING SCRIPT_NAME SERVER_NAME SERVER_PORT SERVER_PROTOCOL
      ].all? { |k| env.key?(k) }
      [200, { "content-type" => "text/plain" }, ["gc-ok:#{shareable_keys}"]]
    end

    server = Ferrox::Server.new(app, host: "127.0.0.1", port: 0, workers: 8, mode: :ractor)
    server.start
    port = server.port

    stop_gc = false
    gc_thread = Thread.new do
      until stop_gc
        GC.start(full_mark: true, immediate_sweep: true)
        GC.compact if GC.respond_to?(:compact)
        sleep 0.02
      end
    end

    client_threads = 4.times.map do |tid|
      Thread.new do
        Net::HTTP.start("127.0.0.1", port) do |http|
          25.times do |i|
            res = http.get("/item-#{tid}-#{i}")
            assert_equal "200", res.code
            assert_equal "gc-ok:true", res.body
          end
        end
      end
    end
    client_threads.each(&:join)
    stop_gc = true
    gc_thread.join

    server.stop
    server = nil
    2.times { GC.start(full_mark: true, immediate_sweep: true) }
  ensure
    stop_gc = true
    gc_thread&.join
    server&.stop
  end
end
