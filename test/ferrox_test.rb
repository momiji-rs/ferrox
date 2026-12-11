# frozen_string_literal: true

require "minitest/autorun"
require "net/http"
require "ferrox"

module TestWork
  def self.fib(n) = n < 2 ? n : fib(n - 1) + fib(n - 2)
end

class FerroxTest < Minitest::Test
  def setup
    @app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/plaintext"
        [200, { "content-type" => "text/plain" }, ["Hello, World!"]]
      when "/10k"
        [200, { "content-type" => "application/octet-stream" }, ["x" * 10_240]]
      when "/256k"
        [200, { "content-type" => "application/octet-stream" }, ["y" * 262_144]]
      when "/cpu"
        [200, { "content-type" => "text/plain" }, [TestWork.fib(20).to_s]]
      when "/io"
        sleep 0.05
        [200, { "content-type" => "text/plain" }, ["io done"]]
      when "/upload"
        [200, { "content-type" => "text/plain" }, [env["rack.input"].read.bytesize.to_s]]
      when "/echo"
        [200, { "content-type" => "text/plain" }, ["#{env["PATH_INFO"]}|#{env["QUERY_STRING"]}"]]
      when "/api/items"
        raise "Ruby app must NOT be invoked for CORS preflight OPTIONS!" if env["REQUEST_METHOD"] == "OPTIONS"

        [200, { "content-type" => "application/json", "vary" => "Accept-Encoding" }, ['{"ok":true}']]
      when "/data/1", "/database"
        [200, { "content-type" => "text/plain" }, ["ok"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end

    cors_rules = [
      {
        origins: ["https://app.example.com", "https://*.tenant.example.com"],
        paths: ["/api/*", "/data/*"],
        methods: %i[get post],
        headers: %w[Authorization Content-Type],
        expose: ["X-Request-Id"],
        max_age: 3600,
        credentials: true
      }
    ]

    @server = Ferrox::Server.new(@app, host: "127.0.0.1", port: 0, workers: 4, mode: :ractor, cors: cors_rules)
    @server.start
    @port = @server.port
  end

  def teardown
    @server&.stop
  end

  def test_plaintext_and_keepalive
    Net::HTTP.start("127.0.0.1", @port) do |http|
      5.times do
        res = http.get("/plaintext")
        assert_equal "200", res.code
        assert_equal "text/plain", res["content-type"]
        assert_equal "Hello, World!", res.body
      end
    end
  end

  def test_10k_body
    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{@port}/10k"))
    assert_equal "200", res.code
    assert_equal 10_240, res.body.bytesize
  end

  def test_concurrent_cpu_across_ractors
    threads = 8.times.map do
      Thread.new do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{@port}/cpu"))
        assert_equal "200", res.code
        assert_equal "6765", res.body
      end
    end
    threads.each(&:join)
  end

  def test_concurrent_io_with_per_ractor_fiber_scheduler
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    threads = 20.times.map do
      Thread.new do
        res = Net::HTTP.get_response(URI("http://127.0.0.1:#{@port}/io"))
        assert_equal "200", res.code
        assert_equal "io done", res.body
      end
    end
    threads.each(&:join)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    # 20 x 50ms without Fiber scheduler on 4 workers would take >= 250ms; with Fiber scheduler ~50-120ms
    assert_operator elapsed, :<, 0.22, "Expected Fiber concurrency < 220ms, took #{(elapsed * 1000).round(1)}ms"
  end

  def test_post_body_upload
    payload = "hello-ferrox-" * 100
    res = Net::HTTP.post(URI("http://127.0.0.1:#{@port}/upload"), payload, "Content-Type" => "text/plain")
    assert_equal "200", res.code
    assert_equal payload.bytesize.to_s, res.body
  end

  def test_query_string_and_path_info
    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{@port}/echo?foo=bar&baz=1"))
    assert_equal "200", res.code
    assert_equal "/echo|foo=bar&baz=1", res.body
  end

  def test_pre_ruby_cors_preflight_never_hits_ruby
    Net::HTTP.start("127.0.0.1", @port) do |http|
      req = Net::HTTP::Options.new("/api/items")
      req["Origin"] = "https://app.example.com"
      req["Access-Control-Request-Method"] = "POST"
      req["Access-Control-Request-Headers"] = "Authorization, Content-Type"
      res = http.request(req)

      assert_equal "204", res.code
      assert_equal "https://app.example.com", res["access-control-allow-origin"]
      assert_equal "GET, POST", res["access-control-allow-methods"]
      assert_equal "Authorization, Content-Type", res["access-control-allow-headers"]
      assert_equal "true", res["access-control-allow-credentials"]
      assert_equal "3600", res["access-control-max-age"]
      assert_includes res["vary"], "Origin"
      assert_includes res["vary"], "Access-Control-Request-Method"
    end
  end

  def test_cors_actual_request_wildcard_subdomain_and_segment_safe_path
    Net::HTTP.start("127.0.0.1", @port) do |http|
      # Wildcard subdomain + Vary merge
      req1 = Net::HTTP::Get.new("/api/items")
      req1["Origin"] = "https://sub.tenant.example.com"
      res1 = http.request(req1)
      assert_equal "200", res1.code
      assert_equal "https://sub.tenant.example.com", res1["access-control-allow-origin"]
      assert_equal "X-Request-Id", res1["access-control-expose-headers"]
      assert_equal "Accept-Encoding, Origin", res1["vary"]

      # /data/* matches /data/1
      req2 = Net::HTTP::Get.new("/data/1")
      req2["Origin"] = "https://app.example.com"
      res2 = http.request(req2)
      assert_equal "https://app.example.com", res2["access-control-allow-origin"]

      # /data/* MUST NOT match /database (#282)
      req3 = Net::HTTP::Get.new("/database")
      req3["Origin"] = "https://app.example.com"
      res3 = http.request(req3)
      assert_nil res3["access-control-allow-origin"]
    end
  end

  def test_threaded_mode_fairness
    threaded_server = Ferrox::Server.new(@app, host: "127.0.0.1", port: 0, workers: 4, mode: :threaded)
    threaded_server.start
    begin
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      threads = 16.times.map do
        Thread.new do
          Net::HTTP.start("127.0.0.1", threaded_server.port) do |http|
            10.times do
              res = http.get("/plaintext")
              assert_equal "200", res.code
              assert_equal "Hello, World!", res.body
            end
          end
        end
      end
      threads.each(&:join)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      assert_operator elapsed, :<, 1.0
    ensure
      threaded_server.stop
    end
  end

  def test_shared_cache_across_ractors
    cache = Ferrox::Cache.new(max_entries: 100)
    assert Ractor.shareable?(cache)

    cache.write("greeting", "hello-ractor")
    cache.write("ephemeral", "soon-gone", expires_in: 0.05)

    ractors = 4.times.map do |i|
      Ractor.new(cache, i) do |c, idx|
        g = c.read("greeting")
        c.write("worker:#{idx}", "val:#{idx}")
        fetched = c.fetch("shared:key") { "computed-once" }
        [g, fetched]
      end
    end

    results = ractors.map(&:value)
    results.each do |g, fetched|
      assert_equal "hello-ractor", g
      assert_equal "computed-once", fetched
    end

    4.times { |i| assert_equal "val:#{i}", cache.read("worker:#{i}") }
    assert_equal "soon-gone", cache.read("ephemeral")
    sleep 0.07
    assert_nil cache.read("ephemeral")

    assert cache.delete("greeting")
    assert_nil cache.read("greeting")
    cache.clear
    assert_equal 0, cache.size
  ensure
    cache&.destroy
  end

  def test_cache_store_ractor_shareable
    store = Ferrox::CacheStore.new(max_entries: 50)
    assert Ractor.shareable?(store)

    store.write("posts:1", [{ id: 1, title: "Ferrox" }], expires_in: 10)
    r = Ractor.new(store) do |s|
      val = s.fetch("posts:1") { [] }
      s.write("raw:key", "raw-bytes", raw: true)
      [val, s.read("raw:key", raw: true)]
    end
    val, raw = r.value
    assert_equal [{ id: 1, title: "Ferrox" }], val
    assert_equal "raw-bytes", raw
  end

  def test_large_256k_response_and_work_stealing_under_slow_connection
    # One slow/keep-alive client holds 1 connection while 12 concurrent clients hit /256k and /cpu
    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{@port}/256k"))
    assert_equal "200", res.code
    assert_equal 262_144, res.body.bytesize

    threads = 12.times.map do |i|
      Thread.new do
        Net::HTTP.start("127.0.0.1", @port) do |http|
          5.times do
            path = i.even? ? "/256k" : "/cpu"
            r = http.get(path)
            assert_equal "200", r.code
            assert_equal(i.even? ? 262_144 : 4, r.body.bytesize)
          end
        end
      end
    end
    threads.each(&:join)
  end

  class ProxyBody
    def initialize(chunk)
      @chunk = chunk
    end

    def each
      yield @chunk
    end

    def close
      nil
    end
  end

  def test_direct_mode_fused_and_single_chunk_body_proxy_and_stop_under_load
    proxy_app = Ractor.shareable_proc do |env|
      case env["PATH_INFO"]
      when "/proxy"
        [200, { "content-type" => "text/plain" }, ProxyBody.new("single-chunk-proxy")]
      when "/slow"
        sleep 0.02
        [200, { "content-type" => "text/plain" }, ["slow-ok"]]
      else
        [200, { "content-type" => "text/plain" }, ["direct-ok"]]
      end
    end

    direct_server = Ferrox::Server.new(proxy_app, host: "127.0.0.1", port: 0, workers: 4, mode: :ractor, fiber_scheduler: false)
    direct_server.start
    begin
      res = Net::HTTP.get_response(URI("http://127.0.0.1:#{direct_server.port}/proxy"))
      assert_equal "200", res.code
      assert_equal "single-chunk-proxy", res.body

      res2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{direct_server.port}/direct"))
      assert_equal "200", res2.code
      assert_equal "direct-ok", res2.body

      clients = 8.times.map do
        Thread.new do
          Net::HTTP.start("127.0.0.1", direct_server.port) do |http|
            10.times { http.get("/slow") }
          end
        rescue IOError, Errno::ECONNRESET, EOFError, Errno::EPIPE, Errno::ECONNREFUSED, Errno::EINVAL, Errno::ECONNABORTED
          nil
        end
      end
      sleep 0.03
      t_stop = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      direct_server.stop
      stop_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_stop
      assert_operator stop_elapsed, :<, 3.0
      clients.each(&:join)
    ensure
      direct_server.stop
    end
  end
end
