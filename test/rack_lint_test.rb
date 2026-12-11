# frozen_string_literal: true

require "test_helper"
require "rack/lint"

# Pre-initialize IO::Buffer once on the main thread so Ruby 4.0's one-time
# experimental warning does not fire inside IO#write on a non-blocking Fiber
# (which holds $stderr's lock and would raise recursive locking ThreadError).
if defined?(IO::Buffer)
  begin
    prev_exp = Warning[:experimental]
    Warning[:experimental] = false
    IO::Buffer.new(0)
  ensure
    Warning[:experimental] = prev_exp
  end
end

# Rack 3's Rack::Utils and Rack::Lint define several unfrozen constant Hashes/Arrays/Regexps.
# Make them Ractor-shareable so Rack::Lint can run directly inside worker Ractors.
[Rack, Rack::Utils, Rack::Lint, Rack::Lint::Wrapper, Rack::Lint::Wrapper::StreamWrapper].each do |mod|
  mod.constants(false).each do |const_name|
    next if mod.autoload?(const_name)

    val = mod.const_get(const_name)
    next if val.is_a?(Module) || val.is_a?(Proc)

    Ractor.make_shareable(val) unless Ractor.shareable?(val)
  end
end

class RackLintTest < Minitest::Test
  SERVER_MODES = [
    [:threaded, true],
    [:threaded, false],
    [:ractor, true],
    [:ractor, false]
  ].freeze

  class LintErrorTrapBody
    BODY_METHODS = %i[each close to_ary to_path call].freeze

    def initialize(body, error_cache, trap_id)
      @body = body
      @error_cache = error_cache
      @trap_id = trap_id
    end

    def each(&block)
      @body.each(&block)
    rescue Rack::Lint::LintError => e
      record_error("each", e)
      raise
    end

    def close
      @body.close if @body.respond_to?(:close)
    rescue Rack::Lint::LintError => e
      record_error("close", e)
      raise
    end

    def to_ary
      @body.to_ary
    rescue Rack::Lint::LintError => e
      record_error("to_ary", e)
      raise
    end

    def to_path
      @body.to_path
    rescue Rack::Lint::LintError => e
      record_error("to_path", e)
      raise
    end

    def call(stream)
      @body.call(stream)
    rescue Rack::Lint::LintError => e
      record_error("call", e)
      raise
    end

    def respond_to?(name, include_all = false)
      if BODY_METHODS.include?(name)
        @body.respond_to?(name, include_all)
      else
        super
      end
    end

    private

    def record_error(phase, err)
      @error_cache.write("#{@trap_id}:#{phase}:#{Thread.current.object_id}", "#{err.class}: #{err.message}")
    end
  end

  class CustomEnumerableBody
    def initialize(chunks, tracker, key)
      @chunks = chunks
      @tracker = tracker
      @key = key
      @events = []
    end

    def each
      @events << "each"
      @chunks.each { |c| yield c }
    end

    def close
      @events << "close"
      @tracker.write(@key, @events.join(","))
    end
  end

  class ClosableArray < Array
    def initialize(items, tracker, key)
      super(items)
      @tracker = tracker
      @key = key
    end

    def close
      @tracker.write(@key, "close")
    end
  end

  module AppHelpers
    def self.exercise_raw_empty_input!(input, tracker, key)
      checks = {
        rewind: input.rewind == 0,
        size: input.size == 0,
        eof: input.eof? == true,
        binmode: input.binmode.equal?(input),
        set_encoding: input.set_encoding(Encoding::BINARY).equal?(input),
        close: input.close.nil?
      }
      ok = checks.values.all?
      tracker.write(key, ok ? "ok" : checks.inspect)
    end

    def self.verify_lint_empty_input(input)
      r_all = input.read
      return "read not empty: #{r_all.inspect}" unless r_all == ""
      return "read encoding not BINARY: #{r_all.encoding}" unless r_all.encoding == Encoding::BINARY

      r_ten = input.read(10)
      return "read(10) not nil: #{r_ten.inspect}" unless r_ten.nil?

      out1 = +"dirty"
      r_buf = input.read(nil, out1)
      return "read(nil, outbuf) did not return outbuf" unless r_buf.equal?(out1)
      return "read(nil, outbuf) not empty: #{out1.inspect}" unless out1 == ""
      return "read(nil, outbuf) encoding not BINARY: #{out1.encoding}" unless out1.encoding == Encoding::BINARY

      out2 = +"dirty"
      r_buf_ten = input.read(10, out2)
      return "read(10, outbuf) not nil: #{r_buf_ten.inspect}" unless r_buf_ten.nil?
      return "read(10, outbuf) did not clear outbuf" unless out2 == ""
      return "read(10, outbuf) encoding not BINARY: #{out2.encoding}" unless out2.encoding == Encoding::BINARY

      g = input.gets
      return "gets not nil: #{g.inspect}" unless g.nil?

      yielded = []
      input.each { |line| yielded << line }
      return "each yielded: #{yielded.inspect}" unless yielded.empty?

      c = input.close
      return "close not nil: #{c.inspect}" unless c.nil?

      nil
    end
  end

  private

  def make_lint_app(error_cache, probe_tracker: nil, &inner_block)
    inner_app = Ractor.shareable_proc(&inner_block)

    Ractor.shareable_proc do |env|
      if probe_tracker && env["HTTP_X_PROBE_RAW_INPUT"] == "1"
        AppHelpers.exercise_raw_empty_input!(env["rack.input"], probe_tracker, "raw:#{env["REQUEST_METHOD"]}")
      end

      lint_apps = (Thread.current[:ferrox_lint_apps] ||= {})
      lint_app = (lint_apps[inner_app.object_id] ||= Rack::Lint.new(inner_app))

      begin
        status, headers, body = lint_app.call(env)
        [status, headers, LintErrorTrapBody.new(body, error_cache, inner_app.object_id)]
      rescue Rack::Lint::LintError => e
        error_cache.write("call:#{inner_app.object_id}:#{Thread.current.object_id}", "#{e.class}: #{e.message}")
        [
          500,
          { "content-type" => "text/plain", "x-lint-error" => e.message.tr("\r\n", " ") },
          ["LintError: #{e.message}"]
        ]
      end
    end
  end

  def make_standard_inner_app(tracker: nil)
    proc do |env|
      case env["PATH_INFO"]
      when "/", "/echo", "/hello%20world", "/method", "*", "/search"
        req_body = env["rack.input"].read
        payload = +"#{env["REQUEST_METHOD"]}|#{env["PATH_INFO"]}|#{env["QUERY_STRING"]}"
        payload << "|#{req_body}" unless req_body.empty?
        [200, { "content-type" => "text/plain" }, [payload]]
      when "/empty"
        err = AppHelpers.verify_lint_empty_input(env["rack.input"])
        if err
          [500, { "content-type" => "text/plain" }, [err]]
        else
          errors = env["rack.errors"]
          errors.write("")
          errors.flush
          errors.puts("")
          [200, { "content-type" => "text/plain" }, ["ok"]]
        end
      when "/read-all"
        data = env["rack.input"].read
        if data.encoding == Encoding::BINARY
          [200, { "content-type" => "application/octet-stream" }, [data]]
        else
          [500, { "content-type" => "text/plain" }, ["unexpected encoding: #{data.encoding}"]]
        end
      when "/read-streaming"
        input = env["rack.input"]
        first_line = input.gets
        out_partial = (+"").b
        partial = input.read(5, out_partial)
        raise "partial buffer mismatch" unless partial.equal?(out_partial) && partial.encoding == Encoding::BINARY

        out_rest = (+"").b
        rest = input.read(nil, out_rest)
        raise "rest buffer mismatch" unless rest.equal?(out_rest) && rest.encoding == Encoding::BINARY

        combined = +"gets=#{first_line}|partial=#{partial}|rest=#{rest}"
        combined.force_encoding(Encoding::BINARY)
        [200, { "content-type" => "application/octet-stream" }, [combined]]
      when "/read-each"
        lines = []
        env["rack.input"].each { |line| lines << line }
        [200, { "content-type" => "application/octet-stream" }, [lines.join("+").b]]
      when "/dup-headers"
        summary = "cookie=#{env["HTTP_COOKIE"]}|custom=#{env["HTTP_X_CUSTOM"]}|" \
                  "ua=#{env["HTTP_USER_AGENT"]}|xff=#{env["HTTP_X_FORWARDED_FOR"]}"
        [200, { "content-type" => "text/plain" }, [summary]]
      when "/body-single"
        [200, { "content-type" => "text/plain" }, ["single-chunk"]]
      when "/body-multi"
        [200, { "content-type" => "text/plain" }, ["chunk1", ":", "chunk2", ":", "chunk3"]]
      when "/body-enum-200"
        [200, { "content-type" => "text/plain" }, CustomEnumerableBody.new(["alpha-", "beta"], tracker, "enum-200")]
      when "/body-enum-204"
        [204, {}, CustomEnumerableBody.new(["ignored"], tracker, "enum-204")]
      when "/body-enum-304"
        [304, {}, CustomEnumerableBody.new(["ignored"], tracker, "enum-304")]
      when "/body-enum-head"
        [200, { "content-type" => "text/plain" }, CustomEnumerableBody.new(["ignored"], tracker, "enum-head")]
      when "/body-closable-array"
        [200, { "content-type" => "text/plain" }, ClosableArray.new(["arr1-", "arr2"], tracker, "closable-array")]
      when "/multi-header"
        [200, { "content-type" => "text/plain", "set-cookie" => ["a=1", "b=2"] }, ["headers-ok"]]
      else
        [404, { "content-type" => "text/plain" }, ["not found"]]
      end
    end
  end

  def with_lint_server(mode:, fiber_scheduler:, workers: 2, probe_tracker: nil, tracker: nil)
    error_cache = Ferrox::Cache.new(max_entries: 100)
    inner = make_standard_inner_app(tracker: tracker)
    app = make_lint_app(error_cache, probe_tracker: probe_tracker, &inner)
    server = Ferrox::Server.new(
      app,
      host: "127.0.0.1",
      port: 0,
      workers: workers,
      mode: mode,
      fiber_scheduler: fiber_scheduler
    )
    server.start
    yield server, error_cache
    assert_equal 0, error_cache.size, "Expected no Rack::Lint errors, but recorded #{error_cache.size}"
  ensure
    server&.stop
    error_cache&.destroy
  end

  def raw_http_request(port, raw_bytes)
    TCPSocket.open("127.0.0.1", port) do |sock|
      sock.write(raw_bytes)
      sock.flush
      raw_response = sock.read
      head, body = raw_response.split("\r\n\r\n", 2)
      raise "Malformed HTTP response: #{raw_response.inspect}" unless head

      lines = head.split("\r\n")
      status_line = lines.shift
      status_code = status_line.split(" ", 3)[1].to_i

      headers = Hash.new { |h, k| h[k] = [] }
      lines.each do |line|
        name, val = line.split(":", 2)
        headers[name.downcase] << val.strip
      end

      [status_code, headers, body || ""]
    end
  end

  def assert_no_lint_500(code, headers, body)
    refute_equal 500, code, "Unexpected 500 (lint error: #{headers["x-lint-error"]&.first || body})"
  end

  public

  SERVER_MODES.each do |mode, fiber_scheduler|
    tag = "#{mode}_sched_#{fiber_scheduler}"

    define_method("test_http_methods_#{tag}") do
      with_lint_server(mode: mode, fiber_scheduler: fiber_scheduler) do |server, _errors|
        port = server.port

        Net::HTTP.start("127.0.0.1", port) do |http|
          res = http.get("/")
          assert_equal "200", res.code
          assert_equal "GET|/|", res.body

          res_qs = http.get("/echo?a=1&b=2")
          assert_equal "200", res_qs.code
          assert_equal "GET|/echo|a=1&b=2", res_qs.body

          res_enc = http.get("/hello%20world")
          assert_equal "200", res_enc.code
          assert_equal "GET|/hello%20world|", res_enc.body

          {
            Net::HTTP::Post => "POST",
            Net::HTTP::Put => "PUT",
            Net::HTTP::Patch => "PATCH",
            Net::HTTP::Delete => "DELETE",
            Net::HTTP::Options => "OPTIONS"
          }.each do |klass, method_name|
            req = klass.new("/method")
            req.body = "payload" if klass::REQUEST_HAS_BODY
            r = http.request(req)
            assert_equal "200", r.code, "Failed for #{method_name}"
            expected_body = klass::REQUEST_HAS_BODY ? "#{method_name}|/method||payload" : "#{method_name}|/method|"
            assert_equal expected_body, r.body
          end

          head_res = http.head("/method")
          assert_equal "200", head_res.code
          assert_nil head_res.body
        end

        code, headers, body = raw_http_request(
          port,
          "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nConnection: close\r\n\r\n"
        )
        assert_no_lint_500(code, headers, body)
        assert_equal 200, code
        assert_equal "OPTIONS|*|", body

        q_code, q_headers, q_body = raw_http_request(
          port,
          "QUERY /search HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nferrox"
        )
        assert_no_lint_500(q_code, q_headers, q_body)
        assert_equal 200, q_code
        assert_equal "QUERY|/search||ferrox", q_body
      end
    end

    define_method("test_empty_rack_input_and_rack_errors_#{tag}") do
      probe_tracker = Ferrox::Cache.new(max_entries: 20)

      with_lint_server(mode: mode, fiber_scheduler: fiber_scheduler, probe_tracker: probe_tracker) do |server, _errors|
        Net::HTTP.start("127.0.0.1", server.port) do |http|
          [Net::HTTP::Get, Net::HTTP::Post].each do |req_class|
            req = req_class.new("/empty")
            req["X-Probe-Raw-Input"] = "1"
            req["Content-Length"] = "0" if req_class == Net::HTTP::Post
            res = http.request(req)
            assert_equal "200", res.code, res.body
            assert_equal "ok", res.body
          end
        end

        assert_equal "ok", probe_tracker.read("raw:GET")
        assert_equal "ok", probe_tracker.read("raw:POST")
      end
    ensure
      probe_tracker&.destroy
    end

    define_method("test_content_length_and_chunked_rack_input_#{tag}") do
      with_lint_server(mode: mode, fiber_scheduler: fiber_scheduler) do |server, _errors|
        binary_payload = "line1\nline2\x00\xffline3".b

        Net::HTTP.start("127.0.0.1", server.port) do |http|
          req = Net::HTTP::Post.new("/read-all")
          req["Content-Type"] = "application/octet-stream"
          req.body = binary_payload
          res = http.request(req)
          assert_equal "200", res.code
          assert_equal binary_payload, res.body.b

          req2 = Net::HTTP::Post.new("/read-streaming")
          req2["Content-Type"] = "application/octet-stream"
          req2.body = binary_payload
          res2 = http.request(req2)
          assert_equal "200", res2.code
          assert_equal "gets=line1\n|partial=line2|rest=\x00\xffline3".b, res2.body.b

          req3 = Net::HTTP::Post.new("/read-each")
          req3["Content-Type"] = "application/octet-stream"
          req3.body = binary_payload
          res3 = http.request(req3)
          assert_equal "200", res3.code
          assert_equal "line1\n+line2\x00\xffline3".b, res3.body.b
        end

        chunked_req = +"POST /read-all HTTP/1.1\r\n"
        chunked_req << "Host: 127.0.0.1:#{server.port}\r\n"
        chunked_req << "Content-Type: application/octet-stream\r\n"
        chunked_req << "Transfer-Encoding: chunked\r\n"
        chunked_req << "Connection: close\r\n\r\n"
        chunked_req << "5\r\nhello\r\n"
        chunked_req << "7\r\n\x00\xffworld\r\n"
        chunked_req << "0\r\n\r\n"

        code, headers, body = raw_http_request(server.port, chunked_req)
        assert_no_lint_500(code, headers, body)
        assert_equal 200, code
        assert_equal "hello\x00\xffworld".b, body.b

        ext_chunked_req = +"POST /read-all HTTP/1.1\r\n"
        ext_chunked_req << "Host: 127.0.0.1:#{server.port}\r\n"
        ext_chunked_req << "Transfer-Encoding: chunked\r\n"
        ext_chunked_req << "Connection: close\r\n\r\n"
        ext_chunked_req << "4;ext=1\r\nping\r\n"
        ext_chunked_req << "0\r\nX-Trailer: done\r\n\r\n"

        c2, h2, b2 = raw_http_request(server.port, ext_chunked_req)
        assert_no_lint_500(c2, h2, b2)
        assert_equal 200, c2
        assert_equal "ping".b, b2.b
      end
    end

    define_method("test_duplicate_request_headers_#{tag}") do
      with_lint_server(mode: mode, fiber_scheduler: fiber_scheduler) do |server, _errors|
        raw_req = +"GET /dup-headers HTTP/1.1\r\n"
        raw_req << "Host: 127.0.0.1:#{server.port}\r\n"
        raw_req << "Cookie: a=1\r\n"
        raw_req << "Cookie: b=2\r\n"
        raw_req << "X-Custom: foo\r\n"
        raw_req << "X-Custom: bar\r\n"
        raw_req << "User-Agent: agent/1\r\n"
        raw_req << "User-Agent: agent/2\r\n"
        raw_req << "X-Forwarded-For: 10.0.0.1\r\n"
        raw_req << "X-Forwarded-For: 10.0.0.2\r\n"
        raw_req << "Connection: close\r\n\r\n"

        code, headers, body = raw_http_request(server.port, raw_req)
        assert_no_lint_500(code, headers, body)
        assert_equal 200, code
        expected = "cookie=a=1; b=2|custom=foo, bar|ua=agent/1, agent/2|xff=10.0.0.1, 10.0.0.2"
        assert_equal expected, body
      end
    end

    define_method("test_response_bodies_and_close_lifecycle_#{tag}") do
      tracker = Ferrox::Cache.new(max_entries: 50)

      with_lint_server(mode: mode, fiber_scheduler: fiber_scheduler, tracker: tracker) do |server, _errors|
        Net::HTTP.start("127.0.0.1", server.port) do |http|
          r_single = http.get("/body-single")
          assert_equal "200", r_single.code
          assert_equal "single-chunk", r_single.body

          r_multi = http.get("/body-multi")
          assert_equal "200", r_multi.code
          assert_equal "chunk1:chunk2:chunk3", r_multi.body

          r_enum200 = http.get("/body-enum-200")
          assert_equal "200", r_enum200.code
          assert_equal "alpha-beta", r_enum200.body
          assert_equal "each,close", tracker.read("enum-200")

          r_enum204 = http.get("/body-enum-204")
          assert_equal "204", r_enum204.code
          assert_equal "close", tracker.read("enum-204")

          r_enum304 = http.get("/body-enum-304")
          assert_equal "304", r_enum304.code
          assert_equal "close", tracker.read("enum-304")

          r_head = http.head("/body-enum-head")
          assert_equal "200", r_head.code
          assert_nil r_head.body
          assert_equal "close", tracker.read("enum-head")

          r_arr = http.get("/body-closable-array")
          assert_equal "200", r_arr.code
          assert_equal "arr1-arr2", r_arr.body
          assert_equal "close", tracker.read("closable-array")
        end
      end
    ensure
      tracker&.destroy
    end

    define_method("test_response_headers_multivalue_and_newline_#{tag}") do
      # 1. Array multi-value response headers through Rack::Lint
      with_lint_server(mode: mode, fiber_scheduler: fiber_scheduler) do |server, _errors|
        code, headers, body = raw_http_request(
          server.port,
          "GET /multi-header HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\nConnection: close\r\n\r\n"
        )
        assert_no_lint_500(code, headers, body)
        assert_equal 200, code
        assert_equal ["a=1", "b=2"], headers["set-cookie"]
        assert_equal "headers-ok", body
      end

      # 2. Rack 3 Rack::Lint rejects \n in header values with LintError
      lint_error_cache = Ferrox::Cache.new(max_entries: 10)
      lint_app = make_lint_app(lint_error_cache) do |_env|
        [200, { "content-type" => "text/plain", "x-newline" => "first\nsecond" }, ["bad"]]
      end
      lint_server = Ferrox::Server.new(
        lint_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: fiber_scheduler
      ).start
      begin
        code, headers, _body = raw_http_request(
          lint_server.port,
          "GET / HTTP/1.1\r\nHost: 127.0.0.1:#{lint_server.port}\r\nConnection: close\r\n\r\n"
        )
        assert_equal 500, code
        assert_equal 1, lint_error_cache.size
        assert_includes headers["x-lint-error"].first, "invalid header value"
      ensure
        lint_server&.stop
        lint_error_cache&.destroy
      end

      # 3. Raw Ferrox::Server splits \n-separated header values into separate wire headers
      raw_app = Ractor.shareable_proc do |_env|
        [200, { "content-type" => "text/plain", "x-newline" => "first\nsecond" }, ["split-ok"]]
      end
      raw_server = Ferrox::Server.new(
        raw_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: fiber_scheduler
      ).start
      begin
        code, headers, body = raw_http_request(
          raw_server.port,
          "GET / HTTP/1.1\r\nHost: 127.0.0.1:#{raw_server.port}\r\nConnection: close\r\n\r\n"
        )
        assert_equal 200, code
        assert_equal ["first", "second"], headers["x-newline"]
        assert_equal "split-ok", body
      ensure
        raw_server&.stop
      end
    end

    define_method("test_rack_input_full_lint_contract_#{tag}") do
      lint_errors = Ferrox::Cache.new(max_entries: 10)
      input_app = make_lint_app(lint_errors) do |env|
        input = env["rack.input"]
        case env["PATH_INFO"]
        when "/empty-input"
          r0 = input.read(0)
          buf = +"stale"
          r0_buf = input.read(0, buf)
          r_all = input.read
          buf2 = +"stale"
          r_nil_buf = input.read(nil, buf2)
          r_eof = input.read(4)
          buf3 = +"stale"
          r_eof_buf = input.read(4, buf3)
          g = input.gets
          items = []
          input.each { |line| items << line }
          input.close
          summary = [
            r0 == "" && r0.encoding == Encoding::BINARY,
            r0_buf.equal?(buf) && buf.empty? && buf.encoding == Encoding::BINARY,
            r_all == "" && r_all.encoding == Encoding::BINARY,
            r_nil_buf.equal?(buf2) && buf2.empty? && buf2.encoding == Encoding::BINARY,
            r_eof.nil?,
            r_eof_buf.nil? && buf3.empty? && buf3.encoding == Encoding::BINARY,
            g.nil?,
            items.empty?
          ].all?
          [200, { "content-type" => "text/plain" }, ["empty=#{summary}"]]
        when "/string-input"
          r0 = input.read(0)
          buf0 = +"stale"
          r0_buf = input.read(0, buf0)
          first = input.read(5)
          buf1 = +""
          second = input.read(6, buf1)
          g = input.gets
          lines = []
          input.each { |line| lines << line }
          tail = input.read
          eof_nil = input.read(4)
          buf_eof = +"stale"
          eof_buf = input.read(4, buf_eof)
          input.close
          ok = [
            r0 == "" && r0.encoding == Encoding::BINARY,
            r0_buf.equal?(buf0) && buf0.empty? && buf0.encoding == Encoding::BINARY,
            first == "line1".b && first.encoding == Encoding::BINARY,
            second.equal?(buf1) && buf1 == "\nline2".b && buf1.encoding == Encoding::BINARY,
            g == "\n".b,
            lines == ["last".b],
            tail == "".b,
            eof_nil.nil?,
            eof_buf.nil? && buf_eof.empty? && buf_eof.encoding == Encoding::BINARY
          ].all?
          [200, { "content-type" => "text/plain" }, ["string=#{ok}"]]
        else
          [404, { "content-type" => "text/plain" }, ["not-found"]]
        end
      end

      server = Ferrox::Server.new(
        input_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: mode,
        fiber_scheduler: fiber_scheduler
      ).start
      begin
        code, headers, body = raw_http_request(
          server.port,
          "GET /empty-input HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\nConnection: close\r\n\r\n"
        )
        assert_no_lint_500(code, headers, body)
        assert_equal 200, code
        assert_equal "empty=true", body

        payload = "line1\nline2\nlast"
        code2, headers2, body2 = raw_http_request(
          server.port,
          "POST /string-input HTTP/1.1\r\nHost: 127.0.0.1:#{server.port}\r\nContent-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n#{payload}"
        )
        assert_no_lint_500(code2, headers2, body2)
        assert_equal 200, code2
        assert_equal "string=true", body2
        assert_equal 0, lint_errors.size
      ensure
        server&.stop
        lint_errors&.destroy
      end
    end
  end
end
