# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "json"
require "net/http"
require "rackup/handler/ferrox"
require "socket"
require "tmpdir"

class AccessLogTest < Minitest::Test
  H2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

  def wait_for_file_lines(path, expected_count, timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      if File.exist?(path)
        lines = File.readlines(path, chomp: true).reject(&:empty?)
        return lines if lines.size >= expected_count
      end
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep 0.01
    end
    File.exist?(path) ? File.readlines(path, chomp: true).reject(&:empty?) : []
  end

  def hpack_int(val, prefix_bits, prefix_mask)
    max = (1 << prefix_bits) - 1
    if val < max
      [prefix_mask | val].pack("C")
    else
      bytes = [prefix_mask | max]
      v = val - max
      while v >= 128
        bytes << ((v & 0x7f) | 0x80)
        v >>= 7
      end
      bytes << v
      bytes.pack("C*")
    end
  end

  def encode_hpack_header(name, value)
    "\x00".b + hpack_int(name.bytesize, 7, 0) + name.b + hpack_int(value.bytesize, 7, 0) + value.b
  end

  def h2_frame(type, flags, stream_id, payload)
    [payload.bytesize >> 16, payload.bytesize & 0xffff, type, flags, stream_id & 0x7fff_ffff]
      .pack("CnCCN") + payload.b
  end

  def read_h2_frame(sock)
    hdr = sock.read(9)
    return nil unless hdr && hdr.bytesize == 9

    hi, lo, type, flags, sid = hdr.unpack("CnCCN")
    len = (hi << 16) | lo
    payload = len.positive? ? sock.read(len) : (+"").b
    [type, flags, sid & 0x7fff_ffff, payload]
  end

  def send_h2c_get(port, path, headers: {})
    TCPSocket.open("127.0.0.1", port) do |sock|
      sock.write(H2_PREFACE)
      sock.write(h2_frame(4, 0, 0, "".b))
      hdr_block = encode_hpack_header(":method", "GET") +
                  encode_hpack_header(":path", path) +
                  encode_hpack_header(":scheme", "http") +
                  encode_hpack_header(":authority", "127.0.0.1:#{port}")
      headers.each { |k, v| hdr_block << encode_hpack_header(k.downcase, v) }
      sock.write(h2_frame(1, 0x05, 1, hdr_block))
      sock.flush

      body = (+"").b
      loop do
        frame = read_h2_frame(sock)
        break unless frame

        type, flags, sid, payload = frame
        if type == 4 && (flags & 0x01).zero?
          sock.write(h2_frame(4, 0x01, 0, "".b))
          sock.flush
        elsif type == 0 && sid == 1
          body << payload
          break if (flags & 0x01) != 0
        elsif type == 1 && sid == 1 && (flags & 0x01) != 0
          break
        end
      end
      sock.write(h2_frame(7, 0, 0, [1, 0].pack("NN")))
      sock.flush
      body
    end
  end

  def test_configuration_cli_and_rackup_access_log_options
    cfg = Ferrox::Configuration.new do
      access_log "/tmp/ferrox-test.access.log", format: :combined
    end
    h = cfg.to_h
    assert_equal "/tmp/ferrox-test.access.log", h[:access_log]
    assert_equal :combined, h[:access_log_format]

    cfg2 = Ferrox::Configuration.new do
      access_log :stdout
      access_log_format :clf
    end
    assert_equal "stdout", cfg2.to_h[:access_log]
    assert_equal :clf, cfg2.to_h[:access_log_format]

    cli_opts = Ferrox::CLI.parse(%w[--access-log /tmp/cli.log --access-log-format text config.ru], {})
    assert_equal "/tmp/cli.log", cli_opts[:access_log]
    assert_equal :text, cli_opts[:access_log_format]

    rackup_mapped = Rackup::Handler::Ferrox.send(
      :map_options,
      access_log: "stderr",
      access_log_format: "json",
      config_file: "/nonexistent/ferrox.rb"
    )
    assert_equal "stderr", rackup_mapped[:access_log]
    assert_equal :json, rackup_mapped[:access_log_format]

    assert_raises(ArgumentError) { Ferrox::Configuration.validate_access_log_format(:xml) }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_access_log(:invalid) }
    assert_raises(ArgumentError) do
      Ferrox::Server.new(
        Ractor.shareable_proc { |_e| [200, {}, ["ok"]] },
        access_log: "/tmp/x.log",
        access_log_format: :bogus
      )
    end
  end

  def test_json_access_log_fields_and_timings_across_modes_and_protocols
    Dir.mktmpdir("ferrox-access-json") do |dir|
      log_path = File.join(dir, "access.jsonl")
      file_path = File.join(dir, "payload.bin")
      File.write(file_path, "sendfile-body-12345") # 19 bytes

      app = Ractor.shareable_proc do |env|
        case env["PATH_INFO"]
        when "/hello"
          [200, { "content-type" => "text/plain" }, ["hello-world"]] # 11 bytes
        when "/empty"
          [204, {}, []]
        when "/file"
          [200, { "content-type" => "application/octet-stream" }, File.open(env["QUERY_STRING"], "rb")]
        when "/stream"
          body = Object.new
          def body.each
            yield "chunk-one-"
            yield "chunk-two"
          end
          [200, { "content-type" => "text/plain" }, body]
        when "/partial-stream"
          [
            200,
            {
              "content-type" => "text/plain",
              "rack.hijack" => ->(stream) { stream.write("part-a-"); stream.write("part-b"); stream.close }
            },
            []
          ]
        else
          [404, {}, ["nope"]]
        end
      end

      %i[ractor threaded].each do |mode|
        File.delete(log_path) if File.exist?(log_path)
        server = Ferrox::Server.new(
          app,
          host: "127.0.0.1",
          port: 0,
          workers: 2,
          mode: mode,
          access_log: log_path,
          access_log_format: :json
        ).start

        # 1. GET with query string, X-Request-Id, User-Agent
        Net::HTTP.start("127.0.0.1", server.port) do |http|
          req = Net::HTTP::Get.new("/hello?foo=bar&n=1")
          req["X-Request-Id"] = "req-#{mode}-001"
          req["User-Agent"] = "FerroxSuite/0.7"
          res = http.request(req)
          assert_equal "200", res.code
          assert_equal "hello-world", res.body

          # 2. 204 No Content -> 0 bytes
          res204 = http.request(Net::HTTP::Get.new("/empty"))
          assert_equal "204", res204.code

          # 3. HEAD -> 0 bytes
          res_head = http.request(Net::HTTP::Head.new("/hello"))
          assert_equal "200", res_head.code

          # 4. sendfile
          res_file = http.request(Net::HTTP::Get.new("/file?#{file_path}"))
          assert_equal "200", res_file.code
          assert_equal 19, res_file.body.bytesize

          # 5. chunked streaming (stream_write_nonblock in :ractor, stream_write in :threaded)
          res_stream = http.request(Net::HTTP::Get.new("/stream"))
          assert_equal "200", res_stream.code
          assert_equal "chunk-one-chunk-two", res_stream.body

          # 6. partial hijack ResponseStream
          res_pstream = http.request(Net::HTTP::Get.new("/partial-stream"))
          assert_equal "200", res_pstream.code
          assert_equal "part-a-part-b", res_pstream.body
        end

        # 7. HTTP/2 h2c
        h2_body = send_h2c_get(
          server.port,
          "/hello?from=h2c",
          headers: { "x-request-id" => "h2-#{mode}", "user-agent" => "H2SpecClient/1" }
        )
        assert_equal "hello-world", h2_body

        # Stop flushes and closes the async logger cleanly
        server.stop
        server = nil

        lines = File.readlines(log_path, chomp: true)
        assert_equal 7, lines.size, "mode=#{mode} expected 7 log lines, got #{lines.inspect}"
        records = lines.map { |l| JSON.parse(l) }

        r_hello = records.find { |r| r["request_id"] == "req-#{mode}-001" }
        refute_nil r_hello
        assert_match(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\z/, r_hello["ts"])
        assert_equal "127.0.0.1", r_hello["remote_addr"]
        assert_equal "GET", r_hello["method"]
        assert_equal "/hello", r_hello["path"]
        assert_equal "foo=bar&n=1", r_hello["query"]
        assert_equal "HTTP/1.1", r_hello["protocol"]
        assert_equal "http", r_hello["scheme"]
        assert_equal 200, r_hello["status"]
        assert_equal 11, r_hello["bytes"]
        assert_operator r_hello["duration_ms"], :>=, 0.0
        assert_operator r_hello["queue_wait_ms"], :>=, 0.0
        assert_equal "FerroxSuite/0.7", r_hello["user_agent"]

        r204 = records.find { |r| r["path"] == "/empty" }
        assert_equal 204, r204["status"]
        assert_equal 0, r204["bytes"]

        r_head = records.find { |r| r["method"] == "HEAD" }
        assert_equal 200, r_head["status"]
        assert_equal 0, r_head["bytes"]

        r_file = records.find { |r| r["path"] == "/file" }
        assert_equal 200, r_file["status"]
        assert_equal 19, r_file["bytes"]

        r_stream = records.find { |r| r["path"] == "/stream" }
        assert_equal 200, r_stream["status"]
        assert_equal 19, r_stream["bytes"]

        r_pstream = records.find { |r| r["path"] == "/partial-stream" }
        assert_equal 200, r_pstream["status"]
        assert_equal 13, r_pstream["bytes"]

        r_h2 = records.find { |r| r["request_id"] == "h2-#{mode}" }
        refute_nil r_h2
        assert_equal "HTTP/2", r_h2["protocol"]
        assert_equal "from=h2c", r_h2["query"]
        assert_equal 11, r_h2["bytes"]
        assert_equal "H2SpecClient/1", r_h2["user_agent"]
      ensure
        server&.stop
      end
    end
  end

  def test_clf_combined_and_text_formats_and_cors_preflight_and_proxy_v2
    Dir.mktmpdir("ferrox-access-formats") do |dir|
      app = Ractor.shareable_proc do |env|
        body = "ip=#{env['REMOTE_ADDR']}"
        [200, { "content-type" => "text/plain" }, [body]]
      end

      %i[clf combined text].each do |fmt|
        log_path = File.join(dir, "access-#{fmt}.log")
        server = Ferrox::Server.new(
          app,
          host: "127.0.0.1",
          port: 0,
          workers: 2,
          access_log: log_path,
          access_log_format: fmt
        ).start

        Net::HTTP.start("127.0.0.1", server.port) do |http|
          req = Net::HTTP::Get.new("/items?page=3")
          req["User-Agent"] = 'Quoted"Agent/2.0'
          req["Referer"] = "https://portal.ferrox.dev/home"
          req["X-Request-Id"] = "trace-77"
          res = http.request(req)
          assert_equal "200", res.code
        end
        server.stop

        lines = File.readlines(log_path, chomp: true)
        assert_equal 1, lines.size
        line = lines[0]
        case fmt
        when :clf
          assert_match(%r{\A127\.0\.0\.1 - - \[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} \+0000\] "GET /items\?page=3 HTTP/1\.1" 200 12\z}, line)
        when :combined
          assert_includes line, '"GET /items?page=3 HTTP/1.1" 200 12 "https://portal.ferrox.dev/home" "Quoted\\"Agent/2.0"'
        when :text
          assert_match(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z 127\.0\.0\.1 GET \/items\?page=3 HTTP\/1\.1 200 12B \d+\.\d{3}ms \(q=\d+\.\d{3}ms\) req_id=trace-77\z/, line)
        end
      end

      # Pre-Rack CORS OPTIONS preflight + PROXY Protocol v2 real IP
      preflight_log = File.join(dir, "preflight-proxy.jsonl")
      ruby_calls = 0
      cors_app = proc do |env|
        ruby_calls += 1
        [200, { "content-type" => "text/plain" }, [env["REMOTE_ADDR"]]]
      end
      srv = Ferrox::Server.new(
        cors_app,
        host: "127.0.0.1",
        port: 0,
        workers: 1,
        mode: :threaded,
        proxy_protocol: :v2,
        cors: [{ origins: ["https://app.example.com"], methods: %w[GET POST] }],
        access_log: preflight_log,
        access_log_format: :json
      ).start

      v2_hdr = "\r\n\r\n\0\r\nQUIT\n".b +
               [0x21, 0x11, 12].pack("CCn") +
               [198, 51, 100, 99, 127, 0, 0, 1].pack("C8") +
               [42424, srv.port].pack("nn")

      TCPSocket.open("127.0.0.1", srv.port) do |sock|
        sock.write(
          "#{v2_hdr}" \
          "OPTIONS /api/v1/data?x=1 HTTP/1.1\r\n" \
          "Host: 127.0.0.1\r\n" \
          "Origin: https://app.example.com\r\n" \
          "Access-Control-Request-Method: POST\r\n" \
          "X-Request-Id: cors-pre-1\r\n" \
          "Connection: close\r\n\r\n"
        )
        sock.flush
        resp = sock.read
        assert_includes resp, "204 No Content"
      end
      assert_equal 0, ruby_calls, "CORS preflight should bypass Ruby yet still log"
      srv.stop

      rec = JSON.parse(File.readlines(preflight_log, chomp: true).first)
      assert_equal "198.51.100.99", rec["remote_addr"]
      assert_equal "OPTIONS", rec["method"]
      assert_equal "/api/v1/data", rec["path"]
      assert_equal "x=1", rec["query"]
      assert_equal 204, rec["status"]
      assert_equal 0, rec["bytes"]
      assert_equal "cors-pre-1", rec["request_id"]
    end
  end

  def test_reopen_logs_on_logrotate_and_multiprocess_concurrent_access_logs
    Dir.mktmpdir("ferrox-access-rotate") do |dir|
      log_path = File.join(dir, "app.access.jsonl")
      rotated_path = File.join(dir, "app.access.jsonl.1")

      app = Ractor.shareable_proc do |env|
        [200, { "content-type" => "text/plain" }, ["pid=#{Process.pid} path=#{env['PATH_INFO']}"]]
      end

      # Part A: Single-process logrotate via reopen_logs
      single = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        workers: 2,
        access_log: log_path,
        access_log_format: :json
      ).start

      r1 = Net::HTTP.get_response(URI("http://127.0.0.1:#{single.port}/before-rotate"))
      assert_equal "200", r1.code
      before_lines = wait_for_file_lines(log_path, 1)
      assert_equal 1, before_lines.size
      assert_equal "/before-rotate", JSON.parse(before_lines[0])["path"]

      File.rename(log_path, rotated_path)
      assert_equal true, single.reopen_logs
      assert File.exist?(log_path), "reopen_logs should recreate log file at original path"

      r2 = Net::HTTP.get_response(URI("http://127.0.0.1:#{single.port}/after-rotate"))
      assert_equal "200", r2.code
      after_lines = wait_for_file_lines(log_path, 1)
      single.stop
      single = nil

      assert_equal 1, after_lines.size
      assert_equal "/after-rotate", JSON.parse(after_lines[0])["path"]
      assert_equal 1, File.readlines(rotated_path, chomp: true).size

      # Part B: Multiprocess concurrent access logging + SIGHUP reopen_logs
      File.delete(log_path) if File.exist?(log_path)
      File.delete(rotated_path) if File.exist?(rotated_path)
      cluster = Ferrox::Server.new(
        app,
        host: "127.0.0.1",
        port: 0,
        processes: 2,
        workers: 2,
        access_log: log_path,
        access_log_format: :json
      ).start

      threads = 4.times.map do |t|
        Thread.new do
          Net::HTTP.start("127.0.0.1", cluster.port) do |http|
            10.times do |i|
              res = http.get("/cluster-#{t}-#{i}")
              raise "unexpected #{res.code}" unless res.code == "200"
            end
          end
        end
      end
      threads.each(&:join)

      pre_lines = wait_for_file_lines(log_path, 40)
      assert_equal 40, pre_lines.size
      pre_lines.each { |line| assert_equal 200, JSON.parse(line)["status"] }

      File.rename(log_path, rotated_path)
      assert_equal true, cluster.reopen_logs
      sleep 0.15

      res_post = Net::HTTP.get_response(URI("http://127.0.0.1:#{cluster.port}/post-hup"))
      assert_equal "200", res_post.code
      post_lines = wait_for_file_lines(log_path, 1)
      cluster.stop
      cluster = nil

      assert_equal 1, post_lines.size
      assert_equal "/post-hup", JSON.parse(post_lines[0])["path"]
    ensure
      single&.stop
      cluster&.stop
    end
  end
end
