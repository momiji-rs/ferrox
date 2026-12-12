#!/usr/bin/env ruby
# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__)) unless $LOAD_PATH.include?(File.expand_path("../lib", __dir__))

require "ferrox"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "openssl"
require "rbconfig"
require "securerandom"
require "set"
require "socket"
require "tmpdir"

module Ferrox
  # Mixed-protocol soak and chaos harness verifying HTTP/1.1, h2c/h2, TLS, streaming SSE,
  # WebSockets, large tempfile-spilling uploads, PROXY Protocol v2, phased_restart,
  # fork_worker refork, and live scaling under leak assertions.
  module SoakHarness
    V2_SIG = "\r\n\r\n\0\r\nQUIT\n".b
    H2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".b

    def self.parse_args(argv)
      opts = {
        duration: 15.0,
        mode: :ractor,
        processes: 2,
        workers: 2,
        fork_worker: false,
        tls: false,
        chaos_interval: 1.2,
        max_fd_delta: 16,
        max_rss_growth_mb: 96.0,
        json_out: nil,
        quiet: false,
        help: false
      }
      i = 0
      while i < argv.length
        arg = argv[i]
        i += 1
        case arg
        when "-h", "--help"
          opts[:help] = true
        when "--fork-worker"
          opts[:fork_worker] = true
        when "--no-fork-worker"
          opts[:fork_worker] = false
        when "--tls"
          opts[:tls] = true
        when "--no-tls"
          opts[:tls] = false
        when "--quiet", "-q"
          opts[:quiet] = true
        when "--duration"
          opts[:duration] = Float(argv[i])
          i += 1
        when "--mode"
          opts[:mode] = argv[i].to_sym
          i += 1
        when "--processes"
          opts[:processes] = Integer(argv[i], 10)
          i += 1
        when "--workers"
          opts[:workers] = Integer(argv[i], 10)
          i += 1
        when "--chaos-interval"
          opts[:chaos_interval] = Float(argv[i])
          i += 1
        when "--max-fd-delta"
          opts[:max_fd_delta] = Integer(argv[i], 10)
          i += 1
        when "--max-rss-growth-mb"
          opts[:max_rss_growth_mb] = Float(argv[i])
          i += 1
        when "--json-out"
          opts[:json_out] = argv[i]
          i += 1
        else
          if arg.start_with?("--duration=")
            opts[:duration] = Float(arg.split("=", 2)[1])
          elsif arg.start_with?("--mode=")
            opts[:mode] = arg.split("=", 2)[1].to_sym
          elsif arg.start_with?("--processes=")
            opts[:processes] = Integer(arg.split("=", 2)[1], 10)
          elsif arg.start_with?("--workers=")
            opts[:workers] = Integer(arg.split("=", 2)[1], 10)
          elsif arg.start_with?("--chaos-interval=")
            opts[:chaos_interval] = Float(arg.split("=", 2)[1])
          elsif arg.start_with?("--max-fd-delta=")
            opts[:max_fd_delta] = Integer(arg.split("=", 2)[1], 10)
          elsif arg.start_with?("--max-rss-growth-mb=")
            opts[:max_rss_growth_mb] = Float(arg.split("=", 2)[1])
          elsif arg.start_with?("--json-out=")
            opts[:json_out] = arg.split("=", 2)[1]
          else
            raise ArgumentError, "unknown option: #{arg}"
          end
        end
      end
      opts
    end

    def self.help_text
      <<~HELP
        Usage: script/soak.rb [options]
            --duration SEC          Soak run duration in seconds (default: 15.0)
            --mode ractor|threaded  Worker concurrency mode (default: ractor)
            --processes N           Master worker process count (default: 2)
            --workers N             Workers per process (default: 2)
            --[no-]fork-worker      Use fork_worker=0 + POST /refork chaos instead of phased-restart
            --[no-]tls              Enable TLS + ALPN h2 + handshake drop chaos
            --chaos-interval SEC    Interval between phased-restart / refork / scale ops (default: 1.2)
            --max-fd-delta N        Max allowed post-cooldown open FD delta (default: 16)
            --max-rss-growth-mb MB  Max allowed post-cooldown cluster RSS growth in MiB (default: 96.0)
            --json-out PATH         Write JSON soak summary to PATH
            --quiet, -q             Suppress progress output
        -h, --help                  Show this help message
      HELP
    end

    def self.generate_self_signed_cert(dir)
      key = OpenSSL::PKey::RSA.new(2048)
      cert = OpenSSL::X509::Certificate.new
      cert.version = 2
      cert.serial = SecureRandom.random_number(1..2**62)
      cert.subject = OpenSSL::X509::Name.parse("/CN=127.0.0.1")
      cert.issuer = cert.subject
      cert.public_key = key.public_key
      cert.not_before = Time.now - 3600
      cert.not_after = Time.now + 86_400

      ef = OpenSSL::X509::ExtensionFactory.new
      ef.subject_certificate = cert
      ef.issuer_certificate = cert
      cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
      cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1,DNS:localhost", false))
      cert.sign(key, OpenSSL::Digest.new("SHA256"))

      cert_path = File.join(dir, "soak_cert.pem")
      key_path = File.join(dir, "soak_key.pem")
      File.write(cert_path, cert.to_pem)
      File.write(key_path, key.to_pem)
      [cert_path, key_path]
    end

    def self.count_open_fds(pids)
      live = Array(pids).compact.select { |p| p > 0 }.uniq
      return nil if live.empty?

      if File.directory?("/proc/#{live.first}/fd")
        total = 0
        live.each do |pid|
          dir = "/proc/#{pid}/fd"
          total += Dir.children(dir).size if File.directory?(dir)
        rescue Errno::ENOENT, Errno::EACCES
          nil
        end
        return total
      end

      out, status = Open3.capture2("lsof", "-n", "-P", "-w", "-p", live.join(","), "-Fn")
      return nil unless status.success?

      out.each_line.count { |line| line.start_with?("f") }
    rescue StandardError
      nil
    end

    def self.process_alive?(pid)
      Process.kill(0, pid)
      true
    rescue Errno::ESRCH
      false
    rescue Errno::EPERM
      true
    end

    def self.encode_v2_ipv4(src_ip, src_port, dst_ip, dst_port)
      payload = src_ip.split(".").map(&:to_i).pack("C4") +
                dst_ip.split(".").map(&:to_i).pack("C4") +
                [src_port, dst_port].pack("nn")
      V2_SIG + [0x21, 0x11, payload.bytesize].pack("CCn") + payload
    end

    def self.h2_frame(ftype, flags, stream_id, payload = "".b)
      len = payload.bytesize
      [len >> 16, (len >> 8) & 0xff, len & 0xff, ftype, flags, stream_id & 0x7fffffff].pack("CCCcCN").b + payload.b
    end

    def self.encode_h2_str(str)
      b = str.b
      [b.bytesize].pack("C") + b
    end

    def self.encode_h2_headers(method:, path:, scheme:, authority:)
      (+"").b +
        "\x10".b + encode_h2_str(":method") + encode_h2_str(method) +
        "\x10".b + encode_h2_str(":path") + encode_h2_str(path) +
        "\x10".b + encode_h2_str(":scheme") + encode_h2_str(scheme) +
        "\x10".b + encode_h2_str(":authority") + encode_h2_str(authority)
    end

    def self.read_h2_frame(io, timeout: 4.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      hdr = (+"").b
      while hdr.bytesize < 9
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "Timed out reading h2 header" if rem <= 0

        begin
          hdr << io.read_nonblock(9 - hdr.bytesize)
        rescue IO::WaitReadable, IO::WaitWritable
          IO.select([io], nil, nil, rem)
        end
      end
      b0, b1, b2, ftype, flags, sid = hdr.unpack("CCCCCN")
      len = (b0 << 16) | (b1 << 8) | b2
      sid &= 0x7fffffff
      payload = (+"").b
      while payload.bytesize < len
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "Timed out reading h2 payload" if rem <= 0

        begin
          payload << io.read_nonblock(len - payload.bytesize)
        rescue IO::WaitReadable, IO::WaitWritable
          IO.select([io], nil, nil, rem)
        end
      end
      [ftype, flags, sid, payload]
    end

    def self.read_http1_response(io, timeout: 5.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      buf = (+"").b
      until buf.include?("\r\n\r\n")
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "Timed out reading HTTP/1.1 headers" if rem <= 0

        begin
          buf << io.read_nonblock(4096)
        rescue IO::WaitReadable, IO::WaitWritable
          IO.select([io], nil, nil, rem)
        end
      end
      head, rest = buf.split("\r\n\r\n", 2)
      status = head[/\AHTTP\/1\.[01]\s+(\d{3})/, 1].to_i
      if head.match?(/transfer-encoding:\s*chunked/i)
        body = (+"").b
        loop do
          until rest.include?("\r\n")
            rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            raise "Timed out reading chunk size" if rem <= 0

            begin
              rest << io.read_nonblock(4096)
            rescue IO::WaitReadable, IO::WaitWritable
              IO.select([io], nil, nil, rem)
            end
          end
          size_line, after = rest.split("\r\n", 2)
          chunk_len = size_line.split(";", 2).first.to_i(16)
          if chunk_len.zero?
            while after.bytesize < 2
              rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
              raise "Timed out reading final chunk CRLF" if rem <= 0

              begin
                after << io.read_nonblock(64)
              rescue IO::WaitReadable, IO::WaitWritable
                IO.select([io], nil, nil, rem)
              end
            end
            break
          end
          needed = chunk_len + 2
          while after.bytesize < needed
            rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            raise "Timed out reading chunk body" if rem <= 0

            begin
              after << io.read_nonblock(65_536)
            rescue IO::WaitReadable, IO::WaitWritable
              IO.select([io], nil, nil, rem)
            end
          end
          body << after.byteslice(0, chunk_len)
          rest = after.byteslice(needed, after.bytesize - needed)
        end
        [status, head, body]
      else
        cl = head[/content-length:\s*(\d+)/i, 1]&.to_i || 0
        while rest.bytesize < cl
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise "Timed out reading HTTP/1.1 body" if rem <= 0

          begin
            rest << io.read_nonblock(65_536)
          rescue IO::WaitReadable, IO::WaitWritable
            IO.select([io], nil, nil, rem)
          end
        end
        [status, head, rest.byteslice(0, cl)]
      end
    end

    def self.ws_masked_frame(opcode, payload, fin: true)
      data = payload.b
      mask = [0x21, 0x43, 0x65, 0x87]
      out = (+"").b
      out << ((fin ? 0x80 : 0x00) | (opcode & 0x0f))
      len = data.bytesize
      if len <= 125
        out << (0x80 | len)
      elsif len <= 65_535
        out << (0x80 | 126) << [len].pack("n")
      else
        out << (0x80 | 127) << [len].pack("Q>")
      end
      out << mask.pack("C4")
      len.times { |idx| out << (data.getbyte(idx) ^ mask[idx & 3]) }
      out
    end

    def self.ws_read_frame(sock, timeout: 4.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      hdr = (+"").b
      while hdr.bytesize < 2
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "Timed out reading WS frame" if rem <= 0

        begin
          hdr << sock.read_nonblock(2 - hdr.bytesize)
        rescue IO::WaitReadable
          IO.select([sock], nil, nil, rem)
        end
      end
      b0, b1 = hdr.unpack("CC")
      opcode = b0 & 0x0f
      len = b1 & 0x7f
      if len == 126
        ext = (+"").b
        while ext.bytesize < 2
          ext << sock.readpartial(2 - ext.bytesize)
        end
        len = ext.unpack1("n")
      elsif len == 127
        ext = (+"").b
        while ext.bytesize < 8
          ext << sock.readpartial(8 - ext.bytesize)
        end
        len = ext.unpack1("Q>")
      end
      payload = (+"").b
      while payload.bytesize < len
        payload << sock.readpartial(len - payload.bytesize)
      end
      [opcode, payload]
    end

    def self.control_request(port, method, path, token)
      uri = URI("http://127.0.0.1:#{port}#{path}")
      req = case method
            when :get then Net::HTTP::Get.new(uri)
            when :post then Net::HTTP::Post.new(uri)
            else raise ArgumentError, "unsupported method: #{method}"
            end
      req["Authorization"] = "Bearer #{token}"
      Net::HTTP.start("127.0.0.1", port, open_timeout: 3, read_timeout: 5) { |http| http.request(req) }
    end

    def self.cluster_rss_bytes(stats)
      master_rss = stats["rss_bytes"].to_i
      children_rss = Array(stats["children"]).sum { |c| c["rss_bytes"].to_i }
      master_rss + children_rss
    end

    def self.run(**user_opts)
      opts = parse_args([])
      user_opts.each { |k, v| opts[k.to_sym] = v }

      root = File.expand_path("..", __dir__)
      lib_dir = File.join(root, "lib")
      token = SecureRandom.hex(16)
      errors = []
      err_mu = Mutex.new
      record_error = lambda do |label, err|
        msg = err.is_a?(Exception) ? "#{label}: #{err.class}: #{err.message}" : "#{label}: #{err}"
        err_mu.synchronize { errors << msg }
      end

      counts = Hash.new(0)
      cnt_mu = Mutex.new
      inc = ->(key, n = 1) { cnt_mu.synchronize { counts[key] += n } }

      observed_pids = Set.new
      pid_mu = Mutex.new

      Dir.mktmpdir("ferrox-soak-") do |work_dir|
        tmp_dir = File.join(work_dir, "tmp")
        FileUtils.mkdir_p(tmp_dir)
        state_file = File.join(work_dir, "ferrox.state")
        ready_tmp = File.join(work_dir, "ready.tmp")
        ready_file = File.join(work_dir, "ready.json")
        script_path = File.join(work_dir, "soak_server.rb")

        tls_cert = nil
        tls_key = nil
        binds = if opts[:tls]
          tls_cert, tls_key = generate_self_signed_cert(work_dir)
          ["tcp://127.0.0.1:0"]
        else
          ["tcp://127.0.0.1:0", "tcp://127.0.0.1:0?proxy_protocol=v2"]
        end

        File.write(script_path, <<~RUBY)
          require "json"
          require "ferrox"

          class SoakWsHandler
            def on_message(ws, data)
              ws.write("echo:\#{data}")
            end
          end

          ws_handler = Ractor.make_shareable(SoakWsHandler.new)

          app = Ractor.shareable_proc do |env|
            case env["PATH_INFO"]
            when "/fast"
              [200, { "content-type" => "text/plain" }, ["ok:\#{Process.pid}"]]
            when "/slow"
              sleep 0.03
              [200, { "content-type" => "text/plain" }, ["slow:\#{Process.pid}"]]
            when "/upload"
              data = env["rack.input"].read
              [200, { "content-type" => "text/plain" }, ["bytes=\#{data.bytesize}"]]
            when "/sse"
              stream_body = proc do |stream|
                begin
                  4.times do |idx|
                    stream.write("data: evt-\#{idx}\\n\\n")
                    sleep 0.008
                  end
                rescue IOError, Errno::EPIPE, Errno::ECONNRESET
                  nil
                ensure
                  stream.close rescue nil
                end
              end
              [200, { "content-type" => "text/event-stream" }, stream_body]
            when "/ws"
              if env["rack.upgrade?"] == :websocket
                env["rack.upgrade"] = ws_handler
                [200, {}, []]
              else
                [426, { "content-type" => "text/plain" }, ["WebSocket required"]]
              end
            when "/remote"
              [200, { "content-type" => "text/plain" }, ["ip=\#{env['REMOTE_ADDR']}"]]
            else
              [404, { "content-type" => "text/plain" }, ["not found"]]
            end
          end

          server = Ferrox::Server.new(
            app,
            binds: #{binds.inspect},
            processes: #{opts[:processes]},
            max_processes: #{[opts[:processes] + 2, 4].max},
            workers: #{opts[:workers]},
            mode: #{opts[:mode].inspect},
            preload_app: true,
            nakayoshi_fork: true,
            fork_worker: #{opts[:fork_worker] ? 0 : false},
            http3: #{opts[:tls].inspect},
            tls_cert: #{tls_cert.inspect},
            tls_key: #{tls_key.inspect},
            tls_handshake_timeout: 0.4,
            header_timeout: 2.0,
            body_timeout: 2.0,
            keepalive_timeout: 2.0,
            request_timeout: 5.0,
            shutdown_timeout: 3.0,
            max_body_size: #{256 * 1024},
            control_bind: "127.0.0.1:0",
            control_token: #{token.inspect},
            state_path: #{state_file.inspect},
            out_of_band: Ractor.shareable_proc { |_wid| GC.start(full_mark: false, immediate_sweep: true) },
            after_boot: lambda { |s|
              payload = {
                "pid" => Process.pid,
                "port" => s.port,
                "ports" => s.ports,
                "h3_ports" => s.h3_ports,
                "control_port" => s.control_port,
                "child_pids" => s.child_pids
              }
              File.write(#{ready_tmp.inspect}, JSON.generate(payload))
              File.rename(#{ready_tmp.inspect}, #{ready_file.inspect})
            }
          )
          server.run
        RUBY

        env = { "TMPDIR" => tmp_dir }
        _stdin, out_err, wait_thr = Open3.popen2e(env, RbConfig.ruby, "-I#{lib_dir}", script_path)
        out_drain = Thread.new do
          while (line = out_err.gets)
            # Drain server stderr/stdout so pipe buffer cannot stall
            _ = line
          end
        rescue IOError
          nil
        end

        master_pid = wait_thr.pid
        boot_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20.0
        until File.exist?(ready_file)
          unless wait_thr.alive?
            raise "Soak server exited before boot (exit=#{wait_thr.value.exitstatus})"
          end
          raise "Timed out waiting for soak server boot" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= boot_deadline

          sleep 0.02
        end

        boot_info = JSON.parse(File.read(ready_file))
        primary_port = boot_info.fetch("ports")[0]
        proxy_port = boot_info.fetch("ports")[1]
        h3_port = Array(boot_info["h3_ports"]).first
        ctl_port = boot_info.fetch("control_port")
        worker0_pid_initial = Array(boot_info["child_pids"]).first
        pid_mu.synchronize do
          observed_pids.add(master_pid)
          Array(boot_info["child_pids"]).each { |p| observed_pids.add(p) if p }
        end

        stop_flag = false
        chaos_stats = {
          phased_restarts: 0,
          reforks: 0,
          scales: 0,
          live_checks: 0,
          ready_checks: 0,
          metrics_checks: 0,
          worker0_pid_preserved: true
        }
        monotonic_violations = 0
        last_total = 0

        workers = []

        if opts[:tls]
          # T1: TLS HTTP/1.1 Keep-Alive + 150 KiB spill upload + 413 oversized upload
          workers << Thread.new do
            ctx = OpenSSL::SSL::SSLContext.new
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
            large_ok = ("U" * (150 * 1024)).b
            too_big = ("X" * (300 * 1024)).b
            until stop_flag
              begin
                tcp = TCPSocket.new("127.0.0.1", primary_port)
                ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
                ssl.sync_close = true
                ssl.connect

                ssl.write("GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n")
                ssl.flush
                st, _h, body = read_http1_response(ssl)
                raise "TLS /fast status=#{st}" unless st == 200 && body.start_with?("ok:")

                inc.call(:tls_h1)

                begin
                  unless stop_flag
                    ssl.write("GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    ssl.flush
                    st, _h, body = read_http1_response(ssl)
                    raise "TLS /fast ka status=#{st}" unless st == 200 && body.start_with?("ok:")

                    inc.call(:tls_h1)
                  end
                rescue EOFError, Errno::ECONNRESET, Errno::EPIPE, OpenSSL::SSL::SSLError
                  # Keep-alive TLS socket drained cleanly between requests on refork
                end
                ssl&.close rescue nil

                unless stop_flag
                  tcp2 = TCPSocket.new("127.0.0.1", primary_port)
                  ssl2 = OpenSSL::SSL::SSLSocket.new(tcp2, ctx)
                  ssl2.sync_close = true
                  ssl2.connect
                  ssl2.write("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{large_ok.bytesize}\r\nConnection: close\r\n\r\n#{large_ok}")
                  ssl2.flush
                  st, _h, body = read_http1_response(ssl2)
                  raise "TLS upload status=#{st} body=#{body}" unless st == 200 && body == "bytes=#{large_ok.bytesize}"

                  inc.call(:uploads)
                  ssl2.close rescue nil
                end

                unless stop_flag
                  tcp3 = TCPSocket.new("127.0.0.1", primary_port)
                  ssl3 = OpenSSL::SSL::SSLSocket.new(tcp3, ctx)
                  ssl3.sync_close = true
                  ssl3.connect
                  ssl3.write("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{too_big.bytesize}\r\nConnection: close\r\n\r\n")
                  ssl3.flush
                  write_aborted = false
                  begin
                    ssl3.write(too_big)
                    ssl3.flush
                  rescue Errno::EPIPE, Errno::ECONNRESET, OpenSSL::SSL::SSLError
                    # Server may send 413 and begin close before reading rejected payload
                    write_aborted = true
                  end
                  begin
                    st, _h, _b = read_http1_response(ssl3)
                    raise "TLS 413 expected, got #{st}" unless st == 413
                  rescue OpenSSL::SSL::SSLError, Errno::ECONNRESET, EOFError
                    raise unless write_aborted
                  end

                  inc.call(:rejected_413)
                  ssl3.close rescue nil
                end
              rescue StandardError => e
                record_error.call("tls_h1", e) unless stop_flag
              ensure
                ssl&.close rescue nil
                ssl2&.close rescue nil
                ssl3&.close rescue nil
              end
              sleep 0.01
            end
          end

          # T2: TLS ALPN h2 requests
          workers << Thread.new do
            ctx = OpenSSL::SSL::SSLContext.new
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
            ctx.alpn_protocols = ["h2", "http/1.1"]
            until stop_flag
              begin
                tcp = TCPSocket.new("127.0.0.1", primary_port)
                ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
                ssl.sync_close = true
                ssl.connect
                raise "Expected ALPN h2, got #{ssl.alpn_protocol.inspect}" unless ssl.alpn_protocol == "h2"

                sid = 1
                3.times do
                  break if stop_flag

                  hdr = encode_h2_headers(method: "GET", path: "/fast", scheme: "https", authority: "127.0.0.1:#{primary_port}")
                  writing = false
                  begin
                    outbound = (+"").b
                    if sid == 1
                      outbound << H2_PREFACE
                      outbound << h2_frame(0x4, 0x0, 0)
                    end
                    outbound << h2_frame(0x1, 0x5, sid, hdr)
                    writing = true
                    ssl.write(outbound)
                    ssl.flush
                    writing = false
                    body = (+"").b
                    status_ok = false
                    goaway = false
                    loop do
                      ftype, flags, f_sid, payload = read_h2_frame(ssl)
                      if ftype == 0x4 && (flags & 0x1).zero?
                        ssl.write(h2_frame(0x4, 0x1, 0))
                        ssl.flush
                      elsif ftype == 0x7
                        goaway = true
                        break
                      elsif ftype == 0x1 && f_sid == sid
                        status_ok = true
                        break if (flags & 0x1) != 0
                      elsif ftype == 0x0 && f_sid == sid
                        body << payload
                        break if (flags & 0x1) != 0
                      end
                    end
                    break if goaway && !status_ok
                  rescue EOFError, Errno::ECONNRESET, Errno::EPIPE, OpenSSL::SSL::SSLError => e
                    # Idle TLS/H2 connection closed cleanly while sibling drained during refork/phased_restart.
                    # On Linux OpenSSL 3.2+, concurrent write vs server GOAWAY + close_notify can surface tls_retry_write_records on sid == 1.
                    if sid > 1 || writing || (e.is_a?(OpenSSL::SSL::SSLError) && e.message.include?("tls_retry_write_records"))
                      break
                    end

                    raise e
                  end
                  raise "TLS H2 response unexpected: status_ok=#{status_ok} body=#{body}" unless status_ok && body.start_with?("ok:")

                  inc.call(:tls_h2)
                  sid += 2
                end
              rescue StandardError => e
                record_error.call("tls_h2", e) unless stop_flag
              ensure
                ssl&.close rescue nil
              end
              sleep 0.01
            end
          end

          # T3: Abrupt TLS handshake stalls/drops
          workers << Thread.new do
            until stop_flag
              begin
                s = TCPSocket.new("127.0.0.1", primary_port)
                s.write("\x16\x03\x01\x00\x30")
                s.flush
                s.close
                inc.call(:abrupt_drops)
              rescue StandardError
                nil
              end
              sleep 0.06
            end
          end

          # T4: HTTP/3 (QUIC) requests
          if h3_port
            workers << Thread.new do
              until stop_flag
                h3 = nil
                begin
                  h3 = Ferrox::Native::H3Client.connect("127.0.0.1", h3_port, { server_name: "localhost", timeout: 1.5 })
                  3.times do
                    break if stop_flag

                    st, _hdrs, body = h3.request("GET", "/fast", {}, nil, nil)
                    raise "TLS H3 unexpected: status=#{st} body=#{body}" unless st == 200 && body.start_with?("ok:")

                    inc.call(:tls_h3)
                  end
                rescue StandardError => e
                  unless stop_flag
                    transient = e.message.match?(/QUIC|HTTP\/3 .*timeout|closed|reset|Connection/i)
                    record_error.call("tls_h3", e) unless transient
                  end
                ensure
                  h3&.close rescue nil
                end
                sleep 0.01
              end
            end
          end
        else
          # A: HTTP/1.1 Keep-Alive + fresh /fast and /slow across chaos
          2.times do |tid|
            workers << Thread.new do
              until stop_flag
                if tid.zero?
                  begin
                    Net::HTTP.start("127.0.0.1", primary_port, open_timeout: 3, read_timeout: 5) do |http|
                      until stop_flag
                        begin
                          res = http.get("/fast")
                          raise "H1 /fast #{res.code}" unless res.code == "200" && res.body.start_with?("ok:")

                          inc.call(:h1)
                        rescue EOFError, Errno::ECONNRESET
                          # Keep-alive idle socket closed cleanly between requests during restart/refork
                          break
                        end
                      end
                    end
                  rescue StandardError => e
                    record_error.call("h1_ka", e) unless stop_flag
                  end
                else
                  begin
                    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{primary_port}/slow"))
                    raise "H1 /slow #{res.code}" unless res.code == "200" && res.body.start_with?("slow:")

                    inc.call(:h1)
                  rescue StandardError => e
                    record_error.call("h1_fresh", e) unless stop_flag
                  end
                end
                sleep 0.005
              end
            end
          end

          # B: HTTP/2 h2c multiplexed streams + periodic RST_STREAM
          workers << Thread.new do
            until stop_flag
              begin
                TCPSocket.open("127.0.0.1", primary_port) do |sock|
                  sock.write(H2_PREFACE)
                  sock.write(h2_frame(0x4, 0x0, 0))
                  hdr1 = encode_h2_headers(method: "GET", path: "/fast", scheme: "http", authority: "127.0.0.1:#{primary_port}")
                  hdr2 = encode_h2_headers(method: "GET", path: "/sse", scheme: "http", authority: "127.0.0.1:#{primary_port}")
                  sock.write(h2_frame(0x1, 0x5, 1, hdr1))
                  sock.write(h2_frame(0x1, 0x5, 3, hdr2))
                  sock.flush

                  done1 = false
                  body1 = (+"").b
                  rst_sent = false
                  loop do
                    ftype, flags, sid, payload = read_h2_frame(sock)
                    if ftype == 0x4 && (flags & 0x1).zero?
                      sock.write(h2_frame(0x4, 0x1, 0))
                      sock.flush
                    elsif sid == 1
                      body1 << payload if ftype == 0x0
                      done1 = true if (flags & 0x1) != 0
                    elsif sid == 3 && !rst_sent
                      sock.write(h2_frame(0x3, 0x0, 3, [0x8].pack("N")))
                      sock.flush
                      rst_sent = true
                    end
                    break if done1 && rst_sent
                  end
                  raise "h2c stream 1 mismatch: #{body1.inspect}" unless body1.start_with?("ok:")

                  inc.call(:h2c)
                end
              rescue StandardError => e
                record_error.call("h2c", e) unless stop_flag
              end
              sleep 0.02
            end
          end

          # C: Tempfile-spilling uploads (150 KiB), 413 rejects (300 KiB), and abrupt mid-upload drops
          workers << Thread.new do
            large_ok = ("A" * (150 * 1024)).b
            too_big = ("B" * (300 * 1024)).b
            step_n = 0
            until stop_flag
              begin
                case step_n % 3
                when 0
                  TCPSocket.open("127.0.0.1", primary_port) do |sock|
                    sock.write("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{large_ok.bytesize}\r\nConnection: close\r\n\r\n#{large_ok}")
                    sock.flush
                    st, _h, body = read_http1_response(sock)
                    raise "upload 150k failed: #{st} #{body}" unless st == 200 && body == "bytes=#{large_ok.bytesize}"

                    inc.call(:uploads)
                  end
                when 1
                  TCPSocket.open("127.0.0.1", primary_port) do |sock|
                    sock.write("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{too_big.bytesize}\r\nConnection: close\r\n\r\n#{too_big}")
                    sock.flush
                    st, _h, _b = read_http1_response(sock)
                    raise "upload 300k expected 413, got #{st}" unless st == 413

                    inc.call(:rejected_413)
                  end
                else
                  TCPSocket.open("127.0.0.1", primary_port) do |sock|
                    sock.write("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 200000\r\n\r\n#{'Z' * 8192}")
                    sock.flush
                    inc.call(:abrupt_drops)
                  end
                end
              rescue StandardError => e
                record_error.call("upload", e) unless stop_flag
              end
              step_n += 1
              sleep 0.02
            end
          end

          # D: SSE streaming + abrupt disconnect mid-stream
          workers << Thread.new do
            iter = 0
            until stop_flag
              begin
                TCPSocket.open("127.0.0.1", primary_port) do |sock|
                  sock.write("GET /sse HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                  sock.flush
                  if iter.even?
                    st, _h, body = read_http1_response(sock)
                    raise "SSE status=#{st} body=#{body}" unless st == 200 && body.include?("evt-3")

                    inc.call(:sse)
                  else
                    IO.select([sock], nil, nil, 1.5)
                    sock.readpartial(64)
                    inc.call(:abrupt_drops)
                  end
                end
              rescue StandardError => e
                record_error.call("sse", e) unless stop_flag
              end
              iter += 1
              sleep 0.02
            end
          end

          # E: Native Rust WebSocket (rack.upgrade) echo + abrupt drop
          workers << Thread.new do
            iter = 0
            until stop_flag
              begin
                TCPSocket.open("127.0.0.1", primary_port) do |sock|
                  sock.write(
                    "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n" \
                    "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" \
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                  )
                  sock.flush
                  buf = (+"").b
                  until buf.include?("\r\n\r\n")
                    buf << sock.readpartial(4096)
                  end
                  raise "WS upgrade failed: #{buf.lines.first}" unless buf.include?("101")

                  if iter.even?
                    sock.write(ws_masked_frame(0x1, "ping"))
                    sock.flush
                    opcode, msg = ws_read_frame(sock)
                    if opcode == 0x8 && msg.bytesize >= 2 && msg.unpack1("n") == 1001
                      inc.call(:ws_going_away)
                    else
                      raise "WS echo mismatch: op=#{opcode} msg=#{msg.inspect}" unless opcode == 0x1 && msg == "echo:ping"

                      sock.write(ws_masked_frame(0x8, "".b))
                      sock.flush
                      inc.call(:ws)
                    end
                  else
                    inc.call(:abrupt_drops)
                  end
                end
              rescue StandardError => e
                record_error.call("ws", e) unless stop_flag
              end
              iter += 1
              sleep 0.02
            end
          end

          # F: PROXY Protocol v2 listener
          if proxy_port && proxy_port > 0
            workers << Thread.new do
              until stop_flag
                begin
                  TCPSocket.open("127.0.0.1", proxy_port) do |sock|
                    sock.write(encode_v2_ipv4("203.0.113.77", 45_678, "10.0.0.1", proxy_port))
                    sock.write("GET /remote HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    sock.flush
                    st, _h, body = read_http1_response(sock)
                    raise "PROXY v2 status=#{st} body=#{body}" unless st == 200 && body == "ip=203.0.113.77"

                    inc.call(:proxy_v2)
                  end
                rescue StandardError => e
                  record_error.call("proxy_v2", e) unless stop_flag
                end
                sleep 0.02
              end
            end
          end
        end

        # Warmup briefly so initial connection pools & JIT settle before baseline snapshot
        sleep 0.35
        baseline_stats = JSON.parse(control_request(ctl_port, :get, "/stats", token).body)
        pid_mu.synchronize { Array(baseline_stats["pids"]).each { |p| observed_pids.add(p) if p } }
        last_total = baseline_stats["requests_total"].to_i
        baseline_rss = cluster_rss_bytes(baseline_stats)
        baseline_fds = count_open_fds([master_pid, *Array(baseline_stats["pids"])])

        # Chaos & Control Plane observer loop
        chaos_ops_done = 0
        scaled_up = false
        soak_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + opts[:duration]
        next_chaos = Process.clock_gettime(Process::CLOCK_MONOTONIC) + [opts[:chaos_interval] * 0.4, 0.35].min

        until Process.clock_gettime(Process::CLOCK_MONOTONIC) >= soak_deadline
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          begin
            live_res = control_request(ctl_port, :get, "/live", token)
            record_error.call("/live", live_res.code) unless live_res.code == "200"
            chaos_stats[:live_checks] += 1

            ready_res = control_request(ctl_port, :get, "/ready", token)
            record_error.call("/ready", ready_res.code) unless ready_res.code == "200"
            chaos_stats[:ready_checks] += 1

            stats_res = control_request(ctl_port, :get, "/stats", token)
            record_error.call("/stats", stats_res.code) unless stats_res.code == "200"
            stats = JSON.parse(stats_res.body)
            pid_mu.synchronize { Array(stats["pids"]).each { |p| observed_pids.add(p) if p } }

            cur_total = stats["requests_total"].to_i
            monotonic_violations += 1 if cur_total < last_total
            last_total = cur_total

            if opts[:fork_worker] && worker0_pid_initial && !Array(stats["pids"]).empty?
              chaos_stats[:worker0_pid_preserved] &&= (Array(stats["pids"]).first == worker0_pid_initial)
            end

            metrics_res = control_request(ctl_port, :get, "/metrics", token)
            record_error.call("/metrics", metrics_res.code) unless metrics_res.code == "200"
            chaos_stats[:metrics_checks] += 1

            if now >= next_chaos
              if opts[:fork_worker]
                r = control_request(ctl_port, :post, "/refork", token)
                record_error.call("POST /refork", "#{r.code} #{r.body}") unless r.code == "202"
              elsif opts[:processes] > 1
                if (chaos_ops_done % 3) == 0 && !stats["phased_restarting"]
                  r = control_request(ctl_port, :post, "/phased-restart", token)
                  record_error.call("POST /phased-restart", "#{r.code} #{r.body}") unless r.code == "202"
                elsif scaled_up
                  r = control_request(ctl_port, :post, "/scale?processes=#{opts[:processes]}", token)
                  record_error.call("POST /scale down", "#{r.code} #{r.body}") unless r.code == "202"
                  scaled_up = false
                  chaos_stats[:scales] += 1
                else
                  r = control_request(ctl_port, :post, "/scale?processes=#{opts[:processes] + 1}", token)
                  record_error.call("POST /scale up", "#{r.code} #{r.body}") unless r.code == "202"
                  scaled_up = true
                  chaos_stats[:scales] += 1
                end
              else
                target_w = scaled_up ? opts[:workers] : (opts[:workers] + 1)
                r = control_request(ctl_port, :post, "/scale?workers=#{target_w}", token)
                record_error.call("POST /scale workers", "#{r.code} #{r.body}") unless r.code == "202"
                scaled_up = !scaled_up
                chaos_stats[:scales] += 1
              end
              chaos_ops_done += 1
              next_chaos = now + opts[:chaos_interval]
            end
          rescue StandardError => e
            record_error.call("control_plane", e)
          end
          sleep 0.12
        end

        # Restore original process/worker count before post-soak leak measurement
        if scaled_up
          if opts[:processes] > 1
            control_request(ctl_port, :post, "/scale?processes=#{opts[:processes]}", token) rescue nil
          else
            control_request(ctl_port, :post, "/scale?workers=#{opts[:workers]}", token) rescue nil
          end
        end

        # Stop client traffic and wait for complete drain
        stop_flag = true
        workers.each { |t| t.join(10) || t.kill }

        drain_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 8.0
        post_stats = nil
        loop do
          post_stats = JSON.parse(control_request(ctl_port, :get, "/stats", token).body)
          pid_mu.synchronize { Array(post_stats["pids"]).each { |p| observed_pids.add(p) if p } }
          drained = post_stats["in_flight_requests"].to_i.zero? &&
                    post_stats["active_connections"].to_i.zero? &&
                    !post_stats["phased_restarting"] &&
                    post_stats["alive_children"].to_i == (opts[:processes] > 1 ? opts[:processes] : 0)
          break if drained
          break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= drain_deadline

          sleep 0.05
        end

        chaos_stats[:phased_restarts] = post_stats["phased_restarts"].to_i
        chaos_stats[:reforks] = post_stats["reforks"].to_i
        cur_total = post_stats["requests_total"].to_i
        monotonic_violations += 1 if cur_total < last_total

        if opts[:fork_worker] && worker0_pid_initial && !Array(post_stats["pids"]).empty?
          chaos_stats[:worker0_pid_preserved] &&= (Array(post_stats["pids"]).first == worker0_pid_initial)
        end

        leaked_tempfiles = Dir.children(tmp_dir)
        post_rss = cluster_rss_bytes(post_stats)
        rss_growth_mb = (post_rss - baseline_rss) / (1024.0 * 1024.0)
        post_fds = count_open_fds([master_pid, *Array(post_stats["pids"])])
        fd_delta = (baseline_fds && post_fds) ? (post_fds - baseline_fds) : nil

        # Shut down master and verify zero orphan processes remain
        Process.kill("TERM", master_pid) rescue nil
        exit_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 8.0
        while wait_thr.alive? && Process.clock_gettime(Process::CLOCK_MONOTONIC) < exit_deadline
          sleep 0.03
        end
        if wait_thr.alive?
          Process.kill("KILL", master_pid) rescue nil
          record_error.call("shutdown", "master did not exit within 8s after SIGTERM")
        end
        wait_thr.value
        out_drain.join(2)

        all_pids = pid_mu.synchronize { observed_pids.to_a }
        orphan_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
        orphaned_pids = all_pids
        until Process.clock_gettime(Process::CLOCK_MONOTONIC) >= orphan_deadline
          orphaned_pids = all_pids.select { |pid| process_alive?(pid) }
          break if orphaned_pids.empty?

          sleep 0.03
        end
        orphaned_pids.each { |pid| Process.kill("KILL", pid) rescue nil }

        record_error.call("tempfiles", "leaked tempfiles: #{leaked_tempfiles.inspect}") unless leaked_tempfiles.empty?
        record_error.call("orphans", "orphaned PIDs: #{orphaned_pids.inspect}") unless orphaned_pids.empty?
        record_error.call("monotonic", "requests_total regressed #{monotonic_violations} times") if monotonic_violations.positive?
        if fd_delta && fd_delta > opts[:max_fd_delta]
          record_error.call("fd_leak", "FD delta #{fd_delta} exceeded limit #{opts[:max_fd_delta]} (#{baseline_fds} -> #{post_fds})")
        end
        if rss_growth_mb > opts[:max_rss_growth_mb]
          record_error.call("rss_growth", "RSS growth #{rss_growth_mb.round(2)} MiB exceeded #{opts[:max_rss_growth_mb]} MiB")
        end
        if opts[:fork_worker] && !chaos_stats[:worker0_pid_preserved]
          record_error.call("fork_worker", "Worker 0 PID changed across refork")
        end

        result = {
          passed: errors.empty?,
          errors: errors,
          duration_sec: opts[:duration],
          mode: opts[:mode],
          processes: opts[:processes],
          workers: opts[:workers],
          fork_worker: opts[:fork_worker],
          tls: opts[:tls],
          baseline_fds: baseline_fds,
          post_fds: post_fds,
          fd_delta: fd_delta,
          baseline_rss_bytes: baseline_rss,
          post_rss_bytes: post_rss,
          rss_growth_mb: rss_growth_mb.round(2),
          leaked_tempfiles: leaked_tempfiles,
          orphaned_pids: orphaned_pids,
          monotonic_violations: monotonic_violations,
          worker0_pid_preserved: chaos_stats[:worker0_pid_preserved],
          chaos: chaos_stats,
          metrics_seen: counts,
          stats: {
            requests_total: post_stats["requests_total"].to_i,
            requests_rejected: post_stats["requests_rejected"].to_i,
            requests_timed_out: post_stats["requests_timed_out"].to_i,
            in_flight_requests: post_stats["in_flight_requests"].to_i,
            active_connections: post_stats["active_connections"].to_i
          }
        }

        if opts[:json_out]
          FileUtils.mkdir_p(File.dirname(opts[:json_out]))
          File.write(opts[:json_out], "#{JSON.pretty_generate(result)}\n")
        end

        unless opts[:quiet]
          puts(
            "[soak] passed=#{result[:passed]} reqs=#{result[:stats][:requests_total]} " \
            "fd_delta=#{result[:fd_delta].inspect} rss_growth_mb=#{result[:rss_growth_mb]} " \
            "phased_restarts=#{chaos_stats[:phased_restarts]} reforks=#{chaos_stats[:reforks]} " \
            "scales=#{chaos_stats[:scales]} tempfiles=#{leaked_tempfiles.size} orphans=#{orphaned_pids.size}"
          )
          errors.each { |e| warn("[soak][error] #{e}") }
        end

        result
      end
    end

    def self.cli(argv = ARGV)
      opts = parse_args(argv)
      if opts[:help]
        puts(help_text)
        return 0
      end
      res = run(**opts)
      res[:passed] ? 0 : 1
    rescue ArgumentError => e
      warn("soak: #{e.message}")
      1
    end
  end
end

exit(Ferrox::SoakHarness.cli(ARGV)) if __FILE__ == $PROGRAM_NAME
