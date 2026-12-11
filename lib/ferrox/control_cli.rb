# frozen_string_literal: true

require "json"
require "socket"
require_relative "version"

module Ferrox
  # Standalone control CLI (`ferroxctl` / `ferrox ctl`) operating over the native
  # Rust Control Plane HTTP API or Unix signal fallback without loading native FFI.
  class ControlCLI
    class TransportError < StandardError; end
    class TargetError < StandardError; end

    DEFAULT_TIMEOUT = 5.0

    HELP_TEXT = <<~HELP
      Usage: ferroxctl [options] <command> [args]
      Commands:
          status                           Show server status (ready / draining / booting / pid)
          live                             Query /live liveness probe (exit 0 when 200)
          ready                            Query /ready readiness probe (exit 0 when 200)
          stats                            Print JSON control stats (or SIGUSR1 in PID-only mode)
          metrics                          Print Prometheus metrics (/metrics)
          stop                             Gracefully stop server (POST /stop or SIGTERM)
          halt                             Immediately halt server (POST /halt or SIGQUIT)
          phased-restart                   Zero-downtime rolling worker restart (POST /phased-restart or SIGUSR2)
          refork                           Refork sibling workers from warmed worker 0 (POST /refork or SIGURG)
          hot-restart                      Zero-downtime master exec hot upgrade (POST /hot-restart)
          scale <workers|processes> <N>    Scale worker count or child processes to N
          add-worker                       Increment workers or processes by 1 (POST /scale or SIGTTIN)
          remove-worker                    Decrement workers or processes by 1 (POST /scale or SIGTTOU)

      Options:
          -S, --state PATH                 Path to Ferrox state file (default auto-discovery)
          -C, --control-url URL            Control plane URL (tcp://host:port, unix:///path, or host:port)
          -T, --control-token TOKEN        Bearer token for authenticated control endpoints
          -P, --pidfile PATH               Path to PID file (fallback when no control URL is configured)
          -p, --pid PID                    Target master PID (fallback when no control URL is configured)
          -F, --config-file PATH           Path to Ferrox DSL config file (e.g. config/ferrox.rb)
              --timeout SEC                Control request timeout in seconds (default: 5.0)
              --pretty                     Pretty-print JSON output for `stats`
          -v, --version                    Print version and exit
          -h, --help                       Show this help message and exit
    HELP

    SHORT_VALUE_FLAGS = {
      "-S" => "--state",
      "-C" => "--control-url",
      "-T" => "--control-token",
      "-P" => "--pidfile",
      "-p" => "--pid",
      "-F" => "--config-file"
    }.freeze

    VALUE_FLAGS = %w[
      --state
      --control-url
      --control-bind
      --control-token
      --pidfile
      --pid
      --config-file
      --timeout
    ].freeze

    POST_ENDPOINTS = {
      "stop" => ["/stop", "TERM", "Sent SIGTERM"],
      "halt" => ["/halt", "QUIT", "Sent SIGQUIT"],
      "phased-restart" => ["/phased-restart", "USR2", "Sent SIGUSR2"],
      "phased_restart" => ["/phased-restart", "USR2", "Sent SIGUSR2"],
      "refork" => ["/refork", "URG", "Sent SIGURG"],
      "hot-restart" => ["/hot-restart", nil, nil],
      "hot_restart" => ["/hot-restart", nil, nil],
      "restart" => ["/hot-restart", nil, nil]
    }.freeze

    Response = Struct.new(:status, :reason, :headers, :body, keyword_init: true)

    # Pure-stdlib HTTP/1.1 client over TCP or Unix domain sockets with deadlines.
    class ControlClient
      def initialize(url, token: nil, timeout: DEFAULT_TIMEOUT)
        @url = url.to_s.strip
        @token = (token && !token.empty?) ? token : nil
        @timeout = Float(timeout)
      end

      def request(method, path)
        sock, host_header = open_socket
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @timeout
        req = +"#{method} #{path} HTTP/1.1\r\nHost: #{host_header}\r\nConnection: close\r\n"
        req << "Authorization: Bearer #{@token}\r\n" if @token
        req << "Content-Length: 0\r\n\r\n" if method == "POST"
        req << "\r\n" unless method == "POST"
        write_all_with_timeout(sock, req, deadline)
        read_http_response(sock, method == "HEAD", deadline)
      rescue SystemCallError, SocketError, IOError, EOFError => e
        raise TransportError, e.message
      ensure
        sock&.close rescue nil
      end

      private

      def open_socket
        if @url.start_with?("unix://")
          raw = @url.delete_prefix("unix://")
          raise TargetError, "empty unix control socket path" if raw.empty?

          return [UNIXSocket.new(raw), "localhost"]
        end

        host, port = parse_tcp_host_port(@url)
        sock = TCPSocket.new(host, port, connect_timeout: @timeout)
        [sock, "#{host}:#{port}"]
      end

      def parse_tcp_host_port(url)
        stripped = url.sub(%r{\A(?:tcp|http)://}i, "")
        stripped = stripped.split("/", 2).first.to_s
        case stripped
        when /\A\[([^\]]+)\]:(\d+)\z/
          [Regexp.last_match(1), Integer(Regexp.last_match(2), 10)]
        when /\A([^:]+):(\d+)\z/
          [Regexp.last_match(1), Integer(Regexp.last_match(2), 10)]
        else
          raise TargetError, "invalid control URL (expected host:port or unix:///path): #{url.inspect}"
        end
      end

      def write_all_with_timeout(sock, data, deadline)
        written = 0
        while written < data.bytesize
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise TransportError, "control write timed out" if rem <= 0

          IO.select(nil, [sock], nil, rem) || raise(TransportError, "control write timed out")
          n = sock.write_nonblock(data.byteslice(written, data.bytesize - written), exception: false)
          next if n == :wait_writable

          written += n
        end
      end

      def read_http_response(sock, is_head, deadline)
        buf = +"".b
        header_end = nil
        until header_end
          chunk = read_chunk(sock, deadline)
          break if chunk.nil?

          buf << chunk
          header_end = buf.index("\r\n\r\n")
        end
        raise TransportError, "incomplete HTTP response from control server" unless header_end

        head = buf.byteslice(0, header_end)
        body = buf.byteslice((header_end + 4)..-1) || +"".b
        status_line, *header_lines = head.split("\r\n")
        unless /\AHTTP\/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?\z/.match(status_line.to_s)
          raise TransportError, "malformed HTTP status line: #{status_line.inspect}"
        end

        status = Integer(Regexp.last_match(1), 10)
        reason = Regexp.last_match(2).to_s
        headers = {}
        header_lines.each do |line|
          name, val = line.split(":", 2)
          headers[name.strip.downcase] = val.strip if name && val
        end

        unless is_head
          cl = headers["content-length"]
          if cl && /\A\d+\z/.match(cl)
            expected = Integer(cl, 10)
            while body.bytesize < expected
              chunk = read_chunk(sock, deadline)
              break if chunk.nil?

              body << chunk
            end
          else
            loop do
              chunk = read_chunk(sock, deadline)
              break if chunk.nil?

              body << chunk
            end
          end
        end

        Response.new(status: status, reason: reason, headers: headers, body: body.force_encoding(Encoding::UTF_8))
      end

      def read_chunk(sock, deadline)
        loop do
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise TransportError, "control read timed out" if rem <= 0

          IO.select([sock], nil, nil, rem) || raise(TransportError, "control read timed out")
          res = sock.read_nonblock(16_384, exception: false)
          return nil if res.nil?
          next if res == :wait_readable

          return res
        end
      end
    end

    def self.parse(argv)
      options = { timeout: DEFAULT_TIMEOUT, pretty: false }
      positional = []
      i = 0

      while i < argv.length
        arg = argv[i]
        i += 1

        if arg == "--"
          positional.concat(argv[i..])
          break
        end

        unless arg.start_with?("-") && arg.length > 1
          positional << arg
          next
        end

        case arg
        when "-v", "--version"
          options[:action] = :version
          next
        when "-h", "--help"
          options[:action] = :help
          next
        when "--pretty"
          options[:pretty] = true
          next
        end

        flag, val, i = extract_flag_and_value(arg, argv, i)
        apply_flag(options, flag, val)
      end

      options[:action] ||= :command
      options[:command] = positional.shift
      options[:args] = positional
      options
    end

    def self.run(argv = ARGV, env = ENV, stdout: $stdout, stderr: $stderr)
      options = parse(argv)

      case options[:action]
      when :version
        stdout.puts("ferroxctl #{Ferrox::VERSION}")
        return 0
      when :help
        stdout.puts(HELP_TEXT)
        return 0
      end

      cmd = options[:command]
      unless cmd && !cmd.empty?
        stderr.puts("ferroxctl: missing command (see `ferroxctl --help`)")
        return 1
      end

      target = resolve_target(options, env)
      dispatch_command(cmd, options[:args], options, target, stdout: stdout, stderr: stderr)
    rescue ArgumentError, TargetError => e
      stderr.puts("ferroxctl: #{e.message}")
      1
    rescue TransportError => e
      stderr.puts("ferroxctl: control request failed (#{e.message})")
      1
    end

    def self.extract_flag_and_value(arg, argv, idx)
      if arg.start_with?("--")
        if (eq = arg.index("="))
          flag = arg[0...eq]
          raise ArgumentError, "invalid option: #{arg}" unless VALUE_FLAGS.include?(flag)

          return [flag, arg[(eq + 1)..], idx]
        end
        raise ArgumentError, "invalid option: #{arg}" unless VALUE_FLAGS.include?(arg)
        raise ArgumentError, "missing argument: #{arg}" if idx >= argv.length

        return [arg, argv[idx], idx + 1]
      end

      short = arg[0, 2]
      long = SHORT_VALUE_FLAGS[short]
      raise ArgumentError, "invalid option: #{arg}" unless long

      if arg.length > 2
        [long, arg[2..], idx]
      elsif idx < argv.length
        [long, argv[idx], idx + 1]
      else
        raise ArgumentError, "missing argument: #{short}"
      end
    end
    private_class_method :extract_flag_and_value

    def self.apply_flag(options, flag, val)
      case flag
      when "--state"
        options[:state_path] = val
      when "--control-url", "--control-bind"
        options[:control_url] = val
      when "--control-token"
        options[:control_token] = val
      when "--pidfile"
        options[:pidfile] = val
      when "--pid"
        pid = Integer(val, 10)
        raise ArgumentError, "pid must be positive (got #{pid})" if pid <= 0

        options[:pid] = pid
      when "--config-file"
        options[:config_file] = val
      when "--timeout"
        timeout = Float(val)
        raise ArgumentError, "timeout must be positive (got #{timeout})" if !timeout.finite? || timeout <= 0

        options[:timeout] = timeout
      end
    end
    private_class_method :apply_flag

    def self.resolve_target(options, env)
      explicit_source = options.key?(:state_path) || options.key?(:control_url) ||
                        options.key?(:pidfile) || options.key?(:pid) || options.key?(:config_file)
      target = {}

      if options[:config_file]
        merge_config_file!(target, options[:config_file], must_exist: true)
      elsif !explicit_source && File.exist?("config/ferrox.rb")
        merge_config_file!(target, "config/ferrox.rb", must_exist: false)
      end

      if options[:state_path]
        merge_state_file!(target, options[:state_path], must_exist: true)
      elsif !explicit_source && !target[:control_url] && File.exist?("tmp/pids/ferrox.state")
        merge_state_file!(target, "tmp/pids/ferrox.state", must_exist: false)
      end

      if !explicit_source && target.empty? && File.exist?("tmp/pids/ferrox.pid")
        target[:pidfile] = "tmp/pids/ferrox.pid"
      end

      target[:control_url] = options[:control_url] if options[:control_url]
      target[:control_token] = options[:control_token] if options[:control_token]
      target[:pidfile] = options[:pidfile] if options[:pidfile]
      target[:pid] = options[:pid] if options[:pid]

      if target[:pid].nil? && target[:pidfile] && File.exist?(target[:pidfile])
        raw_pid = File.read(target[:pidfile]).strip
        target[:pid] = Integer(raw_pid, 10) if /\A\d+\z/.match?(raw_pid)
      end

      if (target[:control_token].nil? || target[:control_token].empty?) && env && env["FERROX_CONTROL_TOKEN"]
        env_tok = env["FERROX_CONTROL_TOKEN"]
        target[:control_token] = env_tok unless env_tok.empty?
      end

      target
    end
    private_class_method :resolve_target

    def self.merge_config_file!(target, path, must_exist:)
      unless File.exist?(path)
        raise TargetError, "config file not found: #{path}" if must_exist

        return
      end

      require_relative "configuration"
      cfg = Ferrox::Configuration.load_file(path).to_h
      target[:control_url] = cfg[:control_bind] if cfg[:control_bind]
      target[:control_token] = cfg[:control_token] if cfg[:control_token]
      target[:pidfile] = cfg[:pidfile] if cfg[:pidfile]

      if cfg[:state_path] && File.exist?(cfg[:state_path])
        merge_state_file!(target, cfg[:state_path], must_exist: false)
      end
    end
    private_class_method :merge_config_file!

    def self.merge_state_file!(target, path, must_exist:)
      unless File.exist?(path)
        raise TargetError, "state file not found: #{path}" if must_exist

        return
      end

      data = JSON.parse(File.read(path))
      raise TargetError, "invalid state file #{path}: expected JSON object" unless data.is_a?(Hash)

      target[:control_url] = data["control_bind"] if data["control_bind"] && !data["control_bind"].empty?
      target[:control_token] = data["control_token"] if data["control_token"] && !data["control_token"].empty?
      target[:pid] = Integer(data["pid"]) if data["pid"]
      target[:pidfile] = data["pidfile"] if data["pidfile"] && !data["pidfile"].empty?
    rescue JSON::ParserError => e
      raise TargetError, "invalid state file #{path}: #{e.message}"
    end
    private_class_method :merge_state_file!

    def self.dispatch_command(cmd, args, options, target, stdout:, stderr:)
      client = build_client(target, options[:timeout])

      case cmd
      when "status"
        run_status(client, target, stdout: stdout, stderr: stderr)
      when "live", "ready"
        run_probe(cmd, client, target, stdout: stdout, stderr: stderr)
      when "stats"
        run_stats(client, target, pretty: options[:pretty], stdout: stdout, stderr: stderr)
      when "metrics"
        run_metrics(client, stdout: stdout, stderr: stderr)
      when "scale"
        run_scale(client, args, stdout: stdout, stderr: stderr)
      when "add-worker", "add_worker"
        run_step_scale(client, target, delta: 1, sig: "TTIN", stdout: stdout, stderr: stderr)
      when "remove-worker", "remove_worker"
        run_step_scale(client, target, delta: -1, sig: "TTOU", stdout: stdout, stderr: stderr)
      else
        spec = POST_ENDPOINTS[cmd]
        unless spec
          stderr.puts("ferroxctl: unknown command #{cmd.inspect} (see `ferroxctl --help`)")
          return 1
        end
        run_action(cmd, spec, client, target, stdout: stdout, stderr: stderr)
      end
    end
    private_class_method :dispatch_command

    def self.build_client(target, timeout)
      url = target[:control_url]
      return nil if url.nil? || url.empty?

      ControlClient.new(url, token: target[:control_token], timeout: timeout)
    end
    private_class_method :build_client

    def self.require_pid!(target)
      pid = target[:pid]
      return pid if pid && pid > 0

      raise TargetError, "no control URL or PID found (pass -S, -C, -P, -p, or -F)"
    end
    private_class_method :require_pid!

    def self.process_alive?(pid)
      Process.kill(0, pid)
      true
    rescue Errno::ESRCH
      false
    rescue Errno::EPERM
      true
    end
    private_class_method :process_alive?

    def self.send_signal!(pid, sig)
      Process.kill(sig, pid)
    rescue Errno::ESRCH
      raise TargetError, "no running process with pid #{pid}"
    end
    private_class_method :send_signal!

    def self.run_status(client, target, stdout:, stderr:)
      if client.nil?
        pid = require_pid!(target)
        if process_alive?(pid)
          stdout.puts("Ferrox is running (pid=#{pid})")
          return 0
        end
        stdout.puts("Ferrox is not running (pid=#{pid})")
        return 1
      end

      res = client.request("GET", "/ready")
      if res.status == 200
        summary = +"Ferrox is running (ready"
        summary << ", pid=#{target[:pid]}" if target[:pid]
        stats_res = begin
          client.request("GET", "/stats")
        rescue TransportError
          nil
        end
        if stats_res&.status == 200
          data = JSON.parse(stats_res.body) rescue nil
          if data.is_a?(Hash)
            summary << ", mode=#{data['mode']}" if data["mode"]
            summary << ", processes=#{data['processes']}" if data["processes"]
            summary << ", workers=#{data['workers']}" if data["workers"]
          end
        end
        summary << ")"
        stdout.puts(summary)
        return 0
      end

      parsed = JSON.parse(res.body) rescue nil
      state_label = parsed.is_a?(Hash) && parsed["status"] ? parsed["status"] : "http #{res.status}"
      stdout.puts("Ferrox is #{state_label}")
      1
    rescue TransportError => e
      stderr.puts("Ferrox is not running (#{e.message})")
      1
    end
    private_class_method :run_status

    def self.run_probe(name, client, target, stdout:, stderr:)
      if client.nil?
        pid = require_pid!(target)
        if process_alive?(pid)
          stdout.puts("{\"status\":\"#{name == 'live' ? 'live' : 'running'}\",\"pid\":#{pid}}")
          return 0
        end
        stderr.puts("Ferrox is not running (pid=#{pid})")
        return 1
      end

      res = client.request("GET", "/#{name}")
      stdout.puts(res.body.strip)
      res.status == 200 ? 0 : 1
    end
    private_class_method :run_probe

    def self.run_stats(client, target, pretty:, stdout:, stderr:)
      if client.nil?
        pid = require_pid!(target)
        send_signal!(pid, "USR1")
        stdout.puts("Sent SIGUSR1 to pid #{pid}; stats logged to server stderr")
        return 0
      end

      res = client.request("GET", "/stats")
      return report_http_error(res, stderr: stderr) unless res.status == 200

      if pretty
        stdout.puts(JSON.pretty_generate(JSON.parse(res.body)))
      else
        stdout.puts(res.body.strip)
      end
      0
    end
    private_class_method :run_stats

    def self.run_metrics(client, stdout:, stderr:)
      raise TargetError, "metrics command requires a control URL (-S or -C)" unless client

      res = client.request("GET", "/metrics")
      return report_http_error(res, stderr: stderr) unless res.status == 200

      stdout.write(res.body)
      stdout.puts unless res.body.end_with?("\n")
      0
    end
    private_class_method :run_metrics

    def self.run_scale(client, args, stdout:, stderr:)
      raise TargetError, "scale command requires a control URL (-S or -C)" unless client

      kind, count_str = case args.size
      when 1
        unless /\A(workers|processes)=(\d+)\z/.match(args[0])
          raise ArgumentError, "usage: scale <workers|processes> <N>"
        end

        [Regexp.last_match(1), Regexp.last_match(2)]
      when 2
        raise ArgumentError, "usage: scale <workers|processes> <N>" unless %w[workers processes].include?(args[0])

        [args[0], args[1]]
      else
        raise ArgumentError, "usage: scale <workers|processes> <N>"
      end

      n = Integer(count_str, 10)
      raise ArgumentError, "#{kind} must be positive (got #{n})" if n <= 0

      res = client.request("POST", "/scale?#{kind}=#{n}")
      return report_http_error(res, stderr: stderr) unless res.status == 202

      stdout.puts(res.body.strip)
      0
    end
    private_class_method :run_scale

    def self.run_step_scale(client, target, delta:, sig:, stdout:, stderr:)
      if client.nil?
        pid = require_pid!(target)
        send_signal!(pid, sig)
        stdout.puts("Sent SIG#{sig} to pid #{pid}")
        return 0
      end

      stats_res = client.request("GET", "/stats")
      return report_http_error(stats_res, stderr: stderr) unless stats_res.status == 200

      stats = JSON.parse(stats_res.body)
      kind = stats.key?("processes") ? "processes" : "workers"
      cur = Integer(stats.fetch(kind))
      new_val = cur + delta
      if new_val < 1
        stderr.puts("ferroxctl: cannot decrement #{kind} below 1")
        return 1
      end

      res = client.request("POST", "/scale?#{kind}=#{new_val}")
      return report_http_error(res, stderr: stderr) unless res.status == 202

      stdout.puts(res.body.strip)
      0
    end
    private_class_method :run_step_scale

    def self.run_action(cmd, spec, client, target, stdout:, stderr:)
      endpoint, fallback_sig, fallback_msg = spec
      if client.nil?
        raise TargetError, "#{cmd} requires a control URL (-S or -C)" unless fallback_sig

        pid = require_pid!(target)
        send_signal!(pid, fallback_sig)
        stdout.puts("#{fallback_msg} to pid #{pid}")
        return 0
      end

      res = client.request("POST", endpoint)
      return report_http_error(res, stderr: stderr) unless res.status == 202

      stdout.puts(res.body.strip)
      0
    end
    private_class_method :run_action

    def self.report_http_error(res, stderr:)
      parsed = JSON.parse(res.body) rescue nil
      detail = parsed.is_a?(Hash) && parsed["error"] ? parsed["error"] : res.body.strip
      stderr.puts("ferroxctl: HTTP #{res.status} (#{detail})")
      1
    end
    private_class_method :report_http_error
  end
end
