# frozen_string_literal: true

require_relative "../ferrox"

module Ferrox
  # Command-line option parser and runner for the `ferrox` executable.
  class CLI
    SERVER_OPTION_KEYS = %i[
      host
      port
      unix
      binds
      tls_cert
      tls_key
      tls_ca
      tls_verify_client
      tls_sni
      processes
      preload_app
      nakayoshi_fork
      fork_worker
      directory
      workers
      mode
      fiber_scheduler
      early_hints
      stream_input
      http3
      proxy_protocol
      cors
      max_connections
      tls_handshake_timeout
      header_timeout
      body_timeout
      keepalive_timeout
      request_timeout
      shutdown_timeout
      max_body_size
      worker_timeout
      max_worker_rss
      queue_depth
      pidfile
      state_path
      control_bind
      control_token
      restart_command
      restart_file
      log_requests
      access_log
      access_log_format
      plugins
      sidecars
      config_file
    ].freeze

    HELP_TEXT = <<~HELP
      Usage: ferrox [options] [rackup_file]
          -b, --bind HOST_OR_URL           Bind host or URL (tcp://host:port, ssl://host:port?cert=..&key=.., unix:///path, host:port)
              --unix PATH                  Unix domain socket path to listen on
              --tls-cert PATH              Path to PEM TLS certificate chain
              --tls-key PATH               Path to PEM TLS private key
              --tls-ca PATH                Path to PEM CA certificate(s) for client cert verification (mTLS)
              --tls-verify-client MODE     Client cert verification: none, optional, or required
          -o, --host HOST                  Host to listen on (default: 127.0.0.1)
          -p, --port PORT                  Port to listen on (default: 9292)
          -n, --processes N                Number of pre-forked worker processes (default: 1)
              --[no-]preload               Preload app in master before forking (default: true)
              --[no-]nakayoshi-fork        Compact CoW heap before forking cluster workers
              --[no-]fork-worker[=N]       Fork siblings from warmed worker 0 (default N=1000, 0=manual)
              --directory PATH             Working directory for worker processes (resolves symlinks)
          -w, --workers N                  Number of worker Ractors/threads per process (default: 8)
          -m, --mode MODE                  Concurrency mode: ractor, threaded, or auto (default: ractor)
          -C, --config PATH                Path to Ferrox configuration file
          -P, --pidfile PATH               Path to PID file
          -S, --state PATH                 Path to control state file (JSON for ferroxctl)
              --control-bind ADDRESS       Native control plane address (host:port, tcp://..., or unix:///path)
              --control-token TOKEN        Bearer token for control /stats and /metrics
              --max-connections N          Maximum concurrent connections (default: 1024)
              --queue-depth N              Maximum accept queue depth (default: 1024)
              --tls-handshake-timeout SEC  TLS handshake timeout in seconds (default: 5.0)
              --header-timeout SEC         Request header timeout in seconds (default: 5.0)
              --body-timeout SEC           Request body inactivity timeout in seconds (default: 30.0)
              --keepalive-timeout SEC      Keep-alive idle timeout in seconds (default: 30.0)
              --request-timeout SEC        Request execution timeout in seconds (default: 30.0)
              --shutdown-timeout SEC       Graceful shutdown drain timeout in seconds (default: request_timeout)
              --max-body-size SIZE         Maximum request body size (e.g. 10MB; 0 or unlimited by default)
              --worker-timeout SEC         Kill and replace hung child worker processes after SEC seconds
              --max-worker-rss SIZE        Gracefully rotate child worker process above SIZE (e.g. 512MB)
              --[no-]log-requests          Log each request to stderr
              --access-log TARGET          Native Rust async access log (path, stdout, or stderr)
              --access-log-format FORMAT   Access log format: json, clf, combined, or text (default: json)
              --[no-]fiber-scheduler       Enable per-worker Fiber Scheduler (default: on in :ractor, off in :threaded)
              --restart-file PATH          Touch PATH (e.g. tmp/restart.txt) to trigger automatic reload
              --[no-]early-hints           Enable Rack 103 Early Hints (env["rack.early_hints"])
              --[no-]stream-input          Enable full-duplex streaming rack.input with backpressure
              --[no-]http3                 Enable opt-in HTTP/3 (QUIC over UDP + TLS 1.3 ALPN h3)
              --[no-]proxy-protocol[=MODE] Enable HAProxy PROXY protocol (v1, v2, or auto)
              --plugin NAME                Load a Ferrox plugin (e.g. tmp_restart, solid_queue)
              --check                      Check Ractor shareability of the app and exit
          -v, --version                    Print version and exit
          -h, --help                       Show this help message and exit

      Subcommands:
          ferrox init [options]            Generate config/ferrox.rb and optional systemd/Kamal files
          ferrox ctl [options] <command>   Control a running Ferrox server (see `ferrox ctl --help`)
    HELP

    SHORT_VALUE_FLAGS = {
      "-b" => "--bind",
      "-o" => "--host",
      "-p" => "--port",
      "-n" => "--processes",
      "-w" => "--workers",
      "-m" => "--mode",
      "-C" => "--config",
      "-P" => "--pidfile",
      "-S" => "--state"
    }.freeze

    VALUE_FLAGS = %w[
      --bind
      --unix
      --tls-cert
      --tls-key
      --tls-ca
      --tls-verify-client
      --host
      --port
      --processes
      --directory
      --workers
      --mode
      --config
      --pidfile
      --state
      --control-bind
      --control-token
      --max-connections
      --queue-depth
      --tls-handshake-timeout
      --header-timeout
      --body-timeout
      --keepalive-timeout
      --request-timeout
      --shutdown-timeout
      --max-body-size
      --worker-timeout
      --max-worker-rss
      --restart-file
      --access-log
      --access-log-format
      --plugin
    ].freeze

    def self.parse(argv, env = ENV)
      options = {}
      positional = []
      binds_acc = []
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

        if arg == "-v" || arg == "--version"
          options[:action] = :version
          next
        end

        if arg == "-h" || arg == "--help"
          options[:action] = :help
          next
        end

        if arg == "--log-requests"
          options[:log_requests] = true
          next
        end

        if arg == "--no-log-requests"
          options[:log_requests] = false
          next
        end

        if arg == "--preload"
          options[:preload_app] = true
          next
        end

        if arg == "--no-preload"
          options[:preload_app] = false
          next
        end

        if arg == "--nakayoshi-fork"
          options[:nakayoshi_fork] = true
          next
        end

        if arg == "--no-nakayoshi-fork"
          options[:nakayoshi_fork] = false
          next
        end

        if arg == "--fork-worker"
          options[:fork_worker] = Ferrox::Configuration.validate_fork_worker(true)
          next
        end

        if arg == "--no-fork-worker"
          options[:fork_worker] = false
          next
        end

        if arg.start_with?("--fork-worker=")
          options[:fork_worker] = Ferrox::Configuration.validate_fork_worker(arg.split("=", 2)[1])
          next
        end

        if arg == "--early-hints"
          options[:early_hints] = true
          next
        end

        if arg == "--no-early-hints"
          options[:early_hints] = false
          next
        end

        if arg == "--stream-input"
          options[:stream_input] = true
          next
        end

        if arg == "--no-stream-input"
          options[:stream_input] = false
          next
        end

        if arg == "--http3"
          options[:http3] = true
          next
        end

        if arg == "--no-http3"
          options[:http3] = false
          next
        end

        if arg == "--proxy-protocol"
          options[:proxy_protocol] = :auto
          next
        end

        if arg == "--no-proxy-protocol"
          options[:proxy_protocol] = false
          next
        end

        if arg.start_with?("--proxy-protocol=")
          options[:proxy_protocol] = Ferrox::Configuration.validate_proxy_protocol(arg.split("=", 2)[1])
          next
        end

        if arg == "--fiber-scheduler"
          options[:fiber_scheduler] = true
          next
        end

        if arg == "--no-fiber-scheduler"
          options[:fiber_scheduler] = false
          next
        end

        if arg == "--check"
          options[:action] = :check
          next
        end

        flag, val, i = extract_flag_and_value(arg, argv, i)
        apply_option(options, flag, val, binds_acc)
      end

      options[:binds] = binds_acc if binds_acc.size > 1

      options[:help_text] = HELP_TEXT if options[:action] == :help

      if positional.size > 1
        raise ArgumentError, "unexpected extra arguments: #{positional[1..].join(' ')}"
      end

      options[:rackup_file] = positional.first || "config.ru"
      options[:action] ||= :run

      if !options.key?(:port) && !options.key?(:config_file) && env && env["PORT"] && !env["PORT"].empty?
        options[:port] = Ferrox::Configuration.validate_port(env["PORT"])
      end

      options
    end

    def self.extract_flag_and_value(arg, argv, idx)
      if arg.start_with?("--")
        eq = arg.index("=")
        if eq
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

    def self.apply_option(options, flag, val, binds_acc = [])
      case flag
      when "--bind"
        entry = Ferrox::Configuration.parse_bind_spec(val)
        if binds_acc.empty?
          if entry[:unix]
            options[:unix] = entry[:unix]
          else
            options[:host] = entry[:host]
            options[:port] = entry[:port] if entry.key?(:port)
          end
          if entry.key?(:proxy_protocol) && !options.key?(:proxy_protocol)
            options[:proxy_protocol] = entry[:proxy_protocol]
          end
          if entry[:tls]
            options[:tls_cert] ||= entry[:tls_cert]
            options[:tls_key] ||= entry[:tls_key]
            options[:tls_ca] ||= entry[:tls_ca] if entry[:tls_ca]
            options[:tls_verify_client] ||= entry[:tls_verify_client] if entry[:tls_verify_client]
          end
        end
        binds_acc << entry
      when "--unix"
        options[:unix] = val
      when "--tls-cert"
        options[:tls_cert] = val
      when "--tls-key"
        options[:tls_key] = val
      when "--tls-ca"
        options[:tls_ca] = val
      when "--tls-verify-client"
        options[:tls_verify_client] = Ferrox::Configuration.validate_tls_verify_client(val)
      when "--host"
        options[:host] = val
      when "--port"
        options[:port] = Ferrox::Configuration.validate_port(Integer(val, 10))
      when "--processes"
        options[:processes] = Ferrox::Configuration.validate_positive_int("processes", Integer(val, 10))
      when "--directory"
        options[:directory] = val
      when "--workers"
        options[:workers] = Ferrox::Configuration.validate_positive_int("workers", Integer(val, 10))
      when "--mode"
        options[:mode] = Ferrox::Configuration.validate_mode(val)
      when "--config"
        options[:config_file] = val
      when "--pidfile"
        options[:pidfile] = val
      when "--state"
        options[:state_path] = val
      when "--control-bind"
        options[:control_bind] = val
      when "--control-token"
        options[:control_token] = val
      when "--max-connections"
        options[:max_connections] = Ferrox::Configuration.validate_positive_int("max_connections", Integer(val, 10))
      when "--queue-depth"
        options[:queue_depth] = Ferrox::Configuration.validate_positive_int("queue_depth", Integer(val, 10))
      when "--tls-handshake-timeout"
        options[:tls_handshake_timeout] = Ferrox::Configuration.validate_non_negative_float("tls_handshake_timeout", Float(val))
      when "--header-timeout"
        options[:header_timeout] = Ferrox::Configuration.validate_non_negative_float("header_timeout", Float(val))
      when "--body-timeout"
        options[:body_timeout] = Ferrox::Configuration.validate_non_negative_float("body_timeout", Float(val))
      when "--keepalive-timeout"
        options[:keepalive_timeout] = Ferrox::Configuration.validate_non_negative_float("keepalive_timeout", Float(val))
      when "--request-timeout"
        options[:request_timeout] = Ferrox::Configuration.validate_non_negative_float("request_timeout", Float(val))
      when "--shutdown-timeout"
        options[:shutdown_timeout] = Ferrox::Configuration.validate_non_negative_float("shutdown_timeout", Float(val))
      when "--max-body-size"
        options[:max_body_size] = Ferrox::Configuration.validate_optional_byte_size("max_body_size", val)
      when "--worker-timeout"
        options[:worker_timeout] = Ferrox::Configuration.validate_positive_float("worker_timeout", Float(val))
      when "--max-worker-rss"
        options[:max_worker_rss] = Ferrox::Configuration.validate_byte_size("max_worker_rss", val)
      when "--restart-file"
        options[:restart_file] = val
      when "--access-log"
        options[:access_log] = Ferrox::Configuration.validate_access_log(val)
      when "--access-log-format"
        options[:access_log_format] = Ferrox::Configuration.validate_access_log_format(val)
      when "--plugin"
        (options[:plugins] ||= []) << { name: val.to_s.strip.downcase.to_sym, options: {} }
      end
    end
    private_class_method :apply_option

    class RackupBuilder
      def initialize
        @use = []
        @run = nil
        @warmups = []
      end

      def use(middleware, *args, **kwargs, &block)
        @use << proc do |app|
          if kwargs.empty?
            middleware.new(app, *args, &block)
          else
            middleware.new(app, *args, **kwargs, &block)
          end
        end
      end

      def run(app = nil, &block)
        @run = app || block
      end

      def warmup(&block)
        @warmups << block if block
      end

      def to_app
        raise ArgumentError, "missing run statement" unless @run

        app = @use.reverse_each.reduce(@run) { |inner, wrapper| wrapper.call(inner) }
        @warmups.each { |hook| hook.call(app) }
        app
      end
    end

    def self.load_rackup(rackup_file)
      source = File.read(rackup_file)
      source = source.sub(/\r?\n__END__\b.*\z/m, "")
      if source.match?(/\bRack\b|^\s*map\b/)
        require "rack"
        return Rack::Builder.parse_file(rackup_file)
      end

      builder = RackupBuilder.new
      builder.instance_eval(source, rackup_file, 1)
      builder.to_app
    end

    def self.run(argv = ARGV, env = ENV, stdout: $stdout, stderr: $stderr)
      if argv.first == "ctl"
        return Ferrox::ControlCLI.run(argv[1..], env, stdout: stdout, stderr: stderr)
      elsif argv.first == "init"
        return Ferrox::Init.run(argv[1..], env, stdout: stdout, stderr: stderr)
      end

      options = parse(argv, env)

      case options[:action]
      when :version
        stdout.puts("ferrox #{Ferrox::VERSION}")
        return 0
      when :help
        stdout.puts(options[:help_text])
        return 0
      end

      rackup_file = options[:rackup_file]
      unless File.exist?(rackup_file)
        stderr.puts("ferrox: rackup file not found: #{rackup_file}")
        return 1
      end

      config_file = options[:config_file]
      if config_file && !File.exist?(config_file)
        stderr.puts("ferrox: config file not found: #{config_file}")
        return 1
      end

      if options[:action] == :check
        app = load_rackup(rackup_file)
        result = Ferrox::Check.analyze(app)
        stdout.puts(result.to_s)
        return result.shareable? ? 0 : 1
      end

      server_opts = options.slice(*SERVER_OPTION_KEYS)
      cfg_opts = config_file ? Ferrox::Configuration.load_file(config_file).to_h : {}
      if !server_opts.key?(:restart_command) && !cfg_opts.key?(:restart_command)
        server_opts[:restart_command] = [RbConfig.ruby, File.expand_path($PROGRAM_NAME), *argv]
      end
      eff_processes = server_opts.fetch(:processes, cfg_opts.fetch(:processes, 1))
      eff_preload = server_opts.fetch(:preload_app, cfg_opts.fetch(:preload_app, true))
      eff_directory = server_opts.fetch(:directory, cfg_opts[:directory])

      ru_target = (eff_directory && !eff_directory.empty?) ? rackup_file : File.expand_path(rackup_file)

      server = if eff_processes > 1 && !eff_preload
        Ferrox::Server.new(nil, rackup_file: ru_target, **server_opts)
      else
        app = load_rackup(rackup_file)
        Ferrox::Server.new(app, rackup_file: ru_target, **server_opts)
      end
      server.run
      0
    rescue ArgumentError => e
      stderr.puts("ferrox: #{e.message}")
      1
    rescue Ractor::Error => e
      stderr.puts("ferrox: app is not Ractor-shareable (#{e.message}). Run with `-m threaded` or inspect blockers with `ferrox --check #{rackup_file}`.")
      1
    end
  end
end
