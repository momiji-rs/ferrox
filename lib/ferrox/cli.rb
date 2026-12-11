# frozen_string_literal: true

require "optparse"
require_relative "../ferrox"

module Ferrox
  # Command-line option parser and runner for the `ferrox` executable.
  class CLI
    SERVER_OPTION_KEYS = %i[
      host
      port
      unix
      tls_cert
      tls_key
      workers
      mode
      fiber_scheduler
      cors
      max_connections
      header_timeout
      keepalive_timeout
      request_timeout
      queue_depth
      pidfile
      log_requests
      config_file
    ].freeze

    def self.parse(argv, env = ENV)
      args = argv.dup
      options = {}

      parser = OptionParser.new do |opts|
        opts.banner = "Usage: ferrox [options] [rackup_file]"

        opts.on("-b", "--bind HOST_OR_URL", "Bind host or URL (tcp://host:port, unix:///path, host:port, or host)") do |val|
          first, second = Ferrox::Configuration.parse_bind(val)
          if first == :unix
            options[:unix] = second
          else
            options[:host] = first
            options[:port] = second if second
          end
        end

        opts.on("--unix PATH", "Unix domain socket path to listen on") do |val|
          options[:unix] = val
        end

        opts.on("--tls-cert PATH", "Path to PEM TLS certificate chain") do |val|
          options[:tls_cert] = val
        end

        opts.on("--tls-key PATH", "Path to PEM TLS private key") do |val|
          options[:tls_key] = val
        end

        opts.on("-o", "--host HOST", "Host to listen on (default: 127.0.0.1)") do |val|
          options[:host] = val
        end

        opts.on("-p", "--port PORT", Integer, "Port to listen on (default: 9292)") do |val|
          options[:port] = Ferrox::Configuration.validate_port(val)
        end

        opts.on("-w", "--workers N", Integer, "Number of worker Ractors/threads (default: 8)") do |val|
          options[:workers] = Ferrox::Configuration.validate_positive_int("workers", val)
        end

        opts.on("-m", "--mode MODE", "Concurrency mode: ractor, threaded, or auto (default: ractor)") do |val|
          options[:mode] = Ferrox::Configuration.validate_mode(val)
        end

        opts.on("-C", "--config PATH", "Path to Ferrox configuration file") do |val|
          options[:config_file] = val
        end

        opts.on("-P", "--pidfile PATH", "Path to PID file") do |val|
          options[:pidfile] = val
        end

        opts.on("--max-connections N", Integer, "Maximum concurrent connections (default: 1024)") do |val|
          options[:max_connections] = Ferrox::Configuration.validate_positive_int("max_connections", val)
        end

        opts.on("--queue-depth N", Integer, "Maximum accept queue depth (default: 1024)") do |val|
          options[:queue_depth] = Ferrox::Configuration.validate_positive_int("queue_depth", val)
        end

        opts.on("--header-timeout SEC", Float, "Request header timeout in seconds (default: 5.0)") do |val|
          options[:header_timeout] = Ferrox::Configuration.validate_non_negative_float("header_timeout", val)
        end

        opts.on("--keepalive-timeout SEC", Float, "Keep-alive idle timeout in seconds (default: 30.0)") do |val|
          options[:keepalive_timeout] = Ferrox::Configuration.validate_non_negative_float("keepalive_timeout", val)
        end

        opts.on("--request-timeout SEC", Float, "Request execution timeout in seconds (default: 30.0)") do |val|
          options[:request_timeout] = Ferrox::Configuration.validate_non_negative_float("request_timeout", val)
        end

        opts.on("--[no-]log-requests", "Log each request to stderr") do |val|
          options[:log_requests] = val
        end

        opts.on("-v", "--version", "Print version and exit") do
          options[:action] = :version
        end

        opts.on("-h", "--help", "Show this help message and exit") do
          options[:action] = :help
        end
      end

      parser.parse!(args)

      if options[:action] == :help
        options[:help_text] = parser.to_s
      end

      if args.size > 1
        raise ArgumentError, "unexpected extra arguments: #{args[1..].join(' ')}"
      end

      options[:rackup_file] = args.first || "config.ru"
      options[:action] ||= :run

      if !options.key?(:port) && !options.key?(:config_file) && env && env["PORT"] && !env["PORT"].empty?
        options[:port] = Ferrox::Configuration.validate_port(env["PORT"])
      end

      options
    end

    def self.run(argv = ARGV, env = ENV, stdout: $stdout, stderr: $stderr)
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

      require "rack"
      app = Rack::Builder.parse_file(rackup_file)
      server_opts = options.slice(*SERVER_OPTION_KEYS)
      server = Ferrox::Server.new(app, **server_opts)
      server.run
      0
    rescue OptionParser::ParseError, ArgumentError => e
      stderr.puts("ferrox: #{e.message}")
      1
    end
  end
end
