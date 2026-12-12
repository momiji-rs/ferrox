# frozen_string_literal: true

require_relative "../../ferrox"

begin
  require "rackup/handler"
rescue LoadError
  # Rackup may not be installed in minimal environments; define Rackup::Handler::Ferrox anyway.
end

module Rackup
  module Handler
    # Rackup handler adapter for running Rack applications on Ferrox::Server.
    module Ferrox
      OPTION_SPECS = [
        [:host, :Host, :to_s],
        [:port, :Port, :Integer],
        [:unix, nil, :to_s],
        [:tls_cert, nil, :to_s],
        [:tls_key, nil, :to_s],
        [:workers, :Workers, :Integer],
        [:mode, :Mode, :to_sym],
        [:max_connections, nil, :Integer],
        [:queue_depth, nil, :Integer],
        [:tls_handshake_timeout, nil, :Float],
        [:header_timeout, nil, :Float],
        [:body_timeout, nil, :Float],
        [:keepalive_timeout, nil, :Float],
        [:request_timeout, nil, :Float],
        [:shutdown_timeout, nil, :Float],
        [:max_body_size, nil, :optional_byte_size],
        [:pidfile, nil, :to_s],
        [:state_path, nil, :to_s],
        [:control_bind, nil, :to_s],
        [:control_token, nil, :to_s],
        [:config_file, nil, :to_s],
        [:cors, nil, :identity],
        [:proxy_protocol, nil, :proxy_protocol],
        [:log_requests, nil, :bool],
        [:access_log, nil, :access_log],
        [:access_log_format, nil, :access_log_format],
        [:fiber_scheduler, nil, :bool],
        [:stream_input, nil, :bool],
        [:http3, nil, :bool]
      ].freeze
      private_constant :OPTION_SPECS

      def self.run(app, **options)
        server = ::Ferrox::Server.new(app, **map_options(options))
        if block_given?
          server.start
          yield server
          server.wait
        else
          server.run
        end
      rescue Ractor::Error => e
        warn(
          "ferrox: app is not Ractor-shareable (#{e.message}). " \
          "Run with `-m threaded` / `Mode=threaded`, set `mode :threaded` in config/ferrox.rb, " \
          "or inspect blockers with `ferrox --check config.ru`."
        )
        raise
      end

      def self.valid_options
        {
          "Host=HOST" => "Hostname to listen on (default: 127.0.0.1)",
          "Port=PORT" => "Port to listen on (default: 9292)",
          "unix=PATH" => "Unix domain socket path to listen on",
          "tls_cert=PATH" => "Path to PEM TLS certificate chain",
          "tls_key=PATH" => "Path to PEM TLS private key",
          "Workers=N" => "Number of worker Ractors/threads (default: 8)",
          "Mode=MODE" => "Concurrency mode: ractor, threaded, or auto (default: threaded under Rails, ractor otherwise)",
          "max_connections=N" => "Maximum concurrent connections (default: 1024)",
          "queue_depth=N" => "Maximum accept queue depth (default: 1024)",
          "tls_handshake_timeout=SEC" => "TLS handshake timeout in seconds (default: 5.0)",
          "header_timeout=SEC" => "Request header timeout in seconds (default: 5.0)",
          "body_timeout=SEC" => "Request body inactivity timeout in seconds (default: 30.0)",
          "keepalive_timeout=SEC" => "Keep-alive idle timeout in seconds (default: 30.0)",
          "request_timeout=SEC" => "Request execution timeout in seconds (default: 30.0)",
          "shutdown_timeout=SEC" => "Graceful shutdown drain timeout in seconds (default: request_timeout)",
          "max_body_size=SIZE" => "Maximum request body size (e.g. 10MB; unlimited by default)",
          "pidfile=PATH" => "Path to PID file",
          "state_path=PATH" => "Path to control state file (JSON for ferroxctl)",
          "control_bind=ADDRESS" => "Native control plane address (host:port, tcp://..., or unix:///path)",
          "control_token=TOKEN" => "Bearer token for control /stats, /metrics, and actions",
          "proxy_protocol=MODE" => "Enable HAProxy PROXY protocol (v1, v2, auto, or off)",
          "log_requests=BOOL" => "Log requests to stderr (default: false)",
          "access_log=TARGET" => "Native Rust async access log (path, stdout, or stderr)",
          "access_log_format=FORMAT" => "Access log format: json, clf, combined, or text (default: json)",
          "config_file=PATH" => "Path to Ferrox configuration file",
          "fiber_scheduler=BOOL" => "Enable per-worker Fiber Scheduler (default: true in :ractor, false in :threaded)",
          "stream_input=BOOL" => "Enable full-duplex streaming rack.input with backpressure (default: false)",
          "http3=BOOL" => "Enable opt-in HTTP/3 over QUIC (requires TLS; default: false)"
        }
      end

      def self.map_options(options)
        mapped = {}
        OPTION_SPECS.each do |target, fallback, type|
          val = options[target]
          val = options[fallback] if val.nil? && fallback
          next if val.nil?

          mapped[target] = coerce_option(val, type)
        end
        mapped[:config_file] = "config/ferrox.rb" if !mapped.key?(:config_file) && File.exist?("config/ferrox.rb")
        if defined?(::Rails) && !mapped.key?(:mode)
          cfg_has_mode = if mapped[:config_file]
            ::Ferrox::Configuration.load_file(mapped[:config_file]).to_h.key?(:mode)
          else
            false
          end
          mapped[:mode] = :threaded unless cfg_has_mode
        end
        mapped
      end
      private_class_method :map_options

      def self.coerce_option(val, type)
        case type
        when :to_s then val.to_s
        when :to_sym then val.to_sym
        when :Integer then Integer(val)
        when :Float then Float(val)
        when :optional_byte_size then ::Ferrox::Configuration.validate_optional_byte_size("max_body_size", val)
        when :proxy_protocol then ::Ferrox::Configuration.validate_proxy_protocol(val)
        when :access_log then ::Ferrox::Configuration.validate_access_log(val)
        when :access_log_format then ::Ferrox::Configuration.validate_access_log_format(val)
        when :bool then parse_bool(val)
        when :identity then val
        end
      end
      private_class_method :coerce_option

      def self.parse_bool(value)
        case value
        when true, false
          value
        when String
          case value.strip.downcase
          when "true", "1", "yes"
            true
          when "false", "0", "no"
            false
          else
            raise ArgumentError, "invalid boolean value: #{value.inspect}"
          end
        else
          !!value
        end
      end
      private_class_method :parse_bool

      if defined?(Rackup::Handler) && Rackup::Handler.respond_to?(:register)
        Rackup::Handler.register("ferrox", self)
      end
    end
  end
end
