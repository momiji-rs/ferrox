# frozen_string_literal: true

module Ferrox
  # Ruby DSL for configuring a Ferrox::Server instance via a config file or block.
  class Configuration
    UNSET = Object.new.freeze
    VALID_MODES = %i[ractor threaded auto].freeze
    VALID_ACCESS_LOG_FORMATS = %i[json clf combined text].freeze

    def self.load_file(path)
      path_str = path.to_s
      content = File.read(path_str)
      config = new
      config.instance_eval(content, path_str, 1)
      config
    end

    def self.parse_bind(value)
      str = value.to_s.strip
      raise ArgumentError, "bind value cannot be empty" if str.empty?

      if str.match?(%r{\A[a-z][a-z0-9+.-]*://}i)
        if str.start_with?("unix://")
          path = str.delete_prefix("unix://")
          raise ArgumentError, "unix socket path cannot be empty in #{value.inspect}" if path.empty?

          return [:unix, path]
        end

        if str.start_with?("ssl://")
          str = str.delete_prefix("ssl://")
        elsif str.start_with?("tcp://")
          str = str.delete_prefix("tcp://")
        else
          raise ArgumentError, "unsupported bind scheme in #{value.inspect}"
        end
      end

      case str
      when /\A\[([^\]]+)\]:(\d+)\z/
        [Regexp.last_match(1), validate_port(Regexp.last_match(2))]
      when /\A\[([^\]]+)\]\z/
        [Regexp.last_match(1), nil]
      when /\A([^:]+):(\d+)\z/
        [Regexp.last_match(1), validate_port(Regexp.last_match(2))]
      when /\A:(\d+)\z/
        raise ArgumentError, "bind host cannot be empty in #{value.inspect}"
      else
        raise ArgumentError, "invalid port in bind #{value.inspect}" if str.count(":") == 1

        [str, nil]
      end
    end

    def self.validate_port(value)
      port_num = Integer(value)
      raise ArgumentError, "port must be between 0 and 65535 (got #{port_num})" if port_num < 0 || port_num > 65535

      port_num
    end

    def self.validate_mode(value)
      unless value.is_a?(Symbol) || value.is_a?(String)
        raise ArgumentError, "invalid mode: #{value.inspect} (expected :ractor, :threaded, or :auto)"
      end

      sym = value.to_s.downcase.to_sym
      unless VALID_MODES.include?(sym)
        raise ArgumentError, "invalid mode: #{value.inspect} (expected :ractor, :threaded, or :auto)"
      end

      sym
    end

    def self.validate_access_log_format(value)
      return :json if value.nil?

      unless value.is_a?(Symbol) || value.is_a?(String)
        raise ArgumentError,
              "invalid access_log_format: #{value.inspect} (expected :json, :clf, :combined, or :text)"
      end

      sym = value.to_s.strip.downcase.to_sym
      unless VALID_ACCESS_LOG_FORMATS.include?(sym)
        raise ArgumentError,
              "invalid access_log_format: #{value.inspect} (expected :json, :clf, :combined, or :text)"
      end

      sym
    end

    def self.validate_access_log(value)
      return nil if value.nil? || value == false

      str = case value
      when Symbol
        case value
        when :stdout, :STDOUT then "stdout"
        when :stderr, :STDERR then "stderr"
        else
          raise ArgumentError, "invalid access_log target: #{value.inspect}"
        end
      when String
        s = value.strip
        return nil if s.empty? || s.casecmp("off").zero? || s.casecmp("false").zero?

        s
      else
        raise ArgumentError, "invalid access_log: #{value.inspect} (expected file path, :stdout, :stderr, or nil)"
      end

      str.casecmp("stdout").zero? ? "stdout" : (str.casecmp("stderr").zero? ? "stderr" : str)
    end

    def self.validate_tls_verify_client(value)
      return nil if value.nil?

      unless value.is_a?(Symbol) || value.is_a?(String)
        raise ArgumentError, "invalid tls_verify_client: #{value.inspect} (expected :none, :optional, or :required)"
      end

      sym = value.to_s.downcase.to_sym
      unless %i[none optional required].include?(sym)
        raise ArgumentError, "invalid tls_verify_client: #{value.inspect} (expected :none, :optional, or :required)"
      end

      sym
    end

    def self.validate_tls_sni(value)
      return nil if value.nil?

      entries = case value
      when Hash
        return nil if value.empty?

        value.map do |host_key, cfg|
          unless cfg.is_a?(Hash)
            raise ArgumentError, "tls_sni entry for #{host_key.inspect} must be a Hash with :cert and :key"
          end

          sym_cfg = cfg.transform_keys(&:to_sym)
          hosts = host_key.is_a?(Array) ? host_key : host_key.to_s.split(",")
          { hostnames: hosts, cert: sym_cfg[:cert], key: sym_cfg[:key] }
        end
      when Array
        return nil if value.empty?

        value.map do |item|
          raise ArgumentError, "each tls_sni entry must be a Hash" unless item.is_a?(Hash)

          item.transform_keys(&:to_sym)
        end
      else
        raise ArgumentError, "invalid tls_sni: #{value.inspect} (expected Hash or Array)"
      end

      entries.map do |sym|
        cert = sym[:cert]&.to_s
        key = sym[:key]&.to_s
        raise ArgumentError, "tls_sni entry requires :cert and :key" if cert.nil? || cert.empty? || key.nil? || key.empty?

        raw_hosts = sym[:hostnames] || sym[:hostname] || sym[:host]
        hosts = Array(raw_hosts).flat_map { |h| h.to_s.split(",") }.map(&:strip).reject(&:empty?)
        raise ArgumentError, "tls_sni entry requires at least one hostname" if hosts.empty?

        hosts.each do |h|
          norm = h.sub(/\.+\z/, "").downcase
          raise ArgumentError, "SNI hostname cannot be empty" if norm.empty?

          if norm.start_with?("*.")
            rest = norm.delete_prefix("*.")
            if rest.empty? || rest.include?("*") || rest.start_with?(".")
              raise ArgumentError, "invalid wildcard SNI hostname: #{h.inspect}"
            end
          elsif norm.include?("*")
            raise ArgumentError, "wildcard '*' is only permitted as leftmost label in SNI hostname: #{h.inspect}"
          end
        end

        { hostnames: hosts, cert: cert, key: key }
      end
    end

    def self.validate_positive_int(name, value)
      int_val = Integer(value)
      raise ArgumentError, "#{name} must be positive (got #{int_val})" if int_val <= 0

      int_val
    end

    def self.validate_non_negative_float(name, value)
      float_val = Float(value)
      raise ArgumentError, "#{name} must be non-negative (got #{float_val})" if float_val < 0

      float_val
    end

    def self.validate_positive_float(name, value)
      float_val = Float(value)
      raise ArgumentError, "#{name} must be positive (got #{float_val})" if !float_val.finite? || float_val <= 0

      float_val
    end

    def self.validate_byte_size(name, value)
      bytes = case value
      when Integer
        value
      when String
        str = value.strip
        unless /\A(\d+(?:\.\d+)?)\s*(k|kb|m|mb|g|gb|b)?\z/i.match(str)
          raise ArgumentError, "invalid #{name}: #{value.inspect} (expected positive bytes or size like '256MB', '1GB')"
        end

        num = Float(Regexp.last_match(1))
        unit = (Regexp.last_match(2) || "b").downcase
        mult = case unit
        when "b" then 1
        when "k", "kb" then 1024
        when "m", "mb" then 1024 * 1024
        when "g", "gb" then 1024 * 1024 * 1024
        end
        (num * mult).round
      else
        raise ArgumentError, "invalid #{name}: #{value.inspect}"
      end
      raise ArgumentError, "#{name} must be positive (got #{bytes})" if bytes <= 0

      bytes
    end

    def self.validate_optional_byte_size(name, value)
      return nil if value.nil?
      return nil if value.is_a?(Integer) && value.zero?

      if value.is_a?(String)
        s = value.strip.downcase
        return nil if s == "0" || s == "unlimited" || s == "none"
      end

      validate_byte_size(name, value)
    end

    def self.validate_fork_worker(value)
      return false if value.nil? || value == false
      return 1000 if value == true

      int_val = case value
      when Integer then value
      when String then Integer(value, 10)
      else
        raise ArgumentError, "invalid fork_worker: #{value.inspect} (expected boolean or non-negative Integer)"
      end
      raise ArgumentError, "fork_worker must be >= 0 (got #{int_val})" if int_val < 0

      int_val
    end

    def self.validate_proxy_protocol(value)
      return false if value.nil? || value == false
      return :auto if value == true

      unless value.is_a?(Symbol) || value.is_a?(String)
        raise ArgumentError, "invalid proxy_protocol: #{value.inspect} (expected false, :v1, :v2, or :auto)"
      end

      case value.to_s.strip.downcase
      when "off", "none", "false"
        false
      when "auto", "true"
        :auto
      when "v1"
        :v1
      when "v2"
        :v2
      else
        raise ArgumentError, "invalid proxy_protocol: #{value.inspect} (expected false, :v1, :v2, or :auto)"
      end
    end

    def self.proxy_protocol_to_native(value)
      case validate_proxy_protocol(value)
      when :v1 then "v1"
      when :v2 then "v2"
      when :auto then "auto"
      else "off"
      end
    end

    def self.parse_bind_spec(value)
      str = value.to_s.strip
      raise ArgumentError, "bind value cannot be empty" if str.empty?

      base_str = str.include?("?") ? str.split("?", 2).first : str
      is_ssl = base_str.match?(%r{\Assl://}i)

      extra_params = {}
      if str.include?("?")
        base, query = str.split("?", 2)
        str = base
        require "uri"
        URI.decode_www_form(query.to_s).each do |k, v|
          case k
          when "proxy_protocol"
            extra_params[:proxy_protocol] = validate_proxy_protocol(v)
          when "cert"
            raise ArgumentError, "tls parameter #{k.inspect} requires ssl:// bind scheme in #{value.inspect}" unless is_ssl

            extra_params[:tls_cert] = v
          when "key"
            raise ArgumentError, "tls parameter #{k.inspect} requires ssl:// bind scheme in #{value.inspect}" unless is_ssl

            extra_params[:tls_key] = v
          when "ca"
            raise ArgumentError, "tls parameter #{k.inspect} requires ssl:// bind scheme in #{value.inspect}" unless is_ssl

            extra_params[:tls_ca] = v unless v.empty?
          when "verify_client", "verify_mode"
            raise ArgumentError, "tls parameter #{k.inspect} requires ssl:// bind scheme in #{value.inspect}" unless is_ssl

            mapped = case v.to_s.strip.downcase
            when "peer" then :optional
            when "force_peer" then :required
            else v
            end
            extra_params[:tls_verify_client] = validate_tls_verify_client(mapped)
          else
            raise ArgumentError, "unsupported bind query parameter #{k.inspect} in #{value.inspect}"
          end
        end
      end

      if is_ssl
        if extra_params[:tls_cert].nil? || extra_params[:tls_cert].empty? ||
           extra_params[:tls_key].nil? || extra_params[:tls_key].empty?
          raise ArgumentError, "ssl:// bind requires both cert and key parameters in #{value.inspect}"
        end
        if %i[optional required].include?(extra_params[:tls_verify_client]) &&
           (extra_params[:tls_ca].nil? || extra_params[:tls_ca].empty?)
          raise ArgumentError, "ssl:// bind ca parameter is required when verify_client is enabled in #{value.inspect}"
        end
        extra_params[:tls] = true
      end

      first, second = parse_bind(str)
      entry = if first == :unix
        { unix: second }
      else
        h = { host: first }
        h[:port] = second if second
        h
      end
      entry.merge!(extra_params)
      entry
    end

    def initialize(&block)
      @options = {}
      @cors_rules = []
      @binds = []
      @plugins = []
      @sidecars = []
      instance_eval(&block) if block_given?
    end

    def bind(host_or_url, port_num = nil, proxy_protocol: UNSET)
      first_bind = @binds.empty?
      if port_num.nil?
        entry = self.class.parse_bind_spec(host_or_url)
        if entry[:unix]
          unix(entry[:unix]) if first_bind
        else
          if first_bind
            host(entry[:host])
            port(entry[:port]) if entry.key?(:port)
          end
        end
      else
        validated_port = self.class.validate_port(port_num)
        if first_bind
          host(host_or_url)
          port(validated_port)
        end
        entry = { host: host_or_url.to_s, port: validated_port }
      end
      if !proxy_protocol.equal?(UNSET)
        entry[:proxy_protocol] = self.class.validate_proxy_protocol(proxy_protocol)
      end
      if first_bind
        if entry.key?(:proxy_protocol) && !@options.key?(:proxy_protocol)
          @options[:proxy_protocol] = entry[:proxy_protocol]
        end
        @options[:http3] = entry[:http3] if entry.key?(:http3) && !@options.key?(:http3)
        if entry[:tls]
          @options[:tls_cert] ||= entry[:tls_cert]
          @options[:tls_key] ||= entry[:tls_key]
          @options[:tls_ca] ||= entry[:tls_ca] if entry[:tls_ca]
          @options[:tls_verify_client] ||= entry[:tls_verify_client] if entry[:tls_verify_client]
        end
      end
      @binds << entry
      self
    end

    def ssl_bind(host_or_ip, port_num, cert:, key:, ca: nil, verify_client: nil, sni: nil, proxy_protocol: UNSET, http3: UNSET)
      first_bind = @binds.empty?
      validated_port = self.class.validate_port(port_num)
      cert_s = cert.to_s
      key_s = key.to_s
      raise ArgumentError, "ssl_bind requires cert and key" if cert_s.empty? || key_s.empty?

      ca_s = ca && !ca.to_s.empty? ? ca.to_s : nil
      vc = verify_client.nil? ? nil : self.class.validate_tls_verify_client(verify_client)
      if %i[optional required].include?(vc) && ca_s.nil?
        raise ArgumentError, "ssl_bind ca is required when verify_client is enabled"
      end
      validated_sni = self.class.validate_tls_sni(sni)

      entry = {
        host: host_or_ip.to_s,
        port: validated_port,
        tls: true,
        tls_cert: cert_s,
        tls_key: key_s
      }
      entry[:tls_ca] = ca_s if ca_s
      entry[:tls_verify_client] = vc unless vc.nil?
      entry[:tls_sni] = validated_sni if validated_sni
      unless proxy_protocol.equal?(UNSET)
        entry[:proxy_protocol] = self.class.validate_proxy_protocol(proxy_protocol)
      end
      entry[:http3] = !!http3 unless http3.equal?(UNSET)

      if first_bind
        host(entry[:host])
        port(validated_port)
        @options[:tls_cert] ||= cert_s
        @options[:tls_key] ||= key_s
        @options[:tls_ca] ||= ca_s if ca_s
        @options[:tls_verify_client] ||= vc unless vc.nil?
        @options[:tls_sni] ||= validated_sni if validated_sni
        if entry.key?(:proxy_protocol) && !@options.key?(:proxy_protocol)
          @options[:proxy_protocol] = entry[:proxy_protocol]
        end
        @options[:http3] = entry[:http3] if entry.key?(:http3) && !@options.key?(:http3)
      end

      @binds << entry
      self
    end

    def binds
      @binds.map(&:dup)
    end

    def host(val = UNSET)
      return @options[:host] if val.equal?(UNSET)

      @options[:host] = val.to_s
    end

    def port(val = UNSET)
      return @options[:port] if val.equal?(UNSET)

      @options[:port] = self.class.validate_port(val)
    end

    def workers(val = UNSET)
      return @options[:workers] if val.equal?(UNSET)

      @options[:workers] = self.class.validate_positive_int("workers", val)
    end

    def processes(val = UNSET)
      return @options[:processes] if val.equal?(UNSET)

      @options[:processes] = self.class.validate_positive_int("processes", val)
    end

    def max_workers(val = UNSET)
      return @options[:max_workers] if val.equal?(UNSET)

      @options[:max_workers] = val.nil? ? nil : self.class.validate_positive_int("max_workers", val)
    end

    def max_processes(val = UNSET)
      return @options[:max_processes] if val.equal?(UNSET)

      @options[:max_processes] = val.nil? ? nil : self.class.validate_positive_int("max_processes", val)
    end

    def preload_app(val = UNSET)
      return @options[:preload_app] if val.equal?(UNSET)

      @options[:preload_app] = !!val
    end

    def nakayoshi_fork(val = UNSET)
      return @options[:nakayoshi_fork] if val.equal?(UNSET)

      @options[:nakayoshi_fork] = !!val
    end

    def fork_worker(val = UNSET)
      return @options[:fork_worker] if val.equal?(UNSET)

      @options[:fork_worker] = self.class.validate_fork_worker(val)
    end

    def before_refork(cb = nil, &block)
      register_hook(:before_refork, cb, block)
    end

    def after_refork(cb = nil, &block)
      register_hook(:after_refork, cb, block)
    end

    def directory(val = UNSET)
      return @options[:directory] if val.equal?(UNSET)

      @options[:directory] = val&.to_s
    end

    def before_fork(cb = nil, &block)
      register_hook(:before_fork, cb, block)
    end

    def after_fork(cb = nil, &block)
      register_hook(:after_fork, cb, block)
    end

    def before_phased_restart(cb = nil, &block)
      register_hook(:before_phased_restart, cb, block)
    end

    def after_phased_restart(cb = nil, &block)
      register_hook(:after_phased_restart, cb, block)
    end

    def before_hot_restart(cb = nil, &block)
      register_hook(:before_hot_restart, cb, block)
    end

    def restart_command(val = UNSET)
      return @options[:restart_command] if val.equal?(UNSET)

      @options[:restart_command] = case val
      when nil
        nil
      when Array
        val.map(&:to_s)
      else
        val.to_s
      end
    end

    def mode(val = UNSET)
      return @options[:mode] if val.equal?(UNSET)

      @options[:mode] = self.class.validate_mode(val)
    end

    def fiber_scheduler(val = UNSET)
      return @options[:fiber_scheduler] if val.equal?(UNSET)

      @options[:fiber_scheduler] = !!val
    end

    def early_hints(val = UNSET)
      return @options[:early_hints] if val.equal?(UNSET)

      @options[:early_hints] = !!val
    end

    def stream_input(val = UNSET)
      return @options[:stream_input] if val.equal?(UNSET)

      @options[:stream_input] = !!val
    end

    def http3(val = UNSET)
      return @options[:http3] if val.equal?(UNSET)

      @options[:http3] = !!val
    end

    def proxy_protocol(val = UNSET)
      return @options[:proxy_protocol] if val.equal?(UNSET)

      @options[:proxy_protocol] = self.class.validate_proxy_protocol(val)
    end

    def max_connections(val = UNSET)
      return @options[:max_connections] if val.equal?(UNSET)

      @options[:max_connections] = self.class.validate_positive_int("max_connections", val)
    end

    def header_timeout(val = UNSET)
      return @options[:header_timeout] if val.equal?(UNSET)

      @options[:header_timeout] = self.class.validate_non_negative_float("header_timeout", val)
    end

    def tls_handshake_timeout(val = UNSET)
      return @options[:tls_handshake_timeout] if val.equal?(UNSET)

      @options[:tls_handshake_timeout] = self.class.validate_non_negative_float("tls_handshake_timeout", val)
    end

    def body_timeout(val = UNSET)
      return @options[:body_timeout] if val.equal?(UNSET)

      @options[:body_timeout] = self.class.validate_non_negative_float("body_timeout", val)
    end

    def keepalive_timeout(val = UNSET)
      return @options[:keepalive_timeout] if val.equal?(UNSET)

      @options[:keepalive_timeout] = self.class.validate_non_negative_float("keepalive_timeout", val)
    end

    def request_timeout(val = UNSET)
      return @options[:request_timeout] if val.equal?(UNSET)

      @options[:request_timeout] = self.class.validate_non_negative_float("request_timeout", val)
    end

    def shutdown_timeout(val = UNSET)
      return @options[:shutdown_timeout] if val.equal?(UNSET)

      @options[:shutdown_timeout] = val.nil? ? nil : self.class.validate_non_negative_float("shutdown_timeout", val)
    end

    def worker_timeout(val = UNSET)
      return @options[:worker_timeout] if val.equal?(UNSET)

      @options[:worker_timeout] = val.nil? ? nil : self.class.validate_positive_float("worker_timeout", val)
    end

    def max_worker_rss(val = UNSET)
      return @options[:max_worker_rss] if val.equal?(UNSET)

      @options[:max_worker_rss] = val.nil? ? nil : self.class.validate_byte_size("max_worker_rss", val)
    end

    def max_body_size(val = UNSET)
      return @options[:max_body_size] if val.equal?(UNSET)

      @options[:max_body_size] = self.class.validate_optional_byte_size("max_body_size", val)
    end

    def queue_depth(val = UNSET)
      return @options[:queue_depth] if val.equal?(UNSET)

      @options[:queue_depth] = self.class.validate_positive_int("queue_depth", val)
    end

    def pidfile(val = UNSET)
      return @options[:pidfile] if val.equal?(UNSET)

      @options[:pidfile] = val&.to_s
    end

    def state_path(val = UNSET)
      return @options[:state_path] if val.equal?(UNSET)

      @options[:state_path] = val&.to_s
    end

    def control_bind(val = UNSET)
      return @options[:control_bind] if val.equal?(UNSET)

      @options[:control_bind] = val&.to_s
    end

    def control_token(val = UNSET)
      return @options[:control_token] if val.equal?(UNSET)

      @options[:control_token] = val&.to_s
    end

    def lowlevel_error_handler(cb = nil, &block)
      handler = block || cb
      return @options[:lowlevel_error_handler] unless handler

      @options[:lowlevel_error_handler] = handler
    end

    def on_error(cb = nil, &block)
      register_hook(:on_error, cb, block)
    end

    def after_boot(cb = nil, &block)
      register_hook(:after_boot, cb, block)
    end

    def after_worker_boot(cb = nil, &block)
      register_hook(:after_worker_boot, cb, block)
    end

    def before_worker_shutdown(cb = nil, &block)
      register_hook(:before_worker_shutdown, cb, block)
    end

    def after_request_complete(cb = nil, &block)
      register_hook(:after_request_complete, cb, block)
    end

    def out_of_band(cb = nil, &block)
      register_hook(:out_of_band, cb, block)
    end

    def before_shutdown(cb = nil, &block)
      register_hook(:before_shutdown, cb, block)
    end

    def after_stopped(cb = nil, &block)
      register_hook(:after_stopped, cb, block)
    end

    def on_worker_exit(cb = nil, &block)
      register_hook(:on_worker_exit, cb, block)
    end

    def unix(val = UNSET)
      return @options[:unix] if val.equal?(UNSET)

      @options[:unix] = val&.to_s
    end

    def tls_cert(val = UNSET)
      return @options[:tls_cert] if val.equal?(UNSET)

      @options[:tls_cert] = val&.to_s
    end

    def tls_key(val = UNSET)
      return @options[:tls_key] if val.equal?(UNSET)

      @options[:tls_key] = val&.to_s
    end

    def tls_ca(val = UNSET)
      return @options[:tls_ca] if val.equal?(UNSET)

      @options[:tls_ca] = val&.to_s
    end

    def tls_verify_client(val = UNSET)
      return @options[:tls_verify_client] if val.equal?(UNSET)

      @options[:tls_verify_client] = self.class.validate_tls_verify_client(val)
    end

    def tls_sni(val = UNSET)
      return @options[:tls_sni] if val.equal?(UNSET)

      @options[:tls_sni] = self.class.validate_tls_sni(val)
    end

    def tls(cert:, key:, ca: nil, verify_client: nil, sni: nil)
      tls_cert(cert)
      tls_key(key)
      tls_ca(ca) if ca
      tls_verify_client(verify_client) unless verify_client.nil?
      tls_sni(sni) unless sni.nil?
      self
    end

    def log_requests(val = UNSET)
      return @options[:log_requests] if val.equal?(UNSET)

      @options[:log_requests] = !!val
    end

    def access_log(val = UNSET, format: UNSET)
      return @options[:access_log] if val.equal?(UNSET) && format.equal?(UNSET)

      @options[:access_log] = self.class.validate_access_log(val) unless val.equal?(UNSET)
      access_log_format(format) unless format.equal?(UNSET)
      @options[:access_log]
    end

    def access_log_format(val = UNSET)
      return @options[:access_log_format] if val.equal?(UNSET)

      @options[:access_log_format] = self.class.validate_access_log_format(val)
    end

    def restart_file(val = UNSET)
      return @options[:restart_file] if val.equal?(UNSET)

      @options[:restart_file] = val&.to_s
    end

    def tmp_restart(path = "tmp/restart.txt")
      restart_file(path)
      self
    end

    def plugin(name, **opts)
      klass = Ferrox::Plugin.find(name)
      sym = name.to_s.strip.downcase.to_sym
      instance = klass.new(name: sym, options: opts)
      instance.config(self)
      @plugins << { name: sym, options: opts, configured: true }
      self
    end

    def plugins
      @plugins.map(&:dup)
    end

    def supervise(name, command: nil, env: {}, chdir: nil, respawn: true, max_restarts: nil, grace_timeout: 10.0, &block)
      raise ArgumentError, "supervise name cannot be empty" if name.nil? || name.to_s.strip.empty?
      if (command.nil? || (command.respond_to?(:empty?) && command.empty?)) && block.nil?
        raise ArgumentError, "supervise #{name.inspect} requires either :command or a block"
      end

      @sidecars << {
        name: name.to_sym,
        command: command,
        env: env || {},
        chdir: chdir&.to_s,
        respawn: !!respawn,
        max_restarts: max_restarts,
        grace_timeout: Float(grace_timeout),
        block: block
      }
      self
    end

    def sidecars
      @sidecars.map(&:dup)
    end

    def cors(rule = nil, **rule_opts)
      opts = rule ? rule.transform_keys(&:to_sym).merge(rule_opts) : rule_opts
      raise ArgumentError, "cors rule requires :origins" unless opts.key?(:origins)

      @cors_rules << opts
      @options[:cors] = @cors_rules
      opts
    end
    alias cors_rule cors

    def cors_rules
      @cors_rules.dup
    end

    def to_h
      result = @options.dup
      result.each do |k, v|
        result[k] = v.dup if v.is_a?(Array)
      end
      result[:cors] = @cors_rules.map(&:dup) if result.key?(:cors)
      result[:binds] = @binds.map(&:dup) if @binds.size > 1
      result[:plugins] = @plugins.map(&:dup) unless @plugins.empty?
      result[:sidecars] = @sidecars.map(&:dup) unless @sidecars.empty?
      result
    end

    private

    def register_hook(key, cb, block)
      handler = block || cb
      return @options[key] unless handler

      existing = @options[key]
      @options[key] = case existing
      when nil
        handler
      when Array
        existing << handler
      else
        [existing, handler]
      end
      handler
    end
  end
end
