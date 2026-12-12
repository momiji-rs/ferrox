# frozen_string_literal: true

module Ferrox
  class EmptyInput
    def gets = nil

    def read(length = nil, outbuf = nil)
      if length.nil?
        if outbuf
          outbuf.clear
          outbuf.force_encoding(Encoding::BINARY)
          return outbuf
        end
        return (+"").b
      end

      len = Integer(length)
      raise ArgumentError, "negative length #{len} given" if len.negative?

      if outbuf
        outbuf.clear
        outbuf.force_encoding(Encoding::BINARY)
        return len.zero? ? outbuf : nil
      end
      len.zero? ? (+"").b : nil
    end

    def each = nil
    def rewind = 0
    def size = 0
    def eof? = true
    def binmode = self
    def binmode? = true
    def set_encoding(*) = self
    def external_encoding = Encoding::BINARY
    def close = nil

    INSTANCE = Ractor.make_shareable(new.freeze)
  end

  class StringInput
    def initialize(str)
      @buf = str.encoding == Encoding::BINARY ? str : str.b
      @pos = 0
      @closed = false
    end

    def gets
      return nil if @pos >= @buf.bytesize

      idx = @buf.index("\n", @pos)
      if idx
        line = @buf.byteslice(@pos, idx - @pos + 1)
        @pos = idx + 1
        line
      else
        line = @buf.byteslice(@pos, @buf.bytesize - @pos)
        @pos = @buf.bytesize
        line
      end
    end

    def read(length = nil, outbuf = nil)
      if length.nil?
        rem = @buf.bytesize - @pos
        chunk = rem.positive? ? @buf.byteslice(@pos, rem) : (+"").b
        @pos = @buf.bytesize
        if outbuf
          outbuf.replace(chunk)
          outbuf.force_encoding(Encoding::BINARY)
          return outbuf
        end
        return chunk
      end

      len = Integer(length)
      raise ArgumentError, "negative length #{len} given" if len.negative?

      if len.zero?
        if outbuf
          outbuf.clear
          outbuf.force_encoding(Encoding::BINARY)
          return outbuf
        end
        return (+"").b
      end

      rem = @buf.bytesize - @pos
      if rem <= 0
        if outbuf
          outbuf.clear
          outbuf.force_encoding(Encoding::BINARY)
        end
        return nil
      end

      take = rem < len ? rem : len
      chunk = @buf.byteslice(@pos, take)
      @pos += take
      if outbuf
        outbuf.replace(chunk)
        outbuf.force_encoding(Encoding::BINARY)
        return outbuf
      end
      chunk
    end

    def each
      return enum_for(:each) unless block_given?

      while (line = gets)
        yield line
      end
      self
    end

    def rewind
      @pos = 0
      0
    end

    def size
      @buf.bytesize
    end

    def pos
      @pos
    end

    def eof?
      @pos >= @buf.bytesize
    end

    def binmode
      self
    end

    def binmode?
      true
    end

    def set_encoding(*)
      self
    end

    def external_encoding
      Encoding::BINARY
    end

    def close
      @closed = true
      nil
    end

    def closed?
      @closed
    end

    def string
      @buf
    end
  end

  class FileInput
    def initialize(fd, size)
      @size = size
      @io = IO.for_fd(fd, "rb", encoding: Encoding::BINARY, autoclose: true)
    rescue StandardError
      Native.close_fd(fd) if fd && fd >= 0
      raise
    end

    def gets
      @io.gets
    end

    def read(length = nil, outbuf = nil)
      if length.nil?
        data = @io.read(nil, outbuf)
        data&.force_encoding(Encoding::BINARY)
        return data
      end

      len = Integer(length)
      raise ArgumentError, "negative length #{len} given" if len.negative?

      if len.zero?
        if outbuf
          outbuf.clear
          outbuf.force_encoding(Encoding::BINARY)
          return outbuf
        end
        return (+"").b
      end

      data = @io.read(len, outbuf)
      data&.force_encoding(Encoding::BINARY)
      data
    end

    def each
      return enum_for(:each) unless block_given?

      while (line = gets)
        yield line
      end
      self
    end

    def rewind
      @io.rewind
      0
    end

    def size = @size
    def pos = @io.pos
    def eof? = @io.eof?

    def binmode
      @io.binmode
      self
    end

    def binmode? = true
    def set_encoding(*) = self
    def external_encoding = Encoding::BINARY

    def close
      @io.close unless @io.closed?
      nil
    end

    def closed? = @io.closed?
    def to_io = @io
  end

  class StreamInput
    DEFAULT_CHUNK_SIZE = 65_536

    def initialize(native)
      @native = native
      @buf = +"".b
      @closed = false
      @bp_r = nil
      @bp_w = nil
    end

    def read(length = nil, outbuf = nil)
      raise IOError, "closed stream" if @closed

      if length.nil?
        buf = +"".b
        unless @buf.empty?
          buf << @buf
          @buf.clear
        end
        while (chunk = read_chunk(DEFAULT_CHUNK_SIZE))
          buf << chunk
        end
        return assign_outbuf(outbuf, buf) if outbuf

        return buf
      end

      len = Integer(length)
      raise ArgumentError, "negative length #{len} given" if len.negative?

      if len.zero?
        return assign_outbuf(outbuf, +"".b) if outbuf

        return +"".b
      end

      chunk = if @buf.empty?
                read_chunk(len)
              else
                @buf.slice!(0, len)
              end

      if chunk.nil?
        assign_outbuf(outbuf, +"".b) if outbuf
        return nil
      end

      outbuf ? assign_outbuf(outbuf, chunk) : chunk
    end

    def gets
      raise IOError, "closed stream" if @closed

      loop do
        idx = @buf.index("\n".b)
        return @buf.slice!(0, idx + 1) if idx

        chunk = read_chunk(DEFAULT_CHUNK_SIZE)
        if chunk.nil?
          return nil if @buf.empty?

          res = @buf
          @buf = +"".b
          return res
        end
        @buf << chunk
      end
    end

    def each
      return enum_for(:each) unless block_given?

      while (chunk = read(DEFAULT_CHUNK_SIZE))
        yield chunk unless chunk.empty?
      end
      nil
    end

    def trailers = @native.trailers

    def eof?
      @buf.empty? && @native.eof?
    end

    def closed? = @closed || @native.closed?

    def close
      return nil if @closed

      @closed = true
      @buf.clear
      @native.close
      if @bp_w
        @bp_w.close rescue nil
        @bp_w = nil
      end
      if @bp_r
        @bp_r.close rescue nil
        @bp_r = nil
      end
      nil
    end

    def binmode = self
    def binmode? = true
    def set_encoding(*_args) = self
    def external_encoding = Encoding::BINARY

    private

    def assign_outbuf(outbuf, data)
      outbuf.replace(data)
      outbuf.force_encoding(Encoding::BINARY)
      outbuf
    end

    def read_chunk(max_len)
      res = @native.read_nonblock(max_len)
      unless res.equal?(:wait_readable)
        res&.force_encoding(Encoding::BINARY)
        return res
      end

      if Fiber.scheduler
        @bp_r, @bp_w = IO.pipe unless @bp_r
        loop do
          loop do
            begin
              @bp_r.read_nonblock(64)
            rescue IO::WaitReadable, EOFError
              break
            end
          end

          res = @native.read_nonblock(max_len)
          unless res.equal?(:wait_readable)
            res&.force_encoding(Encoding::BINARY)
            return res
          end

          @native.arm_wake(@bp_w.fileno)
          begin
            res = @native.read_nonblock(max_len)
            unless res.equal?(:wait_readable)
              res&.force_encoding(Encoding::BINARY)
              return res
            end
            @bp_r.wait_readable
          ensure
            @native.disarm_wake
          end
        end
      else
        res = @native.read_blocking(max_len)
        res&.force_encoding(Encoding::BINARY)
        res
      end
    end
  end

  class ErrorsStream
    def puts(*args) = $stderr.puts(*args)
    def write(str) = $stderr.write(str)
    def flush = $stderr.flush
    def close = nil

    INSTANCE = Ractor.make_shareable(new.freeze)
  end

  class ResponseStream
    STREAM_PIECE_BYTES = 262_144

    def initialize(worker, cid)
      @worker = worker
      @cid = cid
      @closed = false
      @read_closed = false
      @bp_r = nil
      @bp_w = nil
      @trailers = nil
    end

    def read(length = nil, outbuf = nil)
      raise IOError, "closed stream" if @closed || @read_closed

      EmptyInput::INSTANCE.read(length, outbuf)
    end

    def write(data)
      raise IOError, "closed stream" if @closed

      str = data.is_a?(String) ? data : data.to_s
      return 0 if str.empty?

      if Fiber.scheduler
        write_with_scheduler(str)
      else
        raise IOError, "broken pipe" unless @worker.stream_write(@cid, str)
      end

      str.bytesize
    end

    def <<(data)
      write(data)
      self
    end

    def puts(*args)
      if args.empty?
        write("\n")
      else
        args.each do |arg|
          str = arg.is_a?(String) ? arg : arg.to_s
          write(str.end_with?("\n") ? str : "#{str}\n")
        end
      end
      nil
    end

    def flush
      raise IOError, "closed stream" if @closed

      self
    end

    def close_read
      @read_closed = true
      nil
    end

    def write_trailers(hash)
      raise IOError, "closed stream" if @closed
      return self unless hash.is_a?(Hash) && !hash.empty?

      @trailers ||= {}
      @trailers.merge!(hash)
      self
    end

    def close_write(trailers: nil)
      return nil if @closed

      @closed = true
      cleanup_backpressure_pipe!
      merged = if trailers.is_a?(Hash) && !trailers.empty?
        @trailers ? @trailers.merge(trailers) : trailers
      else
        @trailers
      end
      if merged && !merged.empty?
        @worker.stream_finish_with_trailers(@cid, true, merged)
      else
        @worker.stream_finish(@cid, true)
      end
      nil
    end
    alias close close_write

    def closed?
      @closed
    end

    def abort!
      return nil if @closed

      @closed = true
      cleanup_backpressure_pipe!
      @worker.stream_finish(@cid, false)
      nil
    end

    private

    def write_with_scheduler(str)
      total = str.bytesize
      if total <= STREAM_PIECE_BYTES
        write_piece_with_scheduler(str)
        return
      end

      off = 0
      while off < total
        piece = str.byteslice(off, STREAM_PIECE_BYTES)
        write_piece_with_scheduler(piece)
        off += piece.bytesize
      end
    end

    def write_piece_with_scheduler(piece)
      loop do
        rc = @worker.stream_write_nonblock(@cid, piece)
        return if rc == 1
        raise IOError, "broken pipe" if rc == -1

        @bp_r, @bp_w = IO.pipe unless @bp_r
        drain_backpressure_pipe!
        raise IOError, "broken pipe" unless @worker.stream_arm_wake(@cid, @bp_w.fileno)

        @bp_r.wait_readable
        @worker.stream_disarm_wake(@cid)
      end
    end

    def drain_backpressure_pipe!
      loop do
        @bp_r.read_nonblock(64)
      rescue IO::WaitReadable, EOFError
        break
      end
    end

    def cleanup_backpressure_pipe!
      @worker.stream_disarm_wake(@cid)
      @bp_r&.close rescue nil
      @bp_w&.close rescue nil
      @bp_r = nil
      @bp_w = nil
    end
  end

  class Hijack
    def initialize(worker, cid, env)
      @worker = worker
      @cid = cid
      @env = env
      @hijacked = false
      @io = nil
    end

    def call
      return @io if @hijacked

      res = @worker.hijack(@cid)
      raise IOError, "connection is no longer available for hijack" unless res

      fd, is_unix, leftover = res
      require "socket" unless defined?(TCPSocket)
      io = is_unix ? UNIXSocket.for_fd(fd) : TCPSocket.for_fd(fd)
      io.binmode
      io.sync = true
      io.ungetbyte(leftover) if leftover && !leftover.empty?
      @hijacked = true
      @io = io
      @env[Server::RACK_HIJACK_IO] = io
      io
    end

    def reset!(cid, env)
      @cid = cid
      @env = env
      @hijacked = false
      @io = nil
      self
    end

    def hijacked?
      @hijacked
    end
  end

  class EarlyHints
    def initialize(worker, cid = 0)
      @worker = worker
      @cid = cid
    end

    def reset!(cid)
      @cid = cid
      self
    end

    def call(headers)
      return false unless headers.is_a?(Hash) && !headers.empty?

      @worker.send_early_hints(@cid, headers)
    end
  end

  class Server
    ERROR_HEADERS = Ractor.make_shareable({ "content-type" => "text/plain" }.freeze)
    ERROR_BODY = Ractor.make_shareable(["Internal Server Error\n".freeze].freeze)
    EMPTY_STRING = "".freeze
    RACK_HIJACK = "rack.hijack".freeze
    RACK_HIJACK_IO = "rack.hijack_io".freeze
    RACK_UPGRADE = "rack.upgrade".freeze
    RACK_UPGRADE_Q = "rack.upgrade?".freeze
    RACK_EARLY_HINTS = "rack.early_hints".freeze
    RACK_RESPONSE_TRAILERS = "rack.response_trailers".freeze

    UNSET = Object.new.freeze

    DEFAULTS = {
      host: "127.0.0.1",
      port: 9292,
      processes: 1,
      max_processes: nil,
      preload_app: true,
      app_loader: nil,
      rackup_file: nil,
      directory: nil,
      workers: 8,
      max_workers: nil,
      mode: :ractor,
      fiber_scheduler: nil,
      early_hints: false,
      stream_input: false,
      http3: false,
      cors: [],
      max_connections: 1024,
      tls_handshake_timeout: 5.0,
      header_timeout: 5.0,
      body_timeout: 30.0,
      keepalive_timeout: 30.0,
      request_timeout: 30.0,
      shutdown_timeout: nil,
      max_body_size: nil,
      worker_timeout: nil,
      max_worker_rss: nil,
      queue_depth: 1024,
      pidfile: nil,
      state_path: nil,
      control_bind: nil,
      control_token: nil,
      lowlevel_error_handler: nil,
      on_error: nil,
      after_boot: nil,
      after_worker_boot: nil,
      before_worker_shutdown: nil,
      after_request_complete: nil,
      out_of_band: nil,
      before_shutdown: nil,
      after_stopped: nil,
      on_worker_exit: nil,
      log_requests: false,
      access_log: nil,
      access_log_format: :json,
      unix: nil,
      binds: nil,
      proxy_protocol: false,
      tls_cert: nil,
      tls_key: nil,
      tls_ca: nil,
      tls_verify_client: nil,
      tls_sni: nil,
      before_fork: nil,
      after_fork: nil,
      nakayoshi_fork: false,
      fork_worker: false,
      before_refork: nil,
      after_refork: nil,
      before_phased_restart: nil,
      after_phased_restart: nil,
      before_hot_restart: nil,
      restart_command: nil,
      restart_file: nil,
      plugins: [],
      sidecars: []
    }.freeze

    attr_reader :host, :port, :ports, :processes, :max_processes, :workers, :max_workers, :mode,
                :fiber_scheduler, :pidfile, :state_path, :unix, :proxy_protocol,
                :tls_cert, :tls_key, :tls_ca, :tls_verify_client, :tls_sni,
                :child_pids, :control_bind, :control_port, :preload_app, :directory, :phased_restarts,
                :nakayoshi_fork, :fork_worker, :reforks,
                :worker_timeout, :max_worker_rss, :watchdog_kills, :rss_rotations,
                :inherited_listeners, :restart_command, :restart_file, :file_restarts,
                :tls_handshake_timeout, :shutdown_timeout, :body_timeout, :max_body_size,
                :stream_input, :http3, :h3_ports,
                :access_log, :access_log_format, :plugins, :sidecars

    def initialize(
      app = nil,
      host: UNSET,
      port: UNSET,
      processes: UNSET,
      max_processes: UNSET,
      preload_app: UNSET,
      app_loader: UNSET,
      rackup_file: UNSET,
      directory: UNSET,
      workers: UNSET,
      max_workers: UNSET,
      mode: UNSET,
      fiber_scheduler: UNSET,
      early_hints: UNSET,
      stream_input: UNSET,
      http3: UNSET,
      cors: UNSET,
      max_connections: UNSET,
      tls_handshake_timeout: UNSET,
      header_timeout: UNSET,
      body_timeout: UNSET,
      keepalive_timeout: UNSET,
      request_timeout: UNSET,
      shutdown_timeout: UNSET,
      max_body_size: UNSET,
      worker_timeout: UNSET,
      max_worker_rss: UNSET,
      queue_depth: UNSET,
      pidfile: UNSET,
      state_path: UNSET,
      control_bind: UNSET,
      control_token: UNSET,
      lowlevel_error_handler: UNSET,
      on_error: UNSET,
      after_boot: UNSET,
      after_worker_boot: UNSET,
      before_worker_shutdown: UNSET,
      after_request_complete: UNSET,
      out_of_band: UNSET,
      before_shutdown: UNSET,
      after_stopped: UNSET,
      on_worker_exit: UNSET,
      log_requests: UNSET,
      access_log: UNSET,
      access_log_format: UNSET,
      unix: UNSET,
      binds: UNSET,
      proxy_protocol: UNSET,
      tls_cert: UNSET,
      tls_key: UNSET,
      tls_ca: UNSET,
      tls_verify_client: UNSET,
      tls_sni: UNSET,
      before_fork: UNSET,
      after_fork: UNSET,
      nakayoshi_fork: UNSET,
      fork_worker: UNSET,
      before_refork: UNSET,
      after_refork: UNSET,
      before_phased_restart: UNSET,
      after_phased_restart: UNSET,
      before_hot_restart: UNSET,
      restart_command: UNSET,
      restart_file: UNSET,
      plugins: UNSET,
      sidecars: UNSET,
      config_file: nil
    )
      @config_file = config_file
      cfg_opts = if config_file
        Ferrox::Configuration.load_file(config_file).to_h
      else
        {}
      end

      resolve = ->(val, key) { val.equal?(UNSET) ? cfg_opts.fetch(key, DEFAULTS[key]) : val }

      @processes = Integer(resolve.call(processes, :processes))
      raise ArgumentError, "processes must be positive (got #{@processes})" if @processes <= 0

      @multiprocess = @processes > 1
      raw_max_processes = resolve.call(max_processes, :max_processes)
      @max_processes = if raw_max_processes.nil?
        [@processes, 64].max
      else
        val = Integer(raw_max_processes)
        raise ArgumentError, "max_processes (#{val}) must be >= processes (#{@processes})" if val < @processes

        val
      end

      @preload_app = !!resolve.call(preload_app, :preload_app)
      @app_loader = resolve.call(app_loader, :app_loader)
      @rackup_file = resolve.call(rackup_file, :rackup_file)
      @directory = resolve.call(directory, :directory)

      if @app_loader && !@app_loader.respond_to?(:call)
        raise ArgumentError, "app_loader must respond to #call"
      end
      if app.nil? && @app_loader.nil? && (@rackup_file.nil? || @rackup_file.empty?)
        raise ArgumentError, "an app, app_loader, or rackup_file is required"
      end

      @configured_mode = resolve.call(mode, :mode)
      @log_requests = resolve.call(log_requests, :log_requests)
      @access_log = Ferrox::Configuration.validate_access_log(resolve.call(access_log, :access_log))
      @access_log_format = Ferrox::Configuration.validate_access_log_format(
        resolve.call(access_log_format, :access_log_format)
      )

      @app = nil
      @mode = case @configured_mode
      when :ractor then :ractor
      when :auto then :ractor
      else :threaded
      end

      @lowlevel_error_handler = resolve.call(lowlevel_error_handler, :lowlevel_error_handler)
      if @lowlevel_error_handler && !@lowlevel_error_handler.respond_to?(:call)
        raise ArgumentError, "lowlevel_error_handler must respond to #call"
      end

      @raw_on_error = resolve.call(on_error, :on_error)
      @raw_after_worker_boot = resolve.call(after_worker_boot, :after_worker_boot)
      @raw_before_worker_shutdown = resolve.call(before_worker_shutdown, :before_worker_shutdown)
      @raw_after_request_complete = resolve.call(after_request_complete, :after_request_complete)
      @raw_out_of_band = resolve.call(out_of_band, :out_of_band)

      if app
        resolve_and_prepare_app!(app)
      elsif @processes == 1 || @preload_app
        load_deferred_app!
      else
        prepare_ractor_hooks!(shareable: @configured_mode == :ractor)
      end

      @max_connections = resolve.call(max_connections, :max_connections)
      @tls_handshake_timeout = Ferrox::Configuration.validate_non_negative_float(
        "tls_handshake_timeout",
        resolve.call(tls_handshake_timeout, :tls_handshake_timeout)
      )
      @header_timeout = Ferrox::Configuration.validate_non_negative_float(
        "header_timeout",
        resolve.call(header_timeout, :header_timeout)
      )
      @body_timeout = Ferrox::Configuration.validate_non_negative_float(
        "body_timeout",
        resolve.call(body_timeout, :body_timeout)
      )
      @keepalive_timeout = resolve.call(keepalive_timeout, :keepalive_timeout)
      @request_timeout = resolve.call(request_timeout, :request_timeout)
      raw_st = resolve.call(shutdown_timeout, :shutdown_timeout)
      @shutdown_timeout = if raw_st.nil?
        @request_timeout.positive? ? @request_timeout : 30.0
      else
        Ferrox::Configuration.validate_non_negative_float("shutdown_timeout", raw_st)
      end
      raw_mbs = resolve.call(max_body_size, :max_body_size)
      @max_body_size = Ferrox::Configuration.validate_optional_byte_size("max_body_size", raw_mbs)
      raw_wt = resolve.call(worker_timeout, :worker_timeout)
      @worker_timeout = raw_wt.nil? ? nil : Ferrox::Configuration.validate_positive_float("worker_timeout", raw_wt)
      raw_rss = resolve.call(max_worker_rss, :max_worker_rss)
      @max_worker_rss = raw_rss.nil? ? nil : Ferrox::Configuration.validate_byte_size("max_worker_rss", raw_rss)
      @queue_depth = resolve.call(queue_depth, :queue_depth)
      @pidfile = resolve.call(pidfile, :pidfile)
      @state_path = resolve.call(state_path, :state_path)
      @control_bind = resolve.call(control_bind, :control_bind)
      @control_token = resolve.call(control_token, :control_token)
      @after_boot = normalize_hooks(resolve.call(after_boot, :after_boot))
      @before_shutdown = normalize_hooks(resolve.call(before_shutdown, :before_shutdown))
      @after_stopped = normalize_hooks(resolve.call(after_stopped, :after_stopped))
      @on_worker_exit = normalize_hooks(resolve.call(on_worker_exit, :on_worker_exit))

      @unix = resolve.call(unix, :unix)
      raw_binds = resolve.call(binds, :binds)
      parsed_binds = (raw_binds && !raw_binds.empty?) ? normalize_binds(raw_binds) : nil

      @tls_cert = resolve.call(tls_cert, :tls_cert)
      @tls_key = resolve.call(tls_key, :tls_key)
      raw_tls_ca = resolve.call(tls_ca, :tls_ca)
      @tls_ca = raw_tls_ca && !raw_tls_ca.to_s.empty? ? raw_tls_ca.to_s : nil
      @tls_verify_client = Ferrox::Configuration.validate_tls_verify_client(
        resolve.call(tls_verify_client, :tls_verify_client)
      )
      @tls_sni = Ferrox::Configuration.validate_tls_sni(resolve.call(tls_sni, :tls_sni))

      @before_fork = normalize_hooks(resolve.call(before_fork, :before_fork))
      @after_fork = normalize_hooks(resolve.call(after_fork, :after_fork))
      @nakayoshi_fork = !!resolve.call(nakayoshi_fork, :nakayoshi_fork)
      @fork_worker_requests = Ferrox::Configuration.validate_fork_worker(resolve.call(fork_worker, :fork_worker))
      @fork_worker = (@fork_worker_requests != false) && @multiprocess
      @before_refork = normalize_hooks(resolve.call(before_refork, :before_refork))
      @after_refork = normalize_hooks(resolve.call(after_refork, :after_refork))
      @before_phased_restart = normalize_hooks(resolve.call(before_phased_restart, :before_phased_restart))
      @after_phased_restart = normalize_hooks(resolve.call(after_phased_restart, :after_phased_restart))
      @before_hot_restart = normalize_hooks(resolve.call(before_hot_restart, :before_hot_restart))
      @restart_command = resolve.call(restart_command, :restart_command)
      raw_rf = resolve.call(restart_file, :restart_file)
      @restart_file = raw_rf && !raw_rf.to_s.empty? ? raw_rf.to_s : nil
      @file_restarts = 0
      @restart_file_mtime = nil
      @last_restart_file_check = 0.0
      @plugins = normalize_plugins(resolve.call(plugins, :plugins))
      @sidecars = normalize_sidecars(resolve.call(sidecars, :sidecars))
      @plugin_instances = []
      @plugin_launcher = nil
      @sidecar_supervisor = nil
      apply_plugin_config_defaults! unless @plugins.empty?

      @proxy_protocol = Ferrox::Configuration.validate_proxy_protocol(resolve.call(proxy_protocol, :proxy_protocol))
      host = resolve.call(host, :host)
      port = resolve.call(port, :port)
      @host = host.to_s
      @port = Integer(port)
      @extra_binds = []
      if parsed_binds
        has_explicit_tls_bind = parsed_binds.any? { |b| b[:tls] || b[:tls_cert] }
        primary = parsed_binds[0]
        if primary[:unix]
          @unix = primary[:unix]
          @port = 0
        else
          @unix = nil
          @host = primary[:host] || @host
          @port = primary.key?(:port) ? Integer(primary[:port]) : DEFAULTS[:port]
        end
        if primary.key?(:proxy_protocol) && proxy_protocol.equal?(UNSET)
          @proxy_protocol = primary[:proxy_protocol]
        end
        if primary.key?(:http3) && http3.equal?(UNSET)
          primary_http3 = primary[:http3]
        end
        if (primary[:tls] || primary[:tls_cert]) && tls_cert.equal?(UNSET) && tls_key.equal?(UNSET)
          @tls_cert = primary[:tls_cert]
          @tls_key = primary[:tls_key]
          @tls_ca ||= primary[:tls_ca]
          @tls_verify_client = primary[:tls_verify_client] if @tls_verify_client.nil? && primary.key?(:tls_verify_client)
          @tls_sni ||= primary[:tls_sni]
        end
        @extra_binds = parsed_binds[1..].map do |spec|
          item = if spec[:unix]
            { unix: spec[:unix] }
          else
            { host: spec[:host] || DEFAULTS[:host], port: spec.key?(:port) ? Integer(spec[:port]) : DEFAULTS[:port] }
          end
          if spec.key?(:proxy_protocol)
            item[:proxy_protocol] = Ferrox::Configuration.proxy_protocol_to_native(spec[:proxy_protocol])
          end
          item[:http3] = !!spec[:http3] if spec.key?(:http3)
          if spec[:tls_cert]
            item[:tls] = true
            item[:tls_cert] = spec[:tls_cert]
            item[:tls_key] = spec[:tls_key]
            item[:tls_ca] = spec[:tls_ca] if spec[:tls_ca]
            item[:tls_verify_client] = spec[:tls_verify_client].to_s if spec[:tls_verify_client]
            item[:tls_sni] = spec[:tls_sni] if spec[:tls_sni]
          elsif spec[:tls] == false || (!@tls_cert.nil? && has_explicit_tls_bind && !spec[:tls])
            item[:tls] = false
          end
          item
        end
      end

      if @tls_cert.nil? ^ @tls_key.nil?
        raise ArgumentError, "both tls_cert and tls_key must be provided together"
      end
      if %i[optional required].include?(@tls_verify_client) && @tls_ca.nil?
        raise ArgumentError, "tls_ca is required when tls_verify_client is enabled"
      end
      if @tls_ca && (@tls_cert.nil? || @tls_key.nil?)
        raise ArgumentError, "tls_ca requires tls_cert and tls_key"
      end
      if @tls_sni && (@tls_cert.nil? || @tls_key.nil?)
        raise ArgumentError, "tls_sni requires tls_cert and tls_key"
      end

      @stream_input = !!resolve.call(stream_input, :stream_input)
      resolved_http3 = if http3.equal?(UNSET)
        defined?(primary_http3) && !primary_http3.nil? ? !!primary_http3 : !!resolve.call(http3, :http3)
      else
        !!http3
      end
      @http3 = resolved_http3
      has_any_tls = !@tls_cert.nil? || @extra_binds.any? { |b| b[:tls] || b[:tls_cert] }
      if @http3 && !has_any_tls
        raise ArgumentError, "http3 requires TLS (tls_cert and tls_key, or ssl_bind)"
      end
      @h3_ports = []

      @native_options = {
        max_connections: @max_connections,
        tls_handshake_timeout: @tls_handshake_timeout,
        header_timeout: @header_timeout,
        body_timeout: @body_timeout,
        keepalive_timeout: @keepalive_timeout,
        request_timeout: @request_timeout,
        shutdown_timeout: @shutdown_timeout,
        max_body_size: @max_body_size,
        stream_input: @stream_input,
        http3: @http3,
        queue_depth: @queue_depth,
        unix: @unix,
        proxy_protocol: Ferrox::Configuration.proxy_protocol_to_native(@proxy_protocol),
        tls_cert: @tls_cert,
        tls_key: @tls_key,
        tls_ca: @tls_ca,
        tls_verify_client: @tls_verify_client&.to_s,
        tls_sni: @tls_sni,
        access_log: @access_log,
        access_log_format: @access_log ? @access_log_format.to_s : nil
      }
      @pidfile_owned = false
      @state_file_owned = false
      @draining_server_id = nil
      @draining_kill_pids = nil
      @started_at = nil

      workers = resolve.call(workers, :workers)
      raw_fs = resolve.call(fiber_scheduler, :fiber_scheduler)
      cors = resolve.call(cors, :cors)
      @ports = []
      @h3_ports = []
      @workers = Integer(workers)
      raise ArgumentError, "workers must be positive (got #{@workers})" if @workers <= 0

      raw_max_workers = resolve.call(max_workers, :max_workers)
      @max_workers = if raw_max_workers.nil?
        [@workers, 64].max
      else
        val = Integer(raw_max_workers)
        raise ArgumentError, "max_workers (#{val}) must be >= workers (#{@workers})" if val < @workers

        val
      end
      @native_options[:max_workers] = @max_workers
      @fiber_scheduler_explicit = !raw_fs.nil?
      @fiber_scheduler = @fiber_scheduler_explicit ? !!raw_fs : (@mode == :ractor)
      @warned_thread_isolation = false
      warn_if_thread_isolation_mismatch!
      @early_hints = !!resolve.call(early_hints, :early_hints)
      @cors_rules = normalize_cors_rules(cors)
      @server_id = nil
      @cluster_metrics_id = nil
      @control_id = nil
      @control_port = nil
      @master_listener_fd = nil
      @master_extra_binds = []
      @child_pids = []
      @draining_pids = {}
      @ractors = []
      @threads = []
      @workers_mutex = Mutex.new
      @worker_backoff = CrashBackoff.new
      @child_backoff = CrashBackoff.new
      @exit_channel = nil
      @worker_supervisor_thread = nil
      @supervisor_thread = nil
      @scale_poller_thread = nil
      @child_heartbeat_thread = nil
      @scale_mutex = Mutex.new
      @scale_wakeup_r = nil
      @scale_wakeup_w = nil
      @stopping = false
      @respawns = 0
      @phased_restarts = 0
      @reforks = 0
      @refork_requested = false
      @refork_in_progress = false
      @refork_mutex = Mutex.new
      @refork_cv = ConditionVariable.new
      @refork_cmd_r = nil
      @refork_cmd_w = nil
      @refork_evt_r = nil
      @refork_evt_w = nil
      @refork_evt_buf = +"".b
      @refork_pausing = false
      @watchdog_kills = 0
      @rss_rotations = 0
      @child_watchdog_state = {}
      @last_health_check_at = 0.0
      @inherited_listeners = false
      @inherited_primary_fd = nil
      @inherited_extra_binds = nil
      @phased_restart_requested = false
      @phased_restart_mutex = Mutex.new
      @phased_restart_thread = nil
      @hot_restart_thread = nil
      @stop_mutex = Mutex.new
      @stop_thread = nil
    end

    def tls?
      !@tls_cert.nil? || @extra_binds.any? { |b| !b[:tls_cert].nil? }
    end

    def has_plaintext_listener?
      return true if @tls_cert.nil?

      @extra_binds.any? { |b| b[:tls] == false }
    end

    def start
      adopt_inherited_listeners!
      ensure_pidfile_available!
      @started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @stopping = false
      @respawns = 0
      @file_restarts = 0
      @restart_file_mtime = read_restart_file_mtime
      @last_restart_file_check = @started_at
      init_scale_wakeup_pipe!
      if @multiprocess
        start_multiprocess
      else
        inh_fd = @inherited_primary_fd
        @inherited_primary_fd = nil
        inh_extras = @inherited_extra_binds
        @inherited_extra_binds = nil
        start_single_process(
          listener_fd: inh_fd,
          shared_listener: !inh_fd.nil?,
          extra_binds: (inh_extras && !inh_extras.empty?) ? inh_extras : nil
        )
        Native.close_fd(inh_fd) if inh_fd
        inh_extras&.each { |eb| Native.close_fd(eb[:listener_fd]) if eb[:listener_fd] }
        write_pidfile!
        if @control_bind && !@control_bind.empty?
          @control_id, @control_port = Native.control_start_for_server(
            @server_id,
            @control_bind,
            @control_token,
            @mode.to_s,
            @port
          )
        end
        write_state_file!
        start_single_scale_poller
        start_plugins_and_sidecars!
        invoke_main_hook(@after_boot, self)
        notify_hot_restart_ready!
        self
      end
    end

    def scale_workers(new_n)
      raise ArgumentError, "scale_workers is only supported in single-process mode" if @multiprocess

      target = Integer(new_n)
      if target < 1 || target > @max_workers
        raise ArgumentError, "workers must be between 1 and #{@max_workers} (got #{target})"
      end

      @scale_mutex.synchronize do
        return @workers if @stopping

        if @server_id.nil?
          @workers = target
          return @workers
        end

        apply_worker_scale_locked(target)
      end
    end

    def add_worker
      raise ArgumentError, "scale_workers is only supported in single-process mode" if @multiprocess

      @scale_mutex.synchronize do
        return @workers if @stopping

        target = @workers + 1
        raise ArgumentError, "workers must be between 1 and #{@max_workers} (got #{target})" if target > @max_workers

        if @server_id.nil?
          @workers = target
          return @workers
        end

        apply_worker_scale_locked(target)
      end
    end

    def remove_worker
      raise ArgumentError, "scale_workers is only supported in single-process mode" if @multiprocess

      @scale_mutex.synchronize do
        return @workers if @stopping

        target = @workers - 1
        raise ArgumentError, "workers must be between 1 and #{@max_workers} (got #{target})" if target < 1

        if @server_id.nil?
          @workers = target
          return @workers
        end

        apply_worker_scale_locked(target)
      end
    end

    def scale_processes(new_n, grace_timeout: nil)
      raise ArgumentError, "scale_processes requires multiprocess mode (processes > 1)" unless @multiprocess

      target = Integer(new_n)
      if target < 1 || target > @max_processes
        raise ArgumentError, "processes must be between 1 and #{@max_processes} (got #{target})"
      end

      effective_grace = grace_timeout.nil? ? (@shutdown_timeout + 2.0) : Float(grace_timeout)
      @phased_restart_mutex.synchronize do
        return false if @stopping || @master_listener_fd.nil?

        apply_process_scale_locked(target, grace_timeout: effective_grace)
      end
    end

    def add_process(grace_timeout: nil)
      raise ArgumentError, "scale_processes requires multiprocess mode (processes > 1)" unless @multiprocess

      effective_grace = grace_timeout.nil? ? (@shutdown_timeout + 2.0) : Float(grace_timeout)
      @phased_restart_mutex.synchronize do
        return false if @stopping || @master_listener_fd.nil?

        target = @processes + 1
        if target > @max_processes
          raise ArgumentError, "processes must be between 1 and #{@max_processes} (got #{target})"
        end

        apply_process_scale_locked(target, grace_timeout: effective_grace)
      end
    end

    def remove_process(grace_timeout: nil)
      raise ArgumentError, "scale_processes requires multiprocess mode (processes > 1)" unless @multiprocess

      effective_grace = grace_timeout.nil? ? (@shutdown_timeout + 2.0) : Float(grace_timeout)
      @phased_restart_mutex.synchronize do
        return false if @stopping || @master_listener_fd.nil?

        target = @processes - 1
        raise ArgumentError, "processes must be between 1 and #{@max_processes} (got #{target})" if target < 1

        apply_process_scale_locked(target, grace_timeout: effective_grace)
      end
    end

    def stats
      uptime = @started_at ? (Process.clock_gettime(Process::CLOCK_MONOTONIC) - @started_at).round(3) : 0.0
      if @multiprocess && @child_pids
        live_pids = @workers_mutex.synchronize { @child_pids.compact }
        base = {
          processes: @processes,
          workers: @workers,
          total_workers: @processes * @workers,
          alive_children: live_pids.size,
          pids: live_pids,
          respawns: @respawns,
          phased_restarts: @phased_restarts,
          reforks: @reforks,
          file_restarts: @file_restarts,
          watchdog_kills: @watchdog_kills,
          rss_rotations: @rss_rotations,
          port: @port,
          control_port: @control_port,
          mode: @mode,
          uptime: uptime
        }
        if @cluster_metrics_id
          snap = Native.cluster_metrics_snapshot(@cluster_metrics_id)
          base = snap.merge(base)
        end
        if @sidecar_supervisor && !@sidecar_supervisor.empty?
          base[:sidecars] = @sidecar_supervisor.status
        end
        return base
      end

      base = if @server_id
        Native.server_stats(@server_id)
      else
        {
          requests_total: 0,
          requests_rejected: 0,
          requests_timed_out: 0,
          in_flight_requests: 0,
          queue_depth: 0,
          active_connections: 0,
          workers: @workers,
          ready_workers: 0,
          respawns: @respawns,
          responses_aborted: 0,
          max_worker_busy_ms: 0.0,
          queue_wait_count: 0,
          queue_wait_seconds_sum: 0.0,
          worker_status: []
        }
      end
      merged = base.merge(port: @port, control_port: @control_port, mode: @mode, uptime: uptime, file_restarts: @file_restarts)
      merged[:sidecars] = @sidecar_supervisor.status if @sidecar_supervisor && !@sidecar_supervisor.empty?
      merged
    end

    def format_stats_line
      s = stats
      if s.key?(:processes)
        return "[ferrox] master pid=#{Process.pid} mode=#{s[:mode]} processes=#{s[:processes]} " \
               "workers_per_process=#{s[:workers]} total_workers=#{s[:total_workers]} " \
               "conns=#{s[:active_connections].to_i} in_flight=#{s[:in_flight_requests].to_i} " \
               "total=#{s[:requests_total].to_i} respawns=#{s[:respawns]} uptime=#{s[:uptime]}s"
      end

      "[ferrox] pid=#{Process.pid} mode=#{s[:mode]} workers=#{s[:ready_workers]}/#{s[:workers]} " \
        "conns=#{s[:active_connections]} in_flight=#{s[:in_flight_requests]} queue=#{s[:queue_depth]} " \
        "total=#{s[:requests_total]} rejected=#{s[:requests_rejected]} timed_out=#{s[:requests_timed_out]} " \
        "respawns=#{s[:respawns]} uptime=#{s[:uptime]}s"
    end

    def halt
      stop(force: true)
    end

    def reopen_logs
      return false unless @access_log

      if @multiprocess && @child_pids
        live = @workers_mutex.synchronize { @child_pids.compact }
        live.each do |pid|
          Process.kill("HUP", pid)
        rescue Errno::ESRCH, Errno::ECHILD
          nil
        end
        return true
      end

      return false unless @server_id

      Native.server_reopen_access_log(@server_id)
    end

    def stop(force: false)
      if @multiprocess && @child_pids
        pids = nil
        listener_fd = nil
        extra_binds = nil
        ctrl_id = nil
        cm_id = nil
        sup_thread = nil
        pr_thread = nil
        do_shutdown_hook = false
        kill_pids_now = nil
        @stop_mutex.synchronize do
          if @stopping && @child_pids.empty? && @master_listener_fd.nil? && @control_id.nil? && @cluster_metrics_id.nil?
            kill_pids_now = @draining_kill_pids&.dup if force
            return unless kill_pids_now && !kill_pids_now.empty?
          else
            @stopping = true
            ctrl_id = @control_id
            @control_id = nil
            @control_port = nil
            cm_id = @cluster_metrics_id
            @cluster_metrics_id = nil
            Native.control_set_draining(ctrl_id) if ctrl_id
            do_shutdown_hook = true
            sup_thread = @supervisor_thread
            @supervisor_thread = nil
            pr_thread = @phased_restart_thread
            @phased_restart_thread = nil
            listener_fd = @master_listener_fd
            @master_listener_fd = nil
            extra_binds = @master_extra_binds.dup
            @master_extra_binds.clear
            remove_pidfile!
            remove_state_file!
          end
        end

        if kill_pids_now
          kill_pids_now.each do |pid|
            Process.kill("KILL", pid)
          rescue Errno::ESRCH, Errno::ECHILD
            nil
          end
          return
        end

        wake_scale_poller!
        @refork_mutex.synchronize { @refork_cv.broadcast }
        invoke_main_hook(@before_shutdown, self) if do_shutdown_hook
        if ctrl_id
          live = @workers_mutex.synchronize { @child_pids.compact }
          Native.control_update_master(ctrl_id, false, true, @respawns, live)
        end
        sup_thread&.join
        pr_thread&.join
        plugin_launcher = stop_plugins_and_sidecars!(force: force)
        close_scale_wakeup_pipe!
        pids = @workers_mutex.synchronize do
          draining = @draining_pids ? @draining_pids.keys : []
          @draining_pids&.clear
          copy = (@child_pids.compact + draining).uniq
          @child_pids.clear
          @draining_kill_pids = copy
          copy
        end
        stop_multiprocess_children(pids, listener_fd, extra_binds, force: force) if !pids.empty? || !listener_fd.nil? || !extra_binds.empty?
        @draining_kill_pids = nil
        Native.control_stop(ctrl_id) if ctrl_id
        Native.cluster_metrics_destroy(cm_id) if cm_id
        plugin_launcher&.fire_stopped!
        invoke_main_hook(@after_stopped, self) if do_shutdown_hook
        return
      end

      sid = nil
      ctrl_id = nil
      exit_ch = nil
      sup_thread = nil
      scale_thread = nil
      hb_thread = nil
      halt_draining_sid = nil
      @stop_mutex.synchronize do
        if @server_id.nil?
          halt_draining_sid = @draining_server_id if force
          return unless halt_draining_sid
        else
          @stopping = true
          sid = @server_id
          @draining_server_id = sid
          @server_id = nil
          ctrl_id = @control_id
          @control_id = nil
          @control_port = nil
          Native.mark_draining(sid)
          Native.control_set_draining(ctrl_id) if ctrl_id
          exit_ch = @exit_channel
          @exit_channel = nil
          sup_thread = @worker_supervisor_thread
          @worker_supervisor_thread = nil
          scale_thread = @scale_poller_thread
          @scale_poller_thread = nil
          hb_thread = @child_heartbeat_thread
          @child_heartbeat_thread = nil
          remove_pidfile!
          remove_state_file!
        end
      end

      if halt_draining_sid
        Native.server_set_immediate_halt(halt_draining_sid)
        return
      end

      wake_scale_poller!
      plugin_launcher = stop_plugins_and_sidecars!(force: force)
      invoke_main_hook(@before_shutdown, self)
      scale_thread&.join
      hb_thread&.join
      close_scale_wakeup_pipe!
      if exit_ch
        begin
          if exit_ch.is_a?(Ractor::Port)
            exit_ch.send(:stop)
          else
            exit_ch.push(:stop)
          end
        rescue StandardError
          nil
        end
        exit_ch.close rescue nil
      end
      sup_thread&.join

      Native.server_set_immediate_halt(sid) if force
      Native.server_stop(sid)
      @draining_server_id = nil
      @h3_ports = []
      ractor_list, thread_list = @workers_mutex.synchronize do
        r = @ractors.compact
        @ractors.clear
        t = @threads.compact
        @threads.clear
        [r, t]
      end
      if force
        thread_list.each do |t|
          unless t.join(0.05)
            t.kill rescue nil
            t.join(0.05)
          end
        end
        sleep 0.02 unless ractor_list.empty?
      else
        ractor_list.each(&:join)
        thread_list.each(&:join)
      end
      Native.control_stop(ctrl_id) if ctrl_id
      plugin_launcher&.fire_stopped!
      invoke_main_hook(@after_stopped, self)
    end

    def run
      trap_signals
      start
      wait
    ensure
      stop if @server_id || (@child_pids && !@child_pids.empty?) || @master_listener_fd || @control_id
      @stop_thread&.join
      remove_pidfile!
      remove_state_file!
    end

    def refork(timeout: 30.0)
      unless @fork_worker
        raise ArgumentError, "refork requires fork_worker mode with processes > 1"
      end

      @refork_mutex.synchronize do
        return false if @stopping || @refork_cmd_w.nil?

        prev = @reforks
        unless @refork_in_progress
          @refork_in_progress = true
          begin
            @refork_cmd_w.write("REFORK\n")
            @refork_cmd_w.flush
          rescue IOError, Errno::EPIPE
            @refork_in_progress = false
            return false
          end
        end

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + Float(timeout)
        while @reforks <= prev && !@stopping
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          break if rem <= 0

          @refork_cv.wait(@refork_mutex, rem)
        end
        @reforks > prev
      end
    end

    def phased_restart(grace_timeout: nil)
      unless @multiprocess
        raise ArgumentError, "phased_restart requires multiprocess mode (processes > 1)"
      end

      effective_grace = grace_timeout.nil? ? (@shutdown_timeout + 2.0) : Float(grace_timeout)
      completed = false
      after_hook = nil
      @phased_restart_mutex.synchronize do
        return false if @stopping || @master_listener_fd.nil?

        invoke_main_hook(@before_phased_restart, self)
        Native.control_set_phased_restarting(@control_id, true) if @control_id

        begin
          @processes.times do |idx|
            break if @stopping

            shadow_slot = @cluster_metrics_id ? Native.cluster_metrics_shadow_slot(@cluster_metrics_id, idx) : nil
            new_pid = fork_child_process(
              idx,
              @master_listener_fd,
              @control_id,
              @cluster_metrics_id,
              extra_binds: @master_extra_binds,
              metrics_slot: shadow_slot
            )

            stopped_early = @workers_mutex.synchronize { @stopping }
            if stopped_early
              drain_or_kill_pid(new_pid, 1.0)
              break
            end

            old_raw_slot = @cluster_metrics_id ? Native.cluster_metrics_promote_shadow(@cluster_metrics_id, idx) : nil
            old_pid = nil
            @workers_mutex.synchronize do
              old_pid = @child_pids[idx]
              @child_pids[idx] = new_pid
              @draining_pids[old_pid] = { raw_slot: old_raw_slot, done: false } if old_pid
              @child_backoff.record_boot(idx)
            end

            if @control_id
              live = @workers_mutex.synchronize { @child_pids.compact }
              Native.control_update_master(@control_id, true, false, @respawns, live)
            end

            if old_pid
              drain_or_kill_pid(old_pid, effective_grace) do
                @workers_mutex.synchronize { @draining_pids[old_pid]&.[](:done) }
              end
              @workers_mutex.synchronize { @draining_pids.delete(old_pid) }
            end

            if @cluster_metrics_id && !old_raw_slot.nil?
              Native.cluster_metrics_bank_raw_slot(@cluster_metrics_id, old_raw_slot)
            end
          end

          unless @stopping
            @phased_restarts += 1
            Native.control_record_phased_restart(@control_id) if @control_id
            completed = true
            after_hook = @after_phased_restart
          end
        ensure
          Native.control_set_phased_restarting(@control_id, false) if @control_id
        end
      end

      @plugin_launcher&.fire_restart! if completed
      invoke_main_hook(after_hook, self) if completed && after_hook
      completed
    end

    def hot_restart(command: nil, boot_timeout: 15.0)
      raw_cmd = command || @restart_command
      cmd_ary = if raw_cmd.is_a?(String)
        require "shellwords"
        Shellwords.split(raw_cmd)
      else
        Array(raw_cmd).map(&:to_s)
      end
      raise ArgumentError, "restart_command is not configured" if cmd_ary.empty?

      @phased_restart_mutex.synchronize do
        return false if @stopping

        handoff_fds = if @multiprocess
          return false if @master_listener_fd.nil?

          raws = [@master_listener_fd, *@master_extra_binds.filter_map { |eb| eb[:listener_fd] }]
          raws.map do |rfd|
            dfd = Native.dup_fd(rfd)
            Native.set_fd_cloexec(dfd, false)
            dfd
          end
        else
          return false if @server_id.nil?

          fds = Native.server_dup_listener_fds(@server_id)
          fds.each { |dfd| Native.set_fd_cloexec(dfd, false) }
          fds
        end
        return false if handoff_fds.empty?

        had_control = !@control_id.nil?
        ready_r = nil
        ready_w = nil
        new_pid = nil
        booted = false

        begin
          if had_control
            sleep 0.02
            old_ctrl = @control_id
            @control_id = nil
            Native.control_stop(old_ctrl)
          end

          ready_r, ready_w = IO.pipe
          Native.set_fd_cloexec(ready_w.fileno, false)

          spawn_opts = { close_others: true }
          handoff_fds.each { |fd| spawn_opts[fd] = fd }
          spawn_opts[ready_w.fileno] = ready_w.fileno
          spawn_env = {
            "FERROX_INHERIT_FDS" => handoff_fds.join(","),
            "FERROX_READY_FD" => ready_w.fileno.to_s,
            "FERROX_HOT_RESTART_OLD_PID" => Process.pid.to_s
          }

          new_pid = Process.spawn(spawn_env, *cmd_ary, spawn_opts)
          ready_w.close
          ready_w = nil

          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + Float(boot_timeout)
          loop do
            rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            break if rem <= 0
            next unless IO.select([ready_r], nil, nil, rem)

            chunk = ready_r.read(1)
            booted = (chunk == "R")
            break
          end
        rescue StandardError => e
          warn("[ferrox] hot_restart spawn failed: #{e.class}: #{e.message}")
          booted = false
        ensure
          ready_w&.close rescue nil
          ready_r&.close rescue nil
          handoff_fds.each { |fd| Native.close_fd(fd) }
        end

        if booted
          @plugin_launcher&.fire_restart!
          @inherited_listeners = true
          Native.server_mark_inherited(@server_id) if @server_id
          invoke_main_hook(@before_hot_restart, self)
          stop
          return new_pid
        end

        if new_pid
          Process.kill("KILL", new_pid) rescue nil
          Process.waitpid(new_pid) rescue nil
        end
        restart_control_plane_after_rollback! if had_control && !@stopping
        false
      end
    end

    def wait
      if @multiprocess && @child_pids
        @supervisor_thread&.join
        @hot_restart_thread&.join unless Thread.current == @hot_restart_thread
        @stop_thread&.join unless Thread.current == @stop_thread
        pids = @workers_mutex.synchronize { @child_pids.compact }
        pids.each do |pid|
          Process.waitpid(pid)
        rescue Errno::ECHILD, Errno::EINTR
          nil
        end
        return
      end

      @worker_supervisor_thread&.join
      @hot_restart_thread&.join unless Thread.current == @hot_restart_thread
      @stop_thread&.join unless Thread.current == @stop_thread
      ractor_list, thread_list = @workers_mutex.synchronize { [@ractors.compact, @threads.compact] }
      ractor_list.each(&:join)
      thread_list.each(&:join)
    end

    def self.prepare_response_body(status, body, is_head)
      if status == 204 || status == 304
        body.close if body.respond_to?(:close)
        return EMPTY_STRING
      end
      if is_head
        return body if body.instance_of?(Array)

        body.close if body.respond_to?(:close)
        return EMPTY_STRING
      end
      return body if body.instance_of?(Array)

      extract_body(body)
    end

    def self.extract_body(body)
      return body if body.instance_of?(Array)

      first = nil
      chunks = nil
      begin
        body.each do |chunk|
          if first.nil?
            first = chunk
          elsif chunks
            chunks << chunk
          else
            chunks = [first, chunk]
          end
        end
      ensure
        body.close if body.respond_to?(:close)
      end
      chunks || first || EMPTY_STRING
    end

    def self.collect_response_trailers(body, env)
      env_trailers = env&.[](RACK_RESPONSE_TRAILERS)
      has_env = env_trailers.is_a?(Hash) && !env_trailers.empty?
      body_trailers = body.respond_to?(:trailers) ? body.trailers : nil
      has_body = body_trailers.is_a?(Hash) && !body_trailers.empty?
      return nil unless has_env || has_body
      return env_trailers unless has_body
      return body_trailers unless has_env

      body_trailers.merge(env_trailers)
    end

    def self.stream_response(worker, cid, status, headers, body, env = nil)
      unless worker.stream_start(cid, status, headers)
        body.close if body.respond_to?(:close)
        return
      end

      stream = ResponseStream.new(worker, cid)
      completed = false
      begin
        if !body.respond_to?(:each) && body.respond_to?(:call)
          body.call(stream)
        else
          body.each do |chunk|
            stream.write(chunk) unless chunk.nil? || chunk.empty?
          end
        end
        completed = true
      ensure
        trailers = completed && !stream.closed? ? collect_response_trailers(body, env) : nil
        body.close if body.respond_to?(:close)
        if completed
          stream.close(trailers: trailers) unless stream.closed?
        else
          stream.abort!
        end
      end
    end

    def self.partial_hijack_response(worker, cid, status, headers, hijack_cb, body, env = nil)
      unless worker.stream_start(cid, status, headers)
        body.close if body.respond_to?(:close)
        return
      end

      stream = ResponseStream.new(worker, cid)
      completed = false
      begin
        hijack_cb.call(stream)
        completed = true
      ensure
        trailers = completed && !stream.closed? ? collect_response_trailers(body, env) : nil
        body.close if body.respond_to?(:close)
        if completed
          stream.close(trailers: trailers) unless stream.closed?
        else
          stream.abort!
        end
      end
    end

    def self.dispatch_request(worker, cid, env, app, allow_full_hijack = true, early_hints = false)
      hijack = nil
      req_input = env["rack.input"]
      if allow_full_hijack && !%w[HTTP/2 HTTP/3].include?(env["SERVER_PROTOCOL"]) && env["rack.url_scheme"] != "https"
        hijack = Hijack.new(worker, cid, env)
        env[RACK_HIJACK] = hijack
      end
      env[RACK_EARLY_HINTS] = EarlyHints.new(worker, cid) if early_hints

      status, headers, body = app.call(env)
      return if hijack&.hijacked?

      if env[RACK_UPGRADE_Q] == :websocket && (upgrade_handler = env[RACK_UPGRADE] || (headers && headers[RACK_UPGRADE]))
        body.close if body.respond_to?(:close)
        Ferrox::WebSocket.handle_upgrade(worker, cid, env, headers, upgrade_handler)
        return
      end

      if headers && (partial_cb = headers[RACK_HIJACK]) && partial_cb.respond_to?(:call)
        partial_hijack_response(worker, cid, status, headers, partial_cb, body, env)
        return
      end

      is_head = env["REQUEST_METHOD"] == "HEAD"
      if status == 204 || status == 304
        body.close if body.respond_to?(:close)
        worker.respond(cid, status, headers, EMPTY_STRING)
      elsif is_head
        if body.instance_of?(Array)
          worker.respond(cid, status, headers, body)
        else
          body.close if body.respond_to?(:close)
          worker.respond(cid, status, headers, EMPTY_STRING)
        end
      elsif body.instance_of?(Array)
        if (resp_trailers = collect_response_trailers(body, env))
          worker.respond_with_trailers(cid, status, headers, body, resp_trailers)
        else
          worker.respond(cid, status, headers, body)
        end
      elsif body.respond_to?(:to_ary)
        payload = body.to_ary
        resp_trailers = collect_response_trailers(body, env)
        body.close if body.respond_to?(:close)
        if resp_trailers
          worker.respond_with_trailers(cid, status, headers, payload, resp_trailers)
        else
          worker.respond(cid, status, headers, payload)
        end
      elsif body.respond_to?(:to_path)
        path = body.to_path
        has_tr = env[RACK_RESPONSE_TRAILERS].is_a?(Hash) && !env[RACK_RESPONSE_TRAILERS].empty?
        if !has_tr && !body.respond_to?(:trailers) && path.is_a?(String) && worker.respond_file(cid, status, headers, path)
          body.close if body.respond_to?(:close)
        else
          stream_response(worker, cid, status, headers, body, env)
        end
      else
        stream_response(worker, cid, status, headers, body, env)
      end
    rescue StandardError
      worker.respond(cid, 500, ERROR_HEADERS, ERROR_BODY) unless hijack&.hijacked?
    ensure
      req_input.close if (req_input.is_a?(FileInput) || req_input.is_a?(StreamInput)) && !hijack&.hijacked?
    end

    def self.safe_call_error(hooks, err, env)
      return unless hooks

      hooks.each do |cb|
        if cb.arity == 1
          cb.call(err)
        else
          cb.call(err, env)
        end
      rescue StandardError => e
        warn("[ferrox] on_error hook failed: #{e.class}: #{e.message}")
      end
    end

    def self.safe_call_after_request(hooks, env, status)
      return unless hooks

      hooks.each do |cb|
        if cb.arity == 1
          cb.call(env)
        else
          cb.call(env, status)
        end
      rescue StandardError => e
        warn("[ferrox] after_request_complete hook failed: #{e.class}: #{e.message}")
      end
    end

    def self.safe_call_worker_boot(hooks, worker_id)
      return unless hooks

      hooks.each do |cb|
        if cb.arity.zero?
          cb.call
        else
          cb.call(worker_id)
        end
      rescue StandardError => e
        warn("[ferrox] after_worker_boot hook failed: #{e.class}: #{e.message}")
      end
    end

    def self.safe_call_worker_shutdown(hooks, worker_id)
      return unless hooks

      hooks.each do |cb|
        if cb.arity.zero?
          cb.call
        else
          cb.call(worker_id)
        end
      rescue StandardError => e
        warn("[ferrox] before_worker_shutdown hook failed: #{e.class}: #{e.message}")
      end
    end

    def self.safe_call_out_of_band(hooks, worker_id)
      return unless hooks

      hooks.each do |cb|
        if cb.arity.zero?
          cb.call
        else
          cb.call(worker_id)
        end
      rescue StandardError => e
        warn("[ferrox] out_of_band hook failed: #{e.class}: #{e.message}")
      end
    end

    def self.maybe_run_out_of_band(worker, hooks, worker_id)
      return unless hooks && worker.try_claim_out_of_band?

      begin
        safe_call_out_of_band(hooks, worker_id)
      ensure
        worker.finish_out_of_band
      end
    end

    def self.build_lowlevel_error_response(handler, err, env, default_status = 500)
      return [default_status, ERROR_HEADERS, ERROR_BODY] unless handler

      raw = case handler.arity
      when 0 then handler.call
      when 1 then handler.call(err)
      when 2 then handler.call(err, env)
      else handler.call(err, env, default_status)
      end

      unless raw.is_a?(Array) && raw.size == 3 && raw[0].is_a?(Integer) && raw[1].is_a?(Hash) &&
             (raw[2].respond_to?(:each) || raw[2].respond_to?(:to_ary))
        warn("[ferrox] lowlevel_error_handler returned invalid Rack response")
        return [default_status, ERROR_HEADERS, ERROR_BODY]
      end

      body = raw[2].instance_of?(Array) ? raw[2] : extract_body(raw[2])
      [raw[0], raw[1], body]
    rescue StandardError => e
      warn("[ferrox] lowlevel_error_handler failed: #{e.class}: #{e.message}")
      [default_status, ERROR_HEADERS, ERROR_BODY]
    end

    def self.run_worker_loop(
      server_id,
      worker_id,
      app,
      use_scheduler = true,
      threaded = false,
      allow_full_hijack = true,
      lowlevel_error_handler: nil,
      on_error: nil,
      after_worker_boot: nil,
      before_worker_shutdown: nil,
      after_request_complete: nil,
      out_of_band: nil,
      early_hints: false,
      exit_channel: nil
    )
      worker = Native::Worker.new(server_id, worker_id, threaded)
      safe_call_worker_boot(after_worker_boot, worker_id)
      out_slot = [nil, nil]
      clean_shutdown = false
      crash_info = nil
      active_cid = nil
      active_env = nil
      active_hijacked = false

      begin
        unless use_scheduler
          pooled_hijack = allow_full_hijack ? Hijack.new(worker, 0, nil) : nil
          pooled_early_hints = early_hints ? EarlyHints.new(worker, 0) : nil
          res = worker.take_one_us(50_000, out_slot)
          loop do
            if res == -1
              clean_shutdown = true
              break
            end

            if res == 1
              cid = out_slot[0]
              env = out_slot[1]
              out_slot[1] = nil
              active_cid = cid
              active_env = env
              active_hijacked = false
              hijack = nil
              req_input = env["rack.input"]
              stream_committed = false
              status = nil
              if allow_full_hijack && !%w[HTTP/2 HTTP/3].include?(env["SERVER_PROTOCOL"]) && env["rack.url_scheme"] != "https"
                pooled_hijack.reset!(cid, env)
                env[RACK_HIJACK] = pooled_hijack
                hijack = pooled_hijack
              end
              env[RACK_EARLY_HINTS] = pooled_early_hints.reset!(cid) if pooled_early_hints
              begin
                status, headers, body = app.call(env)
                if hijack&.hijacked?
                  active_hijacked = true
                  active_cid = nil
                  pooled_hijack = Hijack.new(worker, 0, nil)
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                elsif env[RACK_UPGRADE_Q] == :websocket && (upgrade_handler = env[RACK_UPGRADE] || (headers && headers[RACK_UPGRADE]))
                  body.close if body.respond_to?(:close)
                  Ferrox::WebSocket.handle_upgrade(worker, cid, env, headers, upgrade_handler)
                  active_cid = nil
                  safe_call_after_request(after_request_complete, env, 101) if after_request_complete
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                elsif headers && (partial_cb = headers[RACK_HIJACK]) && partial_cb.respond_to?(:call)
                  stream_committed = true
                  partial_hijack_response(worker, cid, status, headers, partial_cb, body, env)
                  active_cid = nil
                  safe_call_after_request(after_request_complete, env, status) if after_request_complete
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                elsif status == 204 || status == 304
                  body.close if body.respond_to?(:close)
                  active_cid = nil
                  if after_request_complete || out_of_band
                    worker.respond(cid, status, headers, EMPTY_STRING)
                    safe_call_after_request(after_request_complete, env, status) if after_request_complete
                    maybe_run_out_of_band(worker, out_of_band, worker_id)
                    res = worker.take_one_us(50_000, out_slot)
                  else
                    res = worker.respond_and_take_one(cid, status, headers, EMPTY_STRING, 50_000, out_slot)
                  end
                elsif env["REQUEST_METHOD"] == "HEAD"
                  head_payload = if body.instance_of?(Array)
                    body
                  else
                    body.close if body.respond_to?(:close)
                    EMPTY_STRING
                  end
                  active_cid = nil
                  if after_request_complete || out_of_band
                    worker.respond(cid, status, headers, head_payload)
                    safe_call_after_request(after_request_complete, env, status) if after_request_complete
                    maybe_run_out_of_band(worker, out_of_band, worker_id)
                    res = worker.take_one_us(50_000, out_slot)
                  else
                    res = worker.respond_and_take_one(cid, status, headers, head_payload, 50_000, out_slot)
                  end
                elsif body.instance_of?(Array)
                  active_cid = nil
                  if (resp_trailers = collect_response_trailers(body, env))
                    worker.respond_with_trailers(cid, status, headers, body, resp_trailers)
                    safe_call_after_request(after_request_complete, env, status) if after_request_complete
                    maybe_run_out_of_band(worker, out_of_band, worker_id)
                    res = worker.take_one_us(50_000, out_slot)
                  elsif after_request_complete || out_of_band
                    worker.respond(cid, status, headers, body)
                    safe_call_after_request(after_request_complete, env, status) if after_request_complete
                    maybe_run_out_of_band(worker, out_of_band, worker_id)
                    res = worker.take_one_us(50_000, out_slot)
                  else
                    res = worker.respond_and_take_one(cid, status, headers, body, 50_000, out_slot)
                  end
                elsif body.respond_to?(:to_ary)
                  payload = body.to_ary
                  resp_trailers = collect_response_trailers(body, env)
                  body.close if body.respond_to?(:close)
                  active_cid = nil
                  if resp_trailers
                    worker.respond_with_trailers(cid, status, headers, payload, resp_trailers)
                    safe_call_after_request(after_request_complete, env, status) if after_request_complete
                    maybe_run_out_of_band(worker, out_of_band, worker_id)
                    res = worker.take_one_us(50_000, out_slot)
                  elsif after_request_complete || out_of_band
                    worker.respond(cid, status, headers, payload)
                    safe_call_after_request(after_request_complete, env, status) if after_request_complete
                    maybe_run_out_of_band(worker, out_of_band, worker_id)
                    res = worker.take_one_us(50_000, out_slot)
                  else
                    res = worker.respond_and_take_one(cid, status, headers, payload, 50_000, out_slot)
                  end
                elsif body.respond_to?(:to_path)
                  path = body.to_path
                  has_tr = env[RACK_RESPONSE_TRAILERS].is_a?(Hash) && !env[RACK_RESPONSE_TRAILERS].empty?
                  if !has_tr && !body.respond_to?(:trailers) && path.is_a?(String) && worker.respond_file(cid, status, headers, path)
                    body.close if body.respond_to?(:close)
                  else
                    stream_committed = true
                    stream_response(worker, cid, status, headers, body, env)
                  end
                  active_cid = nil
                  safe_call_after_request(after_request_complete, env, status) if after_request_complete
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                else
                  stream_committed = true
                  stream_response(worker, cid, status, headers, body, env)
                  active_cid = nil
                  safe_call_after_request(after_request_complete, env, status) if after_request_complete
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                end
              rescue StandardError => err
                if hijack&.hijacked?
                  active_hijacked = true
                  active_cid = nil
                  pooled_hijack = Hijack.new(worker, 0, nil)
                  safe_call_error(on_error, err, env) if on_error
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                elsif stream_committed
                  active_cid = nil
                  safe_call_error(on_error, err, env) if on_error
                  safe_call_after_request(after_request_complete, env, status || 500) if after_request_complete
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                else
                  active_cid = nil
                  err_st, err_hdrs, err_body = build_lowlevel_error_response(lowlevel_error_handler, err, env, 500)
                  worker.respond(cid, err_st, err_hdrs, err_body)
                  safe_call_error(on_error, err, env) if on_error
                  safe_call_after_request(after_request_complete, env, err_st) if after_request_complete
                  maybe_run_out_of_band(worker, out_of_band, worker_id)
                  res = worker.take_one_us(50_000, out_slot)
                end
              ensure
                req_input.close if (req_input.is_a?(FileInput) || req_input.is_a?(StreamInput)) && !hijack&.hijacked?
              end
            else
              maybe_run_out_of_band(worker, out_of_band, worker_id)
              res = worker.take_one_us(50_000, out_slot)
            end
          end
          return
        end

        scheduler = Ferrox::Scheduler.new(worker)
        Fiber.set_scheduler(scheduler)

        idle_fibers = []
        cur_id = nil
        cur_env = nil
        shutdown_seen = false

        loop do
          if scheduler.has_pending?
            timeout_us = scheduler.next_timeout_us(50_000)
            if timeout_us.zero?
              scheduler.resume_due_work!
              timeout_us = scheduler.has_pending? ? scheduler.next_timeout_us(50_000) : 50_000
            end
          else
            timeout_us = 50_000
          end

          if shutdown_seen
            if scheduler.has_pending?
              pause_us = timeout_us < 10_000 ? timeout_us : 10_000
              if pause_us.positive?
                Fiber.set_scheduler(nil)
                begin
                  sleep(pause_us / 1_000_000.0)
                ensure
                  Fiber.set_scheduler(scheduler)
                end
              end
            end
            res = 0
          else
            res = worker.take_one_us(timeout_us, out_slot)
            shutdown_seen = true if res == -1
          end

          if res == 1
            cur_id = out_slot[0]
            cur_env = out_slot[1]
            out_slot[1] = nil
            fiber = idle_fibers.pop || Fiber.new(blocking: false) do
              fiber_hijack = allow_full_hijack ? Hijack.new(worker, 0, nil) : nil
              fiber_early_hints = early_hints ? EarlyHints.new(worker, 0) : nil
              loop do
                unless cur_env
                  Fiber.yield
                  next
                end
                cid = cur_id
                env = cur_env
                cur_id = nil
                cur_env = nil

                loop do
                  req_hijack = nil
                  req_input = env["rack.input"]
                  if allow_full_hijack && !%w[HTTP/2 HTTP/3].include?(env["SERVER_PROTOCOL"]) && env["rack.url_scheme"] != "https"
                    fiber_hijack.reset!(cid, env)
                    env[RACK_HIJACK] = fiber_hijack
                    req_hijack = fiber_hijack
                  end
                  env[RACK_EARLY_HINTS] = fiber_early_hints.reset!(cid) if fiber_early_hints

                  sync_payload = nil
                  sync_trailers = nil
                  sent_status = nil
                  stream_committed = false
                  deferred_err = nil
                  status = nil
                  begin
                    status, headers, body = app.call(env)
                    if req_hijack&.hijacked?
                      fiber_hijack = Hijack.new(worker, 0, nil)
                      break
                    elsif env[RACK_UPGRADE_Q] == :websocket && (upgrade_handler = env[RACK_UPGRADE] || (headers && headers[RACK_UPGRADE]))
                      body.close if body.respond_to?(:close)
                      Ferrox::WebSocket.handle_upgrade(worker, cid, env, headers, upgrade_handler)
                      safe_call_after_request(after_request_complete, env, 101) if after_request_complete
                      break
                    elsif headers && (partial_cb = headers[RACK_HIJACK]) && partial_cb.respond_to?(:call)
                      stream_committed = true
                      partial_hijack_response(worker, cid, status, headers, partial_cb, body, env)
                      safe_call_after_request(after_request_complete, env, status) if after_request_complete
                      break
                    elsif status == 204 || status == 304
                      body.close if body.respond_to?(:close)
                      sync_payload = EMPTY_STRING
                      sent_status = status
                    elsif env["REQUEST_METHOD"] == "HEAD"
                      sync_payload = if body.instance_of?(Array)
                        body
                      else
                        body.close if body.respond_to?(:close)
                        EMPTY_STRING
                      end
                      sent_status = status
                    elsif body.instance_of?(Array)
                      sync_payload = body
                      sync_trailers = collect_response_trailers(body, env)
                      sent_status = status
                    elsif body.respond_to?(:to_ary)
                      sync_payload = body.to_ary
                      sync_trailers = collect_response_trailers(body, env)
                      body.close if body.respond_to?(:close)
                      sent_status = status
                    elsif body.respond_to?(:to_path)
                      path = body.to_path
                      has_tr = env[RACK_RESPONSE_TRAILERS].is_a?(Hash) && !env[RACK_RESPONSE_TRAILERS].empty?
                      if !has_tr && !body.respond_to?(:trailers) && path.is_a?(String) && worker.respond_file(cid, status, headers, path)
                        body.close if body.respond_to?(:close)
                      else
                        stream_committed = true
                        stream_response(worker, cid, status, headers, body, env)
                      end
                      safe_call_after_request(after_request_complete, env, status) if after_request_complete
                      break
                    else
                      stream_committed = true
                      stream_response(worker, cid, status, headers, body, env)
                      safe_call_after_request(after_request_complete, env, status) if after_request_complete
                      break
                    end
                  rescue StandardError => err
                    if req_hijack&.hijacked?
                      fiber_hijack = Hijack.new(worker, 0, nil)
                      safe_call_error(on_error, err, env) if on_error
                      break
                    elsif stream_committed
                      safe_call_error(on_error, err, env) if on_error
                      safe_call_after_request(after_request_complete, env, status || 500) if after_request_complete
                      break
                    end
                    sent_status, headers, sync_payload = build_lowlevel_error_response(
                      lowlevel_error_handler,
                      err,
                      env,
                      500
                    )
                    sync_trailers = nil
                    status = sent_status
                    deferred_err = err
                  rescue Exception => fatal # rubocop:disable Lint/RescueException
                    unless req_hijack&.hijacked? || stream_committed
                      err_st, err_hdrs, err_body = build_lowlevel_error_response(
                        lowlevel_error_handler,
                        fatal,
                        env,
                        500
                      )
                      worker.respond(cid, err_st, err_hdrs, err_body) rescue nil
                      safe_call_error(on_error, fatal, env) if on_error
                    end
                    crash_info = [fatal.class.name, fatal.message]
                    raise fatal
                  ensure
                    req_input.close if (req_input.is_a?(FileInput) || req_input.is_a?(StreamInput)) && !req_hijack&.hijacked?
                  end

                  if sync_trailers
                    worker.respond_with_trailers(cid, status, headers, sync_payload, sync_trailers)
                    safe_call_error(on_error, deferred_err, env) if deferred_err && on_error
                    safe_call_after_request(after_request_complete, env, sent_status) if after_request_complete
                    break
                  end

                  if scheduler.has_pending? || after_request_complete || out_of_band || deferred_err
                    worker.respond(cid, status, headers, sync_payload)
                    safe_call_error(on_error, deferred_err, env) if deferred_err && on_error
                    safe_call_after_request(after_request_complete, env, sent_status) if after_request_complete
                    break
                  end

                  next_res = worker.respond_and_take_one(cid, status, headers, sync_payload, 50_000, out_slot)
                  if next_res == 1
                    cid = out_slot[0]
                    env = out_slot[1]
                    out_slot[1] = nil
                  else
                    shutdown_seen = true if next_res == -1
                    break
                  end
                end

                idle_fibers << Fiber.current
                Fiber.yield
              end
            end
            fiber.resume
          end

          scheduler.resume_due_work! if scheduler.has_pending?
          if shutdown_seen && !scheduler.has_pending?
            clean_shutdown = true
            break
          end
          maybe_run_out_of_band(worker, out_of_band, worker_id) unless shutdown_seen || scheduler.has_pending?
        end
      rescue Exception => fatal # rubocop:disable Lint/RescueException
        if active_cid && !active_hijacked
          err_st, err_hdrs, err_body = build_lowlevel_error_response(lowlevel_error_handler, fatal, active_env, 500)
          worker&.respond(active_cid, err_st, err_hdrs, err_body) rescue nil
          safe_call_error(on_error, fatal, active_env) if on_error
        end
        crash_info ||= [fatal.class.name, fatal.message]
      ensure
        Fiber.set_scheduler(nil) if use_scheduler
        safe_call_worker_shutdown(before_worker_shutdown, worker_id) if clean_shutdown
        worker&.close
        if !clean_shutdown && exit_channel
          payload = [
            worker_id,
            crash_info ? :crashed : :exited,
            crash_info ? crash_info[0] : nil,
            crash_info ? crash_info[1] : nil
          ]
          payload = Ractor.make_shareable(payload)
          begin
            if exit_channel.is_a?(Ractor::Port)
              exit_channel.send(payload)
            else
              exit_channel.push(payload)
            end
          rescue StandardError
            nil
          end
        end
      end
    end

    private

    def resolve_and_prepare_app!(raw_app)
      case @configured_mode
      when :ractor
        @app = Ractor.make_shareable(raw_app)
        @mode = :ractor
      when :auto
        check_result = Ferrox::Check.analyze(raw_app, max_depth: 24, max_issues: 1)
        if !check_result.shareable?
          @app = raw_app
          @mode = :threaded
        else
          begin
            @app = Ractor.make_shareable(raw_app)
            @mode = :ractor
          rescue Ractor::Error, TypeError => e
            if @app_loader
              @app = @app_loader.call
              @mode = :threaded
            elsif @rackup_file && !@rackup_file.empty?
              @app = Ferrox::CLI.load_rackup(@rackup_file)
              @mode = :threaded
            else
              raise e.class,
                    "mode :auto could not make app Ractor-shareable (#{e.message}) and cannot safely " \
                    "fall back without partially frozen state; pass mode: :threaded or configure app_loader/rackup_file"
            end
          end
        end
      else
        @app = raw_app
        @mode = :threaded
      end

      if @log_requests
        @app = RequestLogger.new(@app)
        @app = Ractor.make_shareable(@app) if @mode == :ractor
      end

      prepare_ractor_hooks!(shareable: @mode == :ractor)
      @fiber_scheduler = (@mode == :ractor) if defined?(@fiber_scheduler_explicit) && !@fiber_scheduler_explicit
      warn_if_thread_isolation_mismatch! if @fiber_scheduler
    end

    def warn_if_thread_isolation_mismatch!
      return unless @fiber_scheduler
      return if defined?(@warned_thread_isolation) && @warned_thread_isolation
      return unless defined?(::ActiveSupport::IsolatedExecutionState)
      return unless ::ActiveSupport::IsolatedExecutionState.respond_to?(:isolation_level)
      return unless ::ActiveSupport::IsolatedExecutionState.isolation_level == :thread

      @warned_thread_isolation = true
      warn(
        "[ferrox] WARNING: fiber_scheduler is enabled while ActiveSupport::IsolatedExecutionState.isolation_level " \
        "is :thread. Concurrent requests sharing a worker thread will leak CurrentAttributes and ActiveRecord state. " \
        "Set `config.active_support.isolation_level = :fiber` or disable the scheduler with `fiber_scheduler false` / `--no-fiber-scheduler`."
      )
    end

    def prepare_ractor_hooks!(shareable:)
      if @lowlevel_error_handler
        @lowlevel_error_handler = Ractor.make_shareable(@lowlevel_error_handler) if shareable
      end
      @on_error = normalize_hooks(@raw_on_error, shareable: shareable)
      @after_worker_boot = normalize_hooks(@raw_after_worker_boot, shareable: shareable)
      @before_worker_shutdown = normalize_hooks(@raw_before_worker_shutdown, shareable: shareable)
      @after_request_complete = normalize_hooks(@raw_after_request_complete, shareable: shareable)
      @out_of_band = normalize_hooks(@raw_out_of_band, shareable: shareable)
    end

    def load_deferred_app!
      raw_app = if @app_loader
        @app_loader.call
      elsif @rackup_file && !@rackup_file.empty?
        Ferrox::CLI.load_rackup(@rackup_file)
      else
        raise ArgumentError, "no app_loader or rackup_file configured"
      end
      resolve_and_prepare_app!(raw_app)
    end

    def drain_or_kill_pid(pid, grace_timeout)
      Process.kill("TERM", pid)
    rescue Errno::ESRCH, Errno::ECHILD
      return
    else
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + Float(grace_timeout)
      loop do
        break if block_given? && yield

        exited = begin
          Process.waitpid(pid, Process::WNOHANG)
        rescue Errno::ECHILD
          pid
        end
        return if exited

        break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

        sleep 0.02
      end

      begin
        Process.kill("KILL", pid)
      rescue Errno::ESRCH, Errno::ECHILD
        nil
      end
      begin
        Process.waitpid(pid)
      rescue Errno::ECHILD, Errno::EINTR
        nil
      end
    end

    def normalize_hooks(val, shareable: false)
      return nil if val.nil?

      list = val.is_a?(Array) ? val.compact : [val]
      return nil if list.empty?

      list.each do |cb|
        raise ArgumentError, "hook must respond to #call (got #{cb.class})" unless cb.respond_to?(:call)
        Ractor.make_shareable(cb) if shareable
      end
      frozen = list.freeze
      shareable ? Ractor.make_shareable(frozen) : frozen
    end

    def invoke_main_hook(hooks, *args)
      return unless hooks

      hooks.each do |cb|
        if cb.arity.zero?
          cb.call
        else
          cb.call(*args)
        end
      rescue StandardError => e
        warn("[ferrox] hook error: #{e.class}: #{e.message}")
      end
    end

    def spawn_worker_slot(wid)
      sid = @server_id
      allow_hijack = has_plaintext_listener?
      ll_err = @lowlevel_error_handler
      on_err = @on_error
      after_wb = @after_worker_boot
      before_ws = @before_worker_shutdown
      after_req = @after_request_complete
      oob_hooks = @out_of_band
      exit_ch = @exit_channel
      threaded = @mode != :ractor
      eh = @early_hints

      @worker_backoff.record_boot(wid)
      handle = if threaded
        Thread.new(sid, wid, @app, @fiber_scheduler, allow_hijack, ll_err, on_err, after_wb, before_ws, after_req, oob_hooks, eh, exit_ch) do |s, w, a, us, af, lle, oe, awb, bws, arc, oob, ehp, ec|
          Ferrox::Server.run_worker_loop(
            s, w, a, us, true, af,
            lowlevel_error_handler: lle,
            on_error: oe,
            after_worker_boot: awb,
            before_worker_shutdown: bws,
            after_request_complete: arc,
            out_of_band: oob,
            early_hints: ehp,
            exit_channel: ec
          )
        end
      else
        Ractor.new(sid, wid, @app, @fiber_scheduler, allow_hijack, ll_err, on_err, after_wb, before_ws, after_req, oob_hooks, eh, exit_ch) do |s, w, a, us, af, lle, oe, awb, bws, arc, oob, ehp, ec|
          Ferrox::Server.run_worker_loop(
            s, w, a, us, false, af,
            lowlevel_error_handler: lle,
            on_error: oe,
            after_worker_boot: awb,
            before_worker_shutdown: bws,
            after_request_complete: arc,
            out_of_band: oob,
            early_hints: ehp,
            exit_channel: ec
          )
        end
      end

      @workers_mutex.synchronize do
        if threaded
          @threads[wid] = handle
        else
          @ractors[wid] = handle
        end
      end
    end

    def start_worker_supervisor
      exit_ch = @exit_channel
      is_port = exit_ch.respond_to?(:receive)
      @worker_supervisor_thread = Thread.new do
        loop do
          msg = begin
            is_port ? exit_ch.receive : exit_ch.pop
          rescue StandardError
            break
          end
          break if msg.nil? || msg == :stop || @stopping

          wid, reason, err_class, err_msg = msg
          retired = @workers_mutex.synchronize { wid >= @workers }
          next if @stopping || retired

          cause = err_class ? "#{err_class}: #{err_msg}" : reason
          invoke_main_hook(@on_worker_exit, wid, cause)
          next if @stopping || @workers_mutex.synchronize { wid >= @workers }

          @respawns += 1
          Native.record_respawn(@server_id) if @server_id

          delay = @worker_backoff.next_delay(wid)
          if delay > 0
            deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + delay
            while !@stopping && (rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)) > 0
              sleep(rem < 0.02 ? rem : 0.02)
            end
          end
          break if @stopping

          begin
            spawn_worker_slot(wid) if @server_id
          rescue StandardError => e
            warn("[ferrox] worker #{wid} respawn failed: #{e.class}: #{e.message}")
          end
        end
      end
    end

    def start_single_process(listener_fd:, shared_listener:, extra_binds: nil, cluster_metrics_id: nil, child_index: nil, metrics_slot: nil)
      opts = @native_options.dup
      if listener_fd
        opts[:listener_fd] = listener_fd
        opts[:shared_listener] = shared_listener
      end
      effective_extra = extra_binds || (@extra_binds.empty? ? nil : @extra_binds)
      opts[:extra_binds] = effective_extra if effective_extra && !effective_extra.empty?
      if cluster_metrics_id && !child_index.nil?
        opts[:cluster_metrics_id] = cluster_metrics_id
        opts[:child_index] = child_index
        opts[:metrics_slot] = metrics_slot unless metrics_slot.nil?
      end

      @server_id, @port = Native.server_start(@host, @port, @workers, @cors_rules, opts)
      @ports = Native.server_bound_ports(@server_id)
      @h3_ports = Native.server_h3_ports(@server_id)
      Native.init_env_cache(
        @host,
        @port.to_s,
        EmptyInput::INSTANCE,
        ErrorsStream::INSTANCE,
        StringInput,
        FileInput
      )

      Ferrox::Scheduler if @fiber_scheduler
      @exit_channel = @mode == :ractor ? Ractor::Port.new : Thread::Queue.new
      @workers_mutex.synchronize do
        @ractors = Array.new(@mode == :ractor ? @workers : 0)
        @threads = Array.new(@mode == :ractor ? 0 : @workers)
      end

      start_worker_supervisor
      @workers.times { |wid| spawn_worker_slot(wid) }
      Native.wait_workers_ready(@server_id)
    end

    def fork_child_process(idx, fd_for_child, ctrl_id, cm_id, extra_binds: nil, metrics_slot: nil, after_refork_hook: false)
      ready_r, ready_w = IO.pipe
      pid = Process.fork do
        ready_r.close
        close_refork_pipes!
        close_scale_wakeup_pipe!
        Native.control_detach_in_child(ctrl_id) if ctrl_id
        @control_id = nil
        @control_port = nil
        @cluster_metrics_id = nil
        @processes = 1
        @multiprocess = false
        @fork_worker = false
        @child_pids = nil
        @draining_pids = nil
        @child_watchdog_state = nil
        @watchdog_kills = 0
        @rss_rotations = 0
        @master_listener_fd = nil
        @master_extra_binds = nil
        @pidfile = nil
        @pidfile_owned = false
        @state_path = nil
        @state_file_owned = false
        @restart_file = nil
        @file_restarts = 0
        @after_boot = nil
        @before_shutdown = nil
        @after_stopped = nil
        @on_worker_exit = nil
        @before_refork = nil
        @before_phased_restart = nil
        @after_phased_restart = nil
        @plugins = []
        @sidecars = []
        @plugin_instances = []
        @plugin_launcher = nil
        @sidecar_supervisor = nil
        Dir.chdir(File.realpath(@directory)) if @directory && !@directory.empty?
        load_deferred_app! if @app.nil?
        trap_child_signals
        invoke_main_hook(@after_refork, idx) if after_refork_hook
        invoke_main_hook(@after_fork, idx)
        init_scale_wakeup_pipe!
        start_single_process(
          listener_fd: fd_for_child,
          shared_listener: true,
          extra_binds: extra_binds,
          cluster_metrics_id: cm_id,
          child_index: idx,
          metrics_slot: metrics_slot
        )
        Native.server_heartbeat(@server_id)
        start_child_heartbeat_thread
        Native.close_fd(fd_for_child)
        extra_binds&.each { |eb| Native.close_fd(eb[:listener_fd]) if eb[:listener_fd] }
        ready_w.write("R")
        ready_w.close
        wait
        @stop_thread&.join
        stop
        exit!(0)
      rescue Exception => e # rubocop:disable Lint/RescueException
        warn("[ferrox] worker process #{idx} error: #{e.class}: #{e.message}")
        begin
          ready_w.close unless ready_w.closed?
        rescue IOError
          nil
        end
        exit!(1)
      end

      ready_w.close
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 30.0
      loop do
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if rem <= 0
          Process.kill("KILL", pid) rescue nil
          Process.waitpid(pid) rescue nil
          raise "Timed out waiting for ferrox worker process #{idx} to boot"
        end
        next unless IO.select([ready_r], nil, nil, rem)

        chunk = ready_r.read(1)
        if chunk.nil?
          Process.waitpid(pid) rescue nil
          raise "ferrox worker process #{idx} failed during startup"
        end
        break
      end
      pid
    ensure
      ready_r&.close rescue nil
      ready_w&.close rescue nil
    end

    def start_multiprocess_supervisor
      @supervisor_thread = Thread.new do
        until @stopping
          if @scale_wakeup_r
            IO.select([@scale_wakeup_r], nil, nil, 0.05) rescue nil
          else
            sleep 0.05
          end
          break if @stopping

          process_pending_scale_events!
          process_refork_events! if @fork_worker
          check_child_health!
          check_restart_file!

          if @control_id && Native.control_take_halt(@control_id)
            trigger_control_stop_async!(force: true)
          elsif @control_id && Native.control_take_stop(@control_id)
            trigger_control_stop_async!(force: false)
          end
          if @control_id && Native.control_take_hot_restart(@control_id)
            trigger_hot_restart_async!
          end

          if @fork_worker && (@refork_requested || (@control_id && Native.control_take_refork(@control_id)))
            @refork_requested = false
            request_worker_zero_refork!
          end

          if @phased_restart_requested || (@control_id && Native.control_take_phased_restart(@control_id))
            @phased_restart_requested = false
            unless @phased_restart_thread&.alive?
              @phased_restart_thread = Thread.new do
                phased_restart
              rescue StandardError => e
                warn("[ferrox] phased_restart failed: #{e.class}: #{e.message}")
              end
            end
          end

          loop do
            exited_pid, status = begin
              Process.waitpid2(-1, Process::WNOHANG)
            rescue Errno::ECHILD, Errno::EINTR
              nil
            end
            break unless exited_pid

            next if @sidecar_supervisor&.handle_reaped_pid(exited_pid, status)

            draining_handled = @workers_mutex.synchronize do
              if (entry = @draining_pids&.[](exited_pid))
                entry[:done] = true
                true
              else
                false
              end
            end
            next if draining_handled

            idx = @workers_mutex.synchronize { @child_pids&.index(exited_pid) }
            next unless idx && !@stopping && idx < @processes

            invoke_main_hook(@on_worker_exit, idx, status)
            next if @stopping

            if @fork_worker && idx.zero?
              stale_siblings = @workers_mutex.synchronize do
                rem = @child_pids[1..].compact
                @child_pids.fill(nil)
                @respawns += 1
                rem
              end
              stale_siblings.each do |spid|
                Process.kill("KILL", spid) rescue nil
              end
              close_refork_pipes!
              @cluster_metrics_id && @processes.times do |slot_idx|
                Native.cluster_metrics_bank_slot(@cluster_metrics_id, slot_idx)
              end
              if @control_id
                Native.control_update_master(@control_id, true, false, @respawns, [])
              end
              delay = @child_backoff.next_delay(0)
              if delay > 0
                deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + delay
                while !@stopping && (rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)) > 0
                  sleep(rem < 0.02 ? rem : 0.02)
                end
              end
              break if @stopping

              begin
                @child_pids = boot_fork_worker_cluster!(@master_listener_fd, @control_id, @cluster_metrics_id)
                if @control_id
                  live = @workers_mutex.synchronize { @child_pids.compact }
                  Native.control_update_master(@control_id, true, false, @respawns, live)
                end
                write_state_file! if @state_file_owned
              rescue StandardError => e
                warn("[ferrox] worker-0 respawn failed: #{e.class}: #{e.message}")
              end
              next
            end

            @workers_mutex.synchronize do
              @child_pids[idx] = nil if @child_pids
              @respawns += 1
            end
            Native.cluster_metrics_bank_slot(@cluster_metrics_id, idx) if @cluster_metrics_id
            if @control_id
              live = @workers_mutex.synchronize { @child_pids.compact }
              Native.control_update_master(@control_id, true, false, @respawns, live)
            end

            delay = @child_backoff.next_delay(idx)
            if delay > 0
              deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + delay
              while !@stopping && (rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)) > 0
                sleep(rem < 0.02 ? rem : 0.02)
              end
            end
            break if @stopping

            begin
              new_pid = fork_child_process(
                idx,
                @master_listener_fd,
                @control_id,
                @cluster_metrics_id,
                extra_binds: @master_extra_binds
              )
              @workers_mutex.synchronize { @child_pids[idx] = new_pid if @child_pids }
              if @control_id
                live = @workers_mutex.synchronize { @child_pids.compact }
                Native.control_update_master(@control_id, true, false, @respawns, live)
              end
            rescue StandardError => e
              warn("[ferrox] child process #{idx} respawn failed: #{e.class}: #{e.message}")
            end
          end
        end
      end
    end

    def start_multiprocess
      if @inherited_primary_fd
        @master_listener_fd = @inherited_primary_fd
        @inherited_primary_fd = nil
        @master_extra_binds = @inherited_extra_binds || []
        @inherited_extra_binds = nil
        extra_ports = @master_extra_binds.map { |eb| eb[:port] || 0 }
      else
        @master_listener_fd, @port = Native.bind_listener(@host, @port, @unix)
        @master_extra_binds = []
        extra_ports = []
        @extra_binds.each do |eb|
          efd, eport = Native.bind_listener(eb[:host] || "127.0.0.1", eb[:port] || 0, eb[:unix])
          @master_extra_binds << {
            host: eb[:host] || "127.0.0.1",
            port: eport,
            unix: eb[:unix],
            proxy_protocol: eb[:proxy_protocol],
            tls: eb[:tls],
            tls_cert: eb[:tls_cert],
            tls_key: eb[:tls_key],
            tls_ca: eb[:tls_ca],
            tls_verify_client: eb[:tls_verify_client],
            tls_sni: eb[:tls_sni],
            http3: eb[:http3],
            listener_fd: efd
          }.compact
          extra_ports << eport
        end
      end
      @ports = [@port, *extra_ports]
      @h3_ports = []
      @h3_ports << @port if @http3 && !@unix && @port && @port > 0 && @tls_cert
      @master_extra_binds.each do |eb|
        want_h3 = eb.key?(:http3) ? !!eb[:http3] : @http3
        has_tls = !!(eb[:tls] || eb[:tls_cert])
        @h3_ports << eb[:port] if want_h3 && has_tls && !eb[:unix] && eb[:port] && eb[:port] > 0
      end
      @cluster_metrics_id = Native.cluster_metrics_create_with_capacity(@processes, @max_processes)
      if @control_bind && !@control_bind.empty?
        @control_id, @control_port = Native.control_start_master(
          @control_bind,
          @control_token,
          @mode.to_s,
          @port,
          @processes,
          @max_processes,
          @workers,
          @cluster_metrics_id
        )
      end

      invoke_main_hook(@before_fork)
      perform_nakayoshi_gc! if @nakayoshi_fork && @preload_app

      @child_pids = Array.new(@processes)
      fd_for_child = @master_listener_fd
      ctrl_id = @control_id
      cm_id = @cluster_metrics_id

      if @fork_worker
        Native.control_set_fork_worker(@control_id, true) if @control_id
        @child_pids = boot_fork_worker_cluster!(fd_for_child, ctrl_id, cm_id)
      else
        @processes.times do |idx|
          @child_pids[idx] = fork_child_process(
            idx,
            fd_for_child,
            ctrl_id,
            cm_id,
            extra_binds: @master_extra_binds
          )
          @child_backoff.record_boot(idx)
        end
      end

      write_pidfile!
      write_state_file!
      if @control_id
        Native.control_update_master(@control_id, true, false, @respawns, @child_pids.compact)
      end
      start_plugins_and_sidecars!
      start_multiprocess_supervisor
      invoke_main_hook(@after_boot, self)
      notify_hot_restart_ready!
      self
    rescue StandardError
      stop
      raise
    end

    def start_child_heartbeat_thread
      return unless @server_id && @scale_wakeup_r

      hb_interval = [[(@worker_timeout || 2.0) / 4.0, 0.05].max, 0.5].min
      @child_heartbeat_thread = Thread.new do
        until @stopping || @refork_pausing
          IO.select([@scale_wakeup_r], nil, nil, hb_interval) rescue nil
          break if @stopping || @refork_pausing || @server_id.nil?

          Native.server_heartbeat(@server_id)
        end
      end
    end

    def check_child_health!
      return if @stopping || @cluster_metrics_id.nil? || (!@worker_timeout && !@max_worker_rss)
      return if @phased_restart_mutex.locked?

      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return if (now - @last_health_check_at) < 0.05

      @last_health_check_at = now
      snap = Native.cluster_metrics_snapshot(@cluster_metrics_id)
      children = snap[:children]
      return unless children

      children.each do |c|
        idx = c[:index]
        next if @fork_worker && idx > 0

        cur_pid = @workers_mutex.synchronize { idx < @processes ? @child_pids[idx] : nil }
        next unless cur_pid && cur_pid > 0 && c[:pid] == cur_pid

        state = @child_watchdog_state[idx]
        if state.nil? || state[:pid] != cur_pid
          @child_watchdog_state[idx] = {
            pid: cur_pid,
            seq: c[:heartbeat_seq],
            booted_at: now,
            last_seen_at: now
          }
          next
        end

        if c[:heartbeat_seq] > state[:seq]
          state[:seq] = c[:heartbeat_seq]
          state[:last_seen_at] = now
        end

        if @worker_timeout
          hb_stale = (now - state[:last_seen_at]) >= @worker_timeout
          busy_hung = c[:max_worker_busy_ms] > 0 && (c[:max_worker_busy_ms] / 1000.0) >= @worker_timeout
          if hb_stale || busy_hung
            watchdog_replace_child(idx, cur_pid)
            return
          end
        end

        if @max_worker_rss && c[:rss_bytes] > @max_worker_rss && (now - state[:booted_at]) >= 0.2
          rss_rotate_child(idx, cur_pid)
          return
        end
      end
    rescue StandardError => e
      warn("[ferrox] child health check error: #{e.class}: #{e.message}")
    end

    def watchdog_replace_child(idx, expected_pid)
      @phased_restart_mutex.synchronize do
        return if @stopping || @master_listener_fd.nil?

        actual = @workers_mutex.synchronize { idx < @processes ? @child_pids[idx] : nil }
        return unless actual == expected_pid

        @workers_mutex.synchronize do
          @draining_pids[expected_pid] = { raw_slot: nil, done: false }
          @child_pids[idx] = nil
          @watchdog_kills += 1
          @respawns += 1
        end
        Native.control_record_watchdog_kill(@control_id) if @control_id
        invoke_main_hook(@on_worker_exit, idx, :worker_timeout)
        begin
          Process.kill("KILL", expected_pid)
        rescue Errno::ESRCH, Errno::ECHILD
          nil
        end
        begin
          Process.waitpid(expected_pid)
        rescue Errno::ECHILD, Errno::EINTR
          nil
        end
        @workers_mutex.synchronize { @draining_pids.delete(expected_pid) }
        Native.cluster_metrics_bank_slot(@cluster_metrics_id, idx) if @cluster_metrics_id

        unless @stopping
          new_pid = fork_child_process(
            idx,
            @master_listener_fd,
            @control_id,
            @cluster_metrics_id,
            extra_binds: @master_extra_binds
          )
          @workers_mutex.synchronize do
            @child_pids[idx] = new_pid if @child_pids && idx < @processes
            @child_backoff.record_boot(idx)
          end
        end
        if @control_id
          live = @workers_mutex.synchronize { @child_pids.compact }
          Native.control_update_master(@control_id, true, false, @respawns, live)
        end
        @child_watchdog_state.delete(idx)
      end
    end

    def rss_rotate_child(idx, expected_pid, grace_timeout: nil)
      effective_grace = grace_timeout.nil? ? (@shutdown_timeout + 2.0) : Float(grace_timeout)
      @phased_restart_mutex.synchronize do
        return if @stopping || @master_listener_fd.nil?

        actual = @workers_mutex.synchronize { idx < @processes ? @child_pids[idx] : nil }
        return unless actual == expected_pid

        shadow_slot = @cluster_metrics_id ? Native.cluster_metrics_shadow_slot(@cluster_metrics_id, idx) : nil
        new_pid = fork_child_process(
          idx,
          @master_listener_fd,
          @control_id,
          @cluster_metrics_id,
          extra_binds: @master_extra_binds,
          metrics_slot: shadow_slot
        )

        if @stopping
          drain_or_kill_pid(new_pid, 1.0)
          return
        end

        old_raw_slot = @cluster_metrics_id ? Native.cluster_metrics_promote_shadow(@cluster_metrics_id, idx) : nil
        @workers_mutex.synchronize do
          @child_pids[idx] = new_pid
          @draining_pids[expected_pid] = { raw_slot: old_raw_slot, done: false }
          @child_backoff.record_boot(idx)
          @rss_rotations += 1
        end
        Native.control_record_rss_rotation(@control_id) if @control_id

        if @control_id
          live = @workers_mutex.synchronize { @child_pids.compact }
          Native.control_update_master(@control_id, true, false, @respawns, live)
        end

        drain_or_kill_pid(expected_pid, effective_grace) do
          @workers_mutex.synchronize { @draining_pids[expected_pid]&.[](:done) }
        end
        @workers_mutex.synchronize { @draining_pids.delete(expected_pid) }
        if @cluster_metrics_id && !old_raw_slot.nil?
          Native.cluster_metrics_bank_raw_slot(@cluster_metrics_id, old_raw_slot)
        end
        @child_watchdog_state.delete(idx)
      end
    end

    def stop_direct_children(pids, force: false)
      if !force
        pids.each do |pid|
          Process.kill("TERM", pid)
        rescue Errno::ESRCH, Errno::ECHILD
          nil
        end

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @shutdown_timeout + 2.0
        alive = pids.dup
        until alive.empty? || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
          alive.reject! do |pid|
            !!Process.waitpid(pid, Process::WNOHANG)
          rescue Errno::ECHILD
            true
          end
          sleep 0.02 unless alive.empty?
        end
      else
        alive = pids.dup
      end

      alive.each do |pid|
        Process.kill("KILL", pid)
      rescue Errno::ESRCH, Errno::ECHILD
        nil
      end
      alive.each do |pid|
        Process.waitpid(pid)
      rescue Errno::ECHILD, Errno::EINTR
        nil
      end
    end

    def stop_multiprocess_children(pids, listener_fd, extra_binds = [], force: false)
      if @fork_worker
        stop_fork_worker_cluster(pids, force: force)
      else
        stop_direct_children(pids, force: force)
      end

      close_refork_pipes! if @fork_worker

      Native.close_fd(listener_fd) unless listener_fd.nil?
      if @inherited_listeners
        extra_binds&.each { |eb| Native.close_fd(eb[:listener_fd]) if eb[:listener_fd] }
      else
        if @unix && !@unix.empty? && File.exist?(@unix)
          File.delete(@unix) rescue nil
        end
        extra_binds&.each do |eb|
          Native.close_fd(eb[:listener_fd]) if eb[:listener_fd]
          if eb[:unix] && !eb[:unix].empty? && File.exist?(eb[:unix])
            File.delete(eb[:unix]) rescue nil
          end
        end
      end
    end

    def adopt_inherited_listeners!
      fds = if (raw = ENV.delete("FERROX_INHERIT_FDS")) && !raw.empty?
        raw.split(",").filter_map { |s| Integer(s.strip, 10) rescue nil }.select { |fd| fd >= 0 }
      elsif ENV["LISTEN_PID"].to_i == Process.pid && (n = ENV["LISTEN_FDS"].to_i) > 0
        ENV.delete("LISTEN_PID")
        ENV.delete("LISTEN_FDS")
        ENV.delete("LISTEN_FDNAMES")
        (3...(3 + n)).to_a
      else
        nil
      end
      return unless fds && !fds.empty?

      specs = fds.map do |fd|
        Native.set_fd_cloexec(fd, true)
        info = Native.inspect_listener_fd(fd)
        if info[:kind] == :unix
          { unix: info[:unix], listener_fd: fd }
        else
          { host: info[:host], port: info[:port], listener_fd: fd }
        end
      end

      primary = specs[0]
      @inherited_primary_fd = primary[:listener_fd]
      if primary[:unix]
        @unix = primary[:unix]
        @port = 0
      else
        @unix = nil
        @host = primary[:host]
        @port = primary[:port]
      end
      @inherited_extra_binds = specs[1..].each_with_index.map do |spec, idx|
        cfg = @extra_binds&.[](idx)
        next spec unless cfg

        merged = spec.dup
        %i[proxy_protocol tls tls_cert tls_key tls_ca tls_verify_client tls_sni http3].each do |k|
          merged[k] = cfg[k] if cfg.key?(k)
        end
        merged
      end
      @inherited_listeners = true
    end

    def notify_hot_restart_ready!
      ENV.delete("FERROX_HOT_RESTART_OLD_PID")
      raw_fd = ENV.delete("FERROX_READY_FD")
      return unless raw_fd && !raw_fd.empty?

      fd = Integer(raw_fd, 10)
      io = IO.for_fd(fd, "wb", autoclose: true)
      io.write("R")
      io.flush
      io.close
    rescue StandardError
      nil
    end

    def trap_child_signals
      %w[INT TERM].each do |sig|
        Signal.trap(sig) do
          @stop_thread = Thread.new { stop }
        end
      end
      if Signal.list.key?("QUIT")
        Signal.trap("QUIT") do
          @stop_thread = Thread.new { halt }
        end
      end
      if Signal.list.key?("USR1")
        Signal.trap("USR1") do
          Thread.new { $stderr.puts(format_stats_line) }
        end
      end
      if Signal.list.key?("HUP")
        Signal.trap("HUP") do
          Thread.new { reopen_logs }
        end
      end
      Signal.trap("USR2", "IGNORE") if Signal.list.key?("USR2")
      Signal.trap("URG", "IGNORE") if Signal.list.key?("URG")
      Signal.trap("TTIN", "IGNORE") if Signal.list.key?("TTIN")
      Signal.trap("TTOU", "IGNORE") if Signal.list.key?("TTOU")
    end

    def trap_signals
      if @multiprocess
        %w[INT TERM].each do |sig|
          Signal.trap(sig) do
            @stop_thread = Thread.new { stop }
          end
        end
        if Signal.list.key?("QUIT")
          Signal.trap("QUIT") do
            @stop_thread = Thread.new { halt }
          end
        end
        if Signal.list.key?("USR1")
          Signal.trap("USR1") do
            @child_pids&.each do |pid|
              Process.kill("USR1", pid)
            rescue Errno::ESRCH, Errno::ECHILD
              nil
            end
            Thread.new { $stderr.puts(format_stats_line) }
          end
        end
        if Signal.list.key?("USR2")
          Signal.trap("USR2") do
            @phased_restart_requested = true
          end
        end
        if Signal.list.key?("URG")
          Signal.trap("URG") do
            @refork_requested = true if @fork_worker
          end
        end
        if Signal.list.key?("HUP")
          Signal.trap("HUP") do
            Thread.new { reopen_logs }
          end
        end
        trap_scale_signals!
        return
      end

      trap_child_signals
      trap_scale_signals!
    end

    def trap_scale_signals!
      if Signal.list.key?("TTIN")
        Signal.trap("TTIN") do
          @scale_wakeup_w&.write_nonblock("+")
        rescue IOError, Errno::EAGAIN, Errno::EWOULDBLOCK
          nil
        end
      end
      if Signal.list.key?("TTOU")
        Signal.trap("TTOU") do
          @scale_wakeup_w&.write_nonblock("-")
        rescue IOError, Errno::EAGAIN, Errno::EWOULDBLOCK
          nil
        end
      end
    end

    def init_scale_wakeup_pipe!
      return if @scale_wakeup_r && @scale_wakeup_w

      @scale_wakeup_r, @scale_wakeup_w = IO.pipe
    end

    def wake_scale_poller!
      @scale_wakeup_w&.write_nonblock("q")
    rescue IOError, Errno::EAGAIN, Errno::EWOULDBLOCK
      nil
    end

    def close_scale_wakeup_pipe!
      @scale_wakeup_r&.close rescue nil
      @scale_wakeup_w&.close rescue nil
      @scale_wakeup_r = nil
      @scale_wakeup_w = nil
    end

    def drain_scale_signal_delta
      delta = 0
      return delta unless @scale_wakeup_r

      loop do
        chunk = @scale_wakeup_r.read_nonblock(64)
        chunk.each_byte do |b|
          delta += 1 if b == 43 # '+'
          delta -= 1 if b == 45 # '-'
        end
      end
    rescue IO::WaitReadable, EOFError, IOError
      delta
    end

    def start_single_scale_poller
      return unless @scale_wakeup_r

      @scale_poller_thread = Thread.new do
        until @stopping
          timeout = (@control_id || @restart_file) ? 0.05 : nil
          IO.select([@scale_wakeup_r], nil, nil, timeout) rescue nil
          break if @stopping

          process_pending_scale_events!
          check_child_health!
          check_restart_file!
          if @control_id && Native.control_take_halt(@control_id)
            trigger_control_stop_async!(force: true)
          elsif @control_id && Native.control_take_stop(@control_id)
            trigger_control_stop_async!(force: false)
          end
          if @control_id && Native.control_take_hot_restart(@control_id)
            trigger_hot_restart_async!
          end
        end
      end
    end

    def trigger_control_stop_async!(force:)
      return if !force && (@stopping || @stop_thread&.alive?)

      @stop_thread = Thread.new do
        sleep 0.01
        stop(force: force)
      rescue StandardError => e
        warn("[ferrox] control #{force ? 'halt' : 'stop'} failed: #{e.class}: #{e.message}")
      end
    end

    def resolve_restart_file_path
      return nil unless @restart_file

      return @restart_file if File.absolute_path?(@restart_file)

      base = (@directory && !@directory.empty?) ? @directory : Dir.pwd
      File.expand_path(@restart_file, base)
    end

    def read_restart_file_mtime
      path = resolve_restart_file_path
      return nil unless path

      File.mtime(path)
    rescue Errno::ENOENT, Errno::ENOTDIR, Errno::EACCES
      nil
    end

    def check_restart_file!
      return unless @restart_file && !@stopping

      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return if (now - @last_restart_file_check) < 0.15

      @last_restart_file_check = now
      mtime = read_restart_file_mtime
      return if mtime.nil? || mtime == @restart_file_mtime

      @restart_file_mtime = mtime
      if @multiprocess
        unless @phased_restart_thread&.alive?
          @phased_restart_thread = Thread.new do
            if phased_restart
              @file_restarts += 1
            end
          rescue StandardError => e
            warn("[ferrox] phased_restart on restart_file failed: #{e.class}: #{e.message}")
          end
        end
      elsif @app_loader || (@rackup_file && !@rackup_file.empty?)
        reload_single_process_workers!
      elsif @restart_command
        @file_restarts += 1
        trigger_hot_restart_async!
      else
        warn("[ferrox] restart_file touched but no app_loader, rackup_file, or restart_command configured")
      end
    end

    def reload_single_process_workers!
      raw_app = if @app_loader
        @app_loader.call
      else
        Ferrox::CLI.load_rackup(@rackup_file)
      end

      new_app = (@mode == :ractor) ? Ractor.make_shareable(raw_app) : raw_app
      if @log_requests
        new_app = RequestLogger.new(new_app)
        new_app = Ractor.make_shareable(new_app) if @mode == :ractor
      end
    rescue StandardError, ScriptError => e
      warn("[ferrox] restart_file reload failed: #{e.class}: #{e.message}")
      false
    else
      @scale_mutex.synchronize do
        return false if @stopping || @server_id.nil?

        @app = new_app
        count = @workers
        (0...count).each do |wid|
          old_handle = @workers_mutex.synchronize do
            list = @mode == :ractor ? @ractors : @threads
            h = list[wid]
            list[wid] = nil
            h
          end
          Native.server_retire_worker(@server_id, wid)
          begin
            old_handle&.join
          rescue StandardError
            nil
          end
          break if @stopping

          Native.server_unretire_worker(@server_id, wid)
          spawn_worker_slot(wid)
        end
        Native.wait_workers_ready(@server_id) unless @stopping
        @file_restarts += 1
        true
      end
    end

    def trigger_hot_restart_async!
      return if @hot_restart_thread&.alive?

      @hot_restart_thread = Thread.new do
        hot_restart
      rescue StandardError => e
        warn("[ferrox] hot_restart failed: #{e.class}: #{e.message}")
      end
    end

    def restart_control_plane_after_rollback!
      return unless @control_bind && !@control_bind.empty?

      if @multiprocess
        @control_id, @control_port = Native.control_start_master(
          @control_bind,
          @control_token,
          @mode.to_s,
          @port,
          @processes,
          @max_processes,
          @workers,
          @cluster_metrics_id
        )
        live = @workers_mutex.synchronize { @child_pids.compact }
        Native.control_update_master(@control_id, true, false, @respawns, live)
      elsif @server_id
        @control_id, @control_port = Native.control_start_for_server(
          @server_id,
          @control_bind,
          @control_token,
          @mode.to_s,
          @port
        )
      end
      write_state_file!
    end

    def process_pending_scale_events!
      return if @stopping

      delta = drain_scale_signal_delta
      if @control_id && (ctrl_target = Native.control_take_scale_target(@control_id))
        if @multiprocess
          scale_processes(ctrl_target)
        else
          scale_workers(ctrl_target)
        end
      end
      return if delta.zero?

      if @multiprocess
        cur = @processes
        target = (cur + delta).clamp(1, @max_processes)
        scale_processes(target) if target != cur
      else
        cur = @scale_mutex.synchronize { @workers }
        target = (cur + delta).clamp(1, @max_workers)
        scale_workers(target) if target != cur
      end
    rescue StandardError => e
      warn("[ferrox] scale failed: #{e.class}: #{e.message}")
    end

    def apply_worker_scale_locked(target)
      cur = @workers
      return cur if target == cur

      if target > cur
        Native.server_set_target_workers(@server_id, target)
        @workers_mutex.synchronize do
          @workers = target
          list = @mode == :ractor ? @ractors : @threads
          list.fill(nil, list.length...target) if list.length < target
        end
        (cur...target).each do |wid|
          Native.server_unretire_worker(@server_id, wid)
          spawn_worker_slot(wid)
        end
        Native.wait_workers_ready(@server_id)
      else
        Native.server_set_target_workers(@server_id, target)
        to_join = []
        @workers_mutex.synchronize do
          @workers = target
          list = @mode == :ractor ? @ractors : @threads
          (target...cur).each do |wid|
            h = list[wid]
            to_join << h if h
            list[wid] = nil
          end
        end
        (target...cur).each { |wid| Native.server_retire_worker(@server_id, wid) }
        to_join.each do |h|
          h.join
        rescue StandardError
          nil
        end
      end
      write_state_file! if @state_file_owned
      target
    end

    def apply_process_scale_locked(target, grace_timeout:)
      cur = @processes
      return cur if target == cur

      if target > cur
        @workers_mutex.synchronize do
          @child_pids.fill(nil, @child_pids.length...target) if @child_pids.length < target
        end
        (cur...target).each do |idx|
          break if @stopping

          pid = fork_child_process(
            idx,
            @master_listener_fd,
            @control_id,
            @cluster_metrics_id,
            extra_binds: @master_extra_binds
          )
          @workers_mutex.synchronize do
            @child_pids[idx] = pid
            @child_backoff.record_boot(idx)
          end
        end
        return @processes if @stopping

        @workers_mutex.synchronize { @processes = target }
        write_state_file! if @state_file_owned
        Native.cluster_metrics_set_active(@cluster_metrics_id, target) if @cluster_metrics_id
        if @control_id
          Native.control_update_master_processes(@control_id, target)
          live = @workers_mutex.synchronize { @child_pids.compact }
          Native.control_update_master(@control_id, true, false, @respawns, live)
        end
      else
        removed = []
        @workers_mutex.synchronize do
          @processes = target
          (target...cur).each do |idx|
            pid = @child_pids[idx]
            if pid
              @draining_pids[pid] = { raw_slot: nil, done: false }
              removed << [idx, pid]
            end
          end
          @child_pids = @child_pids.slice(0, target) || []
        end
        write_state_file! if @state_file_owned
        if @control_id
          Native.control_update_master_processes(@control_id, target)
          live = @workers_mutex.synchronize { @child_pids.compact }
          Native.control_update_master(@control_id, true, false, @respawns, live)
        end
        removed.each do |idx, pid|
          drain_or_kill_pid(pid, grace_timeout) do
            @workers_mutex.synchronize { @draining_pids[pid]&.[](:done) }
          end
          @workers_mutex.synchronize { @draining_pids.delete(pid) }
          Native.cluster_metrics_bank_slot(@cluster_metrics_id, idx) if @cluster_metrics_id
        end
        Native.cluster_metrics_set_active(@cluster_metrics_id, target) if @cluster_metrics_id
      end
      target
    end

    def perform_nakayoshi_gc!
      3.times { GC.start }
      GC.compact if GC.respond_to?(:compact)
    end

    def close_refork_pipes!
      [@refork_cmd_r, @refork_cmd_w, @refork_evt_r, @refork_evt_w].each do |io|
        io&.close unless io&.closed?
      rescue IOError
        nil
      end
      @refork_cmd_r = nil
      @refork_cmd_w = nil
      @refork_evt_r = nil
      @refork_evt_w = nil
      @refork_evt_buf = +"".b
    end

    def boot_fork_worker_cluster!(fd_for_child, ctrl_id, cm_id)
      require "json"
      @refork_cmd_r, @refork_cmd_w = IO.pipe
      @refork_evt_r, @refork_evt_w = IO.pipe
      @refork_evt_buf = +"".b
      extra_binds = @master_extra_binds

      w0_pid = Process.fork do
        @refork_cmd_w&.close
        @refork_cmd_w = nil
        @refork_evt_r&.close
        @refork_evt_r = nil
        close_scale_wakeup_pipe!
        Native.control_detach_in_child(ctrl_id) if ctrl_id
        @control_id = nil
        @control_port = nil
        @pidfile = nil
        @pidfile_owned = false
        @state_path = nil
        @state_file_owned = false
        @restart_file = nil
        @after_boot = nil
        @before_shutdown = nil
        @after_stopped = nil
        @on_worker_exit = nil
        @before_phased_restart = nil
        @after_phased_restart = nil
        @plugins = []
        @sidecars = []
        @plugin_instances = []
        @plugin_launcher = nil
        @sidecar_supervisor = nil
        run_worker_zero_loop(fd_for_child, cm_id, extra_binds)
      rescue Exception => e # rubocop:disable Lint/RescueException
        warn("[ferrox] worker-0 process error: #{e.class}: #{e.message}")
        exit!(1)
      end

      @refork_cmd_r&.close
      @refork_cmd_r = nil
      @refork_evt_w&.close
      @refork_evt_w = nil

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 30.0
      line_buf = +"".b
      loop do
        rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if rem <= 0
          Process.kill("KILL", w0_pid) rescue nil
          Process.waitpid(w0_pid) rescue nil
          raise "Timed out waiting for ferrox worker-0 cluster boot"
        end
        next unless IO.select([@refork_evt_r], nil, nil, rem)

        chunk = @refork_evt_r.readpartial(4096)
        line_buf << chunk
        if (nl = line_buf.index("\n"))
          first_line = line_buf.byteslice(0, nl)
          rest = line_buf.byteslice((nl + 1)..-1)
          @refork_evt_buf << rest if rest && !rest.empty?
          msg = JSON.parse(first_line)
          pids = msg["pids"].map(&:to_i)
          @processes.times { |i| @child_backoff.record_boot(i) }
          return pids
        end
      rescue EOFError
        Process.waitpid(w0_pid) rescue nil
        raise "ferrox worker-0 failed during startup"
      end
    end

    def request_worker_zero_refork!
      return if @stopping || @refork_cmd_w.nil?

      already = @refork_mutex.synchronize do
        if @refork_in_progress
          true
        else
          @refork_in_progress = true
          false
        end
      end
      return if already

      @refork_cmd_w.write("REFORK\n")
      @refork_cmd_w.flush
    rescue IOError, Errno::EPIPE => e
      @refork_mutex.synchronize { @refork_in_progress = false }
      warn("[ferrox] refork request failed: #{e.class}: #{e.message}")
    end

    def process_refork_events!
      return unless @refork_evt_r && !@refork_evt_r.closed?

      require "json"
      loop do
        chunk = @refork_evt_r.read_nonblock(4096)
        @refork_evt_buf << chunk
      end
    rescue IO::WaitReadable, EOFError, IOError
      nil
    ensure
      while @refork_evt_buf && (nl = @refork_evt_buf.index("\n"))
        line = @refork_evt_buf.byteslice(0, nl)
        rest = @refork_evt_buf.byteslice((nl + 1)..-1)
        @refork_evt_buf = rest ? +rest : +"".b
        msg = (JSON.parse(line) rescue nil)
        next unless msg.is_a?(Hash)

        pids = Array(msg["pids"]).map(&:to_i)
        case msg["event"]
        when "reforked"
          @workers_mutex.synchronize do
            @child_pids = pids
            pids.each_index { |i| @child_backoff.record_boot(i) }
          end
          @refork_mutex.synchronize do
            @reforks += 1
            @refork_in_progress = false
            @refork_cv.broadcast
          end
          Native.control_record_refork(@control_id) if @control_id
          if @control_id
            Native.control_update_master(@control_id, true, false, @respawns, pids.compact)
          end
          write_state_file! if @state_file_owned
        when "pids"
          @workers_mutex.synchronize do
            @child_pids = pids
            @respawns += 1 if msg["respawned"]
          end
          if @control_id
            Native.control_update_master(@control_id, true, false, @respawns, pids.compact)
          end
        end
      end
    end

    def stop_fork_worker_cluster(pids, force:)
      w0_pid = pids.first
      if force
        pids.each do |pid|
          Process.kill("KILL", pid)
        rescue Errno::ESRCH, Errno::ECHILD
          nil
        end
        if w0_pid
          Process.waitpid(w0_pid) rescue nil
        end
        return
      end

      if w0_pid
        Process.kill("TERM", w0_pid) rescue nil
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @shutdown_timeout + 4.0
        loop do
          reaped = begin
            Process.waitpid(w0_pid, Process::WNOHANG)
          rescue Errno::ECHILD
            w0_pid
          end
          return if reaped
          break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

          sleep 0.02
        end
      end

      pids.each do |pid|
        Process.kill("KILL", pid)
      rescue Errno::ESRCH, Errno::ECHILD
        nil
      end
      if w0_pid
        Process.waitpid(w0_pid) rescue nil
      end
    end

    def emit_worker_zero_event(evt_w, payload)
      require "json"
      evt_w.write("#{JSON.generate(payload)}\n")
      evt_w.flush
    rescue IOError, Errno::EPIPE
      nil
    end

    def stop_worker_zero_runtime!
      sid = @server_id
      return unless sid

      @refork_pausing = true
      @server_id = nil
      exit_ch = @exit_channel
      @exit_channel = nil
      sup_thread = @worker_supervisor_thread
      @worker_supervisor_thread = nil
      hb_thread = @child_heartbeat_thread
      @child_heartbeat_thread = nil

      Native.mark_draining(sid)
      if @scale_wakeup_w && !@scale_wakeup_w.closed?
        @scale_wakeup_w.write_nonblock("H") rescue nil
      end
      hb_thread&.join
      if @scale_wakeup_r && !@scale_wakeup_r.closed?
        loop { @scale_wakeup_r.read_nonblock(64) } rescue nil
      end

      if exit_ch
        begin
          if exit_ch.is_a?(Ractor::Port)
            exit_ch.send(:stop)
          else
            exit_ch.push(:stop)
          end
        rescue StandardError
          nil
        end
        exit_ch.close rescue nil
      end
      sup_thread&.join

      Native.server_stop(sid)
      ractor_list, thread_list = @workers_mutex.synchronize do
        r = @ractors.compact
        @ractors.clear
        t = @threads.compact
        @threads.clear
        [r, t]
      end
      ractor_list.each(&:join)
      thread_list.each(&:join)
      @draining_server_id = nil
      @refork_pausing = false
    end

    def start_worker_zero_runtime(fd_for_child, cm_id, extra_binds)
      start_single_process(
        listener_fd: fd_for_child,
        shared_listener: true,
        extra_binds: extra_binds,
        cluster_metrics_id: cm_id,
        child_index: 0
      )
      Native.server_heartbeat(@server_id)
      start_child_heartbeat_thread
    end

    def perform_worker_zero_refork!(sibling_pids, fd_for_child, cm_id, extra_binds, evt_w)
      stop_worker_zero_runtime!
      invoke_main_hook(@before_refork)
      perform_nakayoshi_gc!

      new_siblings = Array.new(sibling_pids.size)
      old_slots = Array.new(sibling_pids.size)

      (1...@processes).each do |idx|
        sidx = idx - 1
        shadow_slot = cm_id ? Native.cluster_metrics_shadow_slot(cm_id, idx) : nil
        new_siblings[sidx] = fork_child_process(
          idx,
          fd_for_child,
          nil,
          cm_id,
          extra_binds: extra_binds,
          metrics_slot: shadow_slot,
          after_refork_hook: true
        )
        old_slots[sidx] = cm_id ? Native.cluster_metrics_promote_shadow(cm_id, idx) : nil
      end

      old_siblings = sibling_pids.dup
      sibling_pids.replace(new_siblings)

      Native.cluster_metrics_bank_slot(cm_id, 0) if cm_id
      start_worker_zero_runtime(fd_for_child, cm_id, extra_binds)
      invoke_main_hook(@after_refork, 0)

      emit_worker_zero_event(evt_w, { event: "reforked", pids: [Process.pid, *sibling_pids] })

      old_siblings.each_with_index do |old_pid, sidx|
        next unless old_pid

        drain_or_kill_pid(old_pid, @shutdown_timeout + 2.0)
        old_raw = old_slots[sidx]
        Native.cluster_metrics_bank_raw_slot(cm_id, old_raw) if cm_id && !old_raw.nil?
      end
    end

    def run_worker_zero_loop(fd_for_child, cm_id, extra_binds)
      cmd_r = @refork_cmd_r
      evt_w = @refork_evt_w
      Dir.chdir(File.realpath(@directory)) if @directory && !@directory.empty?
      load_deferred_app! if @app.nil?
      invoke_main_hook(@after_fork, 0)
      perform_nakayoshi_gc! if @nakayoshi_fork

      @w0_stop_requested = false
      @w0_halt_requested = false
      %w[INT TERM].each do |sig|
        Signal.trap(sig) { @w0_stop_requested = true }
      end
      Signal.trap("QUIT") { @w0_halt_requested = true } if Signal.list.key?("QUIT")
      if Signal.list.key?("USR1")
        Signal.trap("USR1") { Thread.new { $stderr.puts(format_stats_line) } }
      end
      %w[USR2 URG TTIN TTOU].each do |sig|
        Signal.trap(sig, "IGNORE") if Signal.list.key?(sig)
      end

      init_scale_wakeup_pipe!
      sibling_pids = (1...@processes).map do |idx|
        fork_child_process(idx, fd_for_child, nil, cm_id, extra_binds: extra_binds)
      end

      start_worker_zero_runtime(fd_for_child, cm_id, extra_binds)
      emit_worker_zero_event(evt_w, { event: "ready", pids: [Process.pid, *sibling_pids] })

      auto_reforked = false
      cmd_buf = +"".b

      until @w0_stop_requested || @w0_halt_requested
        IO.select([cmd_r], nil, nil, 0.05) rescue nil
        break if @w0_stop_requested || @w0_halt_requested

        refork_now = false
        begin
          loop do
            chunk = cmd_r.read_nonblock(1024)
            cmd_buf << chunk
          end
        rescue IO::WaitReadable
          nil
        rescue EOFError, IOError
          @w0_stop_requested = true
          break
        end

        while (nl = cmd_buf.index("\n"))
          line = cmd_buf.byteslice(0, nl).strip
          rest = cmd_buf.byteslice((nl + 1)..-1)
          cmd_buf = rest ? +rest : +"".b
          refork_now = true if line == "REFORK"
        end

        if refork_now
          perform_worker_zero_refork!(sibling_pids, fd_for_child, cm_id, extra_binds, evt_w)
          next
        end

        if @fork_worker_requests.positive? && !auto_reforked && @server_id
          served = Native.server_stats(@server_id)[:requests_total]
          if served >= @fork_worker_requests
            auto_reforked = true
            perform_worker_zero_refork!(sibling_pids, fd_for_child, cm_id, extra_binds, evt_w)
            next
          end
        end

        respawned_any = false
        loop do
          exited_pid, = begin
            Process.waitpid2(-1, Process::WNOHANG)
          rescue Errno::ECHILD, Errno::EINTR
            nil
          end
          break unless exited_pid

          sidx = sibling_pids.index(exited_pid)
          next unless sidx && !@w0_stop_requested && !@w0_halt_requested

          idx = sidx + 1
          stop_worker_zero_runtime!
          Native.cluster_metrics_bank_slot(cm_id, idx) if cm_id
          sibling_pids[sidx] = fork_child_process(idx, fd_for_child, nil, cm_id, extra_binds: extra_binds)
          Native.cluster_metrics_bank_slot(cm_id, 0) if cm_id
          start_worker_zero_runtime(fd_for_child, cm_id, extra_binds)
          respawned_any = true
        end
        if respawned_any
          emit_worker_zero_event(evt_w, { event: "pids", pids: [Process.pid, *sibling_pids], respawned: true })
        end
      end

      force = @w0_halt_requested
      stop_direct_children(sibling_pids.compact, force: force) unless sibling_pids.empty?
      Native.server_set_immediate_halt(@server_id) if force && @server_id
      stop_worker_zero_runtime!
      Native.close_fd(fd_for_child) if fd_for_child
      extra_binds&.each { |eb| Native.close_fd(eb[:listener_fd]) if eb[:listener_fd] }
      close_scale_wakeup_pipe!
      close_refork_pipes!
      exit!(0)
    end

    def ensure_pidfile_available!
      return unless @pidfile && !@pidfile.empty?

      old_hot_pid = ENV["FERROX_HOT_RESTART_OLD_PID"].to_i
      if File.exist?(@pidfile)
        existing_pid = File.read(@pidfile).strip.to_i
        if existing_pid > 0 && existing_pid != old_hot_pid && process_alive?(existing_pid)
          raise Errno::EEXIST, "Pidfile #{@pidfile} already held by live process #{existing_pid}"
        end
      end
    end

    def write_pidfile!
      return unless @pidfile && !@pidfile.empty?

      require "fileutils"
      dir = File.dirname(@pidfile)
      FileUtils.mkdir_p(dir) unless dir == "." || File.directory?(dir)
      File.write(@pidfile, "#{Process.pid}\n")
      @pidfile_owned = true
    end

    def remove_pidfile!
      return unless @pidfile_owned && @pidfile && !@pidfile.empty?

      @pidfile_owned = false
      if File.exist?(@pidfile) && File.read(@pidfile).strip.to_i == Process.pid
        File.delete(@pidfile)
      end
    rescue SystemCallError
      nil
    end

    def effective_control_bind
      return nil unless @control_bind && !@control_bind.empty?

      trimmed = @control_bind.strip
      if trimmed.start_with?("unix://")
        raw = trimmed.delete_prefix("unix://")
        return "unix://#{File.expand_path(raw)}"
      end

      host_part = trimmed.delete_prefix("tcp://")
      if @control_port && @control_port > 0 && host_part.match?(/:\d+\z/)
        host_only = host_part.sub(/:\d+\z/, "")
        return "tcp://#{host_only}:#{@control_port}"
      end
      "tcp://#{host_part}"
    end

    def effective_binds_list
      binds = []
      if @unix && !@unix.empty?
        binds << "unix://#{File.expand_path(@unix)}"
      elsif @port && @port > 0
        scheme = @tls_cert ? "ssl" : "tcp"
        binds << "#{scheme}://#{@host}:#{@port}"
      end
      @extra_binds&.each_with_index do |eb, idx|
        if eb[:unix] && !eb[:unix].empty?
          binds << "unix://#{File.expand_path(eb[:unix])}"
        else
          p = (@ports && @ports[idx + 1]) || eb[:port]
          if p && p > 0
            eb_tls = eb.key?(:tls) ? eb[:tls] : (!eb[:tls_cert].nil? || !@tls_cert.nil?)
            scheme = eb_tls ? "ssl" : "tcp"
            binds << "#{scheme}://#{eb[:host] || @host}:#{p}"
          end
        end
      end
      binds
    end

    def write_state_file!
      return unless @state_path && !@state_path.empty?

      require "json"
      require "fileutils"
      require "time"

      dir = File.dirname(@state_path)
      FileUtils.mkdir_p(dir) unless dir == "." || File.directory?(dir)

      payload = {
        pid: Process.pid,
        version: Ferrox::VERSION,
        mode: @mode.to_s,
        processes: @processes,
        workers: @workers,
        port: @port,
        unix: @unix,
        binds: effective_binds_list,
        control_bind: effective_control_bind,
        control_token: @control_token,
        pidfile: @pidfile,
        config_file: @config_file,
        directory: @directory,
        started_at: Time.now.utc.iso8601
      }

      tmp_path = "#{@state_path}.tmp.#{Process.pid}.#{Thread.current.object_id}"
      File.open(tmp_path, File::WRONLY | File::CREAT | File::TRUNC, 0o600) do |f|
        f.write("#{JSON.pretty_generate(payload)}\n")
      end
      File.chmod(0o600, tmp_path)
      File.rename(tmp_path, @state_path)
      @state_file_owned = true
    end

    def remove_state_file!
      return unless @state_file_owned && @state_path && !@state_path.empty?

      @state_file_owned = false
      return unless File.exist?(@state_path)

      require "json"
      data = JSON.parse(File.read(@state_path))
      File.delete(@state_path) if data.is_a?(Hash) && data["pid"] == Process.pid
    rescue JSON::ParserError, SystemCallError
      nil
    end

    def process_alive?(pid)
      Process.kill(0, pid)
      true
    rescue Errno::ESRCH
      false
    rescue Errno::EPERM
      true
    end

    class CrashBackoff
      RAPID_WINDOW = 1.0
      BASE_DELAY = 0.1
      MAX_DELAY = 5.0

      def initialize
        @slots = {}
      end

      def record_boot(slot_id)
        entry = (@slots[slot_id] ||= { booted_at: nil, count: 0 })
        entry[:booted_at] = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def next_delay(slot_id)
        entry = (@slots[slot_id] ||= { booted_at: nil, count: 0 })
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if entry[:booted_at] && (now - entry[:booted_at]) < RAPID_WINDOW
          delay = [BASE_DELAY * (2**entry[:count]), MAX_DELAY].min
          entry[:count] += 1
          delay
        else
          entry[:count] = 0
          0.0
        end
      end
    end

    class RequestLogger
      def initialize(app)
        @app = app
      end

      def call(env)
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        res = @app.call(env)
        ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0).round(2)
        $stderr.puts("[ferrox] #{env['REQUEST_METHOD']} #{env['PATH_INFO']} -> #{res[0]} (#{ms}ms)")
        res
      end
    end

    class PluginConfigProxy
      attr_reader :opts

      def initialize(opts)
        @opts = opts
      end

      def tmp_restart(path = "tmp/restart.txt")
        @opts[:restart_file] ||= path.to_s
      end

      def restart_file(val = UNSET)
        return @opts[:restart_file] if val.equal?(UNSET)

        @opts[:restart_file] ||= val&.to_s
      end

      def method_missing(_name, *_args) = nil
      def respond_to_missing?(_name, _include_private = false) = false
    end

    def normalize_plugins(raw_plugins)
      Array(raw_plugins).map do |entry|
        case entry
        when Symbol, String
          sym = entry.to_s.strip.downcase.to_sym
          Ferrox::Plugin.find(sym)
          { name: sym, options: {} }
        when Hash
          sym_h = entry.transform_keys(&:to_sym)
          name = sym_h[:name]
          raise ArgumentError, "plugin entry requires :name" if name.nil? || name.to_s.strip.empty?

          sym = name.to_s.strip.downcase.to_sym
          Ferrox::Plugin.find(sym)
          {
            name: sym,
            options: (sym_h[:options] || sym_h.except(:name, :configured)),
            configured: !!sym_h[:configured]
          }
        else
          raise ArgumentError, "invalid plugin specification: #{entry.inspect}"
        end
      end
    end

    def apply_plugin_config_defaults!
      proxy_opts = { restart_file: @restart_file }
      proxy = PluginConfigProxy.new(proxy_opts)
      @plugins.each do |spec|
        next if spec[:configured]

        klass = Ferrox::Plugin.find(spec[:name])
        klass.new(name: spec[:name], options: spec[:options]).config(proxy)
      end
      if @restart_file.nil? && proxy_opts[:restart_file] && !proxy_opts[:restart_file].empty?
        @restart_file = proxy_opts[:restart_file]
      end
    end

    def normalize_sidecars(raw_sidecars)
      Array(raw_sidecars).map do |entry|
        raise ArgumentError, "sidecar specification must be a Hash" unless entry.is_a?(Hash)

        sym_h = entry.transform_keys(&:to_sym)
        name = sym_h[:name]
        raise ArgumentError, "sidecar specification requires :name" if name.nil? || name.to_s.strip.empty?

        cmd = sym_h[:command]
        blk = sym_h[:block]
        if (cmd.nil? || (cmd.respond_to?(:empty?) && cmd.empty?)) && !blk.respond_to?(:call)
          raise ArgumentError, "sidecar #{name.inspect} requires either :command or :block"
        end
        sym_h.merge(name: name.to_sym)
      end
    end

    def cleanup_fds_for_sidecar!
      Native.control_detach_in_child(@control_id) if @control_id
      Native.close_fd(@master_listener_fd) if @master_listener_fd
      @master_extra_binds&.each { |eb| Native.close_fd(eb[:listener_fd]) if eb[:listener_fd] }
      close_scale_wakeup_pipe!
      close_refork_pipes!
    rescue StandardError
      nil
    end

    def start_plugins_and_sidecars!
      return if @plugins.empty? && @sidecars.empty?

      @sidecar_supervisor = Ferrox::SidecarSupervisor.new(
        external_reaper: @multiprocess,
        child_cleanup: method(:cleanup_fds_for_sidecar!)
      )
      @plugin_launcher = Ferrox::Plugin::Launcher.new(self, @sidecar_supervisor)
      @plugin_instances = []

      @sidecars.each { |spec| @sidecar_supervisor.add_and_start(spec) }

      @plugins.each do |spec|
        klass = Ferrox::Plugin.find(spec[:name])
        inst = klass.new(name: spec[:name], options: spec[:options])
        inst.attach_launcher(@plugin_launcher)
        @plugin_instances << inst
        inst.start(@plugin_launcher)
      end

      @plugin_launcher.fire_booted!
    end

    def stop_plugins_and_sidecars!(force: false)
      launcher = @plugin_launcher
      instances = @plugin_instances
      supervisor = @sidecar_supervisor
      @plugin_launcher = nil
      @plugin_instances = []
      @sidecar_supervisor = nil

      launcher&.fire_before_shutdown!
      instances&.each do |inst|
        inst.stop
      rescue StandardError => e
        warn("[ferrox] plugin #{inst.name} stop error: #{e.class}: #{e.message}")
      end
      launcher&.stop_background_threads!(force: force)
      supervisor&.stop_all(force: force)
      launcher
    end

    def normalize_binds(raw_binds)
      Array(raw_binds).map do |entry|
        case entry
        when String
          Ferrox::Configuration.parse_bind_spec(entry)
        when Hash
          sym = entry.transform_keys(&:to_sym)
          item = if sym[:unix] && !sym[:unix].to_s.empty?
            { unix: sym[:unix].to_s }
          else
            h = { host: (sym[:host] || DEFAULTS[:host]).to_s }
            h[:port] = Integer(sym[:port]) if sym.key?(:port) && !sym[:port].nil?
            h
          end
          if sym.key?(:proxy_protocol)
            item[:proxy_protocol] = Ferrox::Configuration.validate_proxy_protocol(sym[:proxy_protocol])
          end
          if sym.key?(:tls)
            item[:tls] = !!sym[:tls]
          end
          item[:http3] = !!sym[:http3] if sym.key?(:http3)
          b_cert = sym[:tls_cert]&.to_s
          b_key = sym[:tls_key]&.to_s
          b_ca = sym[:tls_ca] && !sym[:tls_ca].to_s.empty? ? sym[:tls_ca].to_s : nil
          b_vc = sym.key?(:tls_verify_client) ? Ferrox::Configuration.validate_tls_verify_client(sym[:tls_verify_client]) : nil
          b_sni = sym.key?(:tls_sni) ? Ferrox::Configuration.validate_tls_sni(sym[:tls_sni]) : nil
          if (b_cert && !b_cert.empty?) ^ (b_key && !b_key.empty?)
            raise ArgumentError, "both tls_cert and tls_key must be provided together on bind entry"
          end
          if b_cert && !b_cert.empty?
            item[:tls] = true unless item.key?(:tls)
            item[:tls_cert] = b_cert
            item[:tls_key] = b_key
            item[:tls_ca] = b_ca if b_ca
            item[:tls_verify_client] = b_vc unless b_vc.nil?
            item[:tls_sni] = b_sni if b_sni
          elsif b_ca || b_vc || b_sni
            raise ArgumentError, "tls_ca, tls_verify_client, and tls_sni require tls_cert and tls_key on bind entry"
          end
          item
        else
          raise ArgumentError, "invalid bind specification: #{entry.inspect}"
        end
      end
    end

    def normalize_cors_rules(cors)
      Array(cors).map do |rule|
        methods = rule[:methods] || :any
        headers = rule[:headers] || :any
        {
          "origins" => Array(rule.fetch(:origins)).map(&:to_s),
          "paths" => Array(rule.fetch(:paths, ["/*"])).map(&:to_s),
          "methods" => methods == :any ? nil : Array(methods).map(&:to_s),
          "headers_any" => headers == :any,
          "headers_list" => headers == :any ? [] : Array(headers).map(&:to_s),
          "expose" => rule[:expose] ? Array(rule[:expose]).map(&:to_s) : [],
          "max_age" => rule[:max_age],
          "credentials" => !!rule[:credentials],
          "allow_private_network" => !!rule[:allow_private_network],
          "vary" => rule[:vary] ? Array(rule[:vary]).map(&:to_s) : [],
          "preflight_status" => rule[:preflight_status]
        }
      end
    end
  end
end
