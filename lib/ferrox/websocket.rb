# frozen_string_literal: true

module Ferrox
  # Native Rust RFC 6455 WebSocket implementation supporting `rack.upgrade`
  # and cooperative per-Ractor Fiber scheduling.
  module WebSocket
    DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024

    # Represents an upgraded RFC 6455 WebSocket connection.
    class Connection
      def initialize(io, max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES)
        @io = io
        @native_ws = Native::WebSocket.new(max_message_bytes)
        @write_mutex = Mutex.new
        @closed = false
        @close_sent = false
      end

      def open?
        !@closed
      end

      def closed?
        @closed
      end

      def write(data)
        str = data.is_a?(String) ? data : data.to_s
        if str.encoding == Encoding::BINARY
          write_binary(str)
        else
          write_text(str)
        end
      end
      alias << write

      def write_text(str)
        s = str.is_a?(String) ? str : str.to_s
        s = s.encode(Encoding::UTF_8) unless s.encoding == Encoding::UTF_8
        send_frame(Native::WebSocket.encode_text(s))
      end

      def write_binary(bytes)
        s = bytes.is_a?(String) ? bytes : bytes.to_s
        send_frame(Native::WebSocket.encode_binary(s))
      end

      def ping(data = "")
        s = data.is_a?(String) ? data : data.to_s
        send_frame(Native::WebSocket.encode_ping(s))
      end

      def pong(data = "")
        s = data.is_a?(String) ? data : data.to_s
        send_frame(Native::WebSocket.encode_pong(s))
      end

      def close(code = 1000, reason = "")
        frame = nil
        @write_mutex.synchronize do
          return false if @close_sent

          @close_sent = true
          @closed = true
          frame = Native::WebSocket.encode_close(Integer(code), reason.to_s)
          write_all_nonblock(frame)
        end
        true
      rescue SystemCallError, IOError
        @closed = true
        false
      end

      def run_loop(handler, worker, leftover: "")
        handler.on_open(self) if handler.respond_to?(:on_open)

        if leftover && !leftover.empty?
          events = @native_ws.feed(leftover)
          dispatch_events(events, handler)
        end

        until @closed
          if worker&.shutdown?
            handler.on_shutdown(self) if handler.respond_to?(:on_shutdown)
            close(1001, "Going Away")
            break
          end

          chunk = @io.read_nonblock(16_384, exception: false)
          case chunk
          when :wait_readable
            @io.wait_readable(0.05)
          when nil
            unless @closed
              @closed = true
              handler.on_close(self, 1006, "") if handler.respond_to?(:on_close)
            end
            break
          else
            events = @native_ws.feed(chunk)
            dispatch_events(events, handler)
          end
        end
      rescue SystemCallError, IOError
        unless @closed
          @closed = true
          handler.on_close(self, 1006, "") if handler.respond_to?(:on_close)
        end
      ensure
        @closed = true
        @io.close unless @io.closed?
      end

      private

      def send_frame(frame)
        @write_mutex.synchronize do
          return false if @closed

          write_all_nonblock(frame)
        end
        true
      rescue SystemCallError, IOError
        @closed = true
        false
      end

      def write_all_nonblock(bytes)
        written = 0
        total = bytes.bytesize
        while written < total
          res = @io.write_nonblock(bytes.byteslice(written, total - written), exception: false)
          if res == :wait_writable
            @io.wait_writable(5.0)
          else
            written += res
          end
        end
      end

      def dispatch_events(events, handler)
        events.each do |ev|
          kind = ev[0]
          case kind
          when :text, :binary
            handler.on_message(self, ev[1]) if handler.respond_to?(:on_message)
          when :ping
            if handler.respond_to?(:on_ping)
              handler.on_ping(self, ev[1])
            else
              pong(ev[1])
            end
          when :pong
            handler.on_pong(self, ev[1]) if handler.respond_to?(:on_pong)
          when :close
            code = ev[1]
            reason = ev[2] || ""
            close(code, reason) unless @close_sent
            @closed = true
            handler.on_close(self, code, reason) if handler.respond_to?(:on_close)
            break
          when :error
            code = ev[1]
            reason = ev[2] || ""
            close(code, reason) unless @close_sent
            @closed = true
            handler.on_close(self, code, reason) if handler.respond_to?(:on_close)
            break
          end
        end
      end
    end

    def self.handle_upgrade(
      worker,
      cid,
      env,
      headers,
      handler,
      max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES
    )
      key = env["HTTP_SEC_WEBSOCKET_KEY"]
      version = env["HTTP_SEC_WEBSOCKET_VERSION"]
      if key.nil? || key.empty? || (version && version != "13")
        worker.respond(cid, 400, { "content-type" => "text/plain" }, ["Invalid WebSocket upgrade headers\n"])
        return false
      end

      res = worker.hijack(cid)
      return false unless res

      fd, is_unix, leftover = res
      require "socket" unless defined?(TCPSocket)
      io = is_unix ? UNIXSocket.for_fd(fd) : TCPSocket.for_fd(fd)
      io.binmode
      io.sync = true

      protocol = headers&.[]("sec-websocket-protocol") || headers&.[]("Sec-WebSocket-Protocol")
      if protocol.nil? && handler.respond_to?(:protocol)
        protocol = handler.protocol
      end

      handshake = Native::WebSocket.build_handshake(key, protocol, headers)
      written = 0
      while written < handshake.bytesize
        chunk = io.write_nonblock(handshake.byteslice(written, handshake.bytesize - written), exception: false)
        if chunk == :wait_writable
          io.wait_writable(5.0)
        else
          written += chunk
        end
      end

      conn = Connection.new(io, max_message_bytes: max_message_bytes)
      conn.run_loop(handler, worker, leftover: leftover)
      true
    end
  end
end
