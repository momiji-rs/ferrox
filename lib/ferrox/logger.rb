# frozen_string_literal: true

require "logger"

module Ferrox
  # Ractor-shareable drop-in replacement for Ruby's `::Logger` backed by a
  # lock-free-enqueue, batching Rust flusher thread.
  class Logger < ::Logger
    # Ractor-shareable asynchronous log device backed by Rust (`Ferrox::Native`).
    class Device
      DEFAULT_MAX_QUEUE_BYTES = 4 * 1024 * 1024

      attr_reader :target

      def initialize(target = $stdout, max_queue_bytes: DEFAULT_MAX_QUEUE_BYTES)
        @target = normalize_target(target)
        @max_queue_bytes = Integer(max_queue_bytes)
        raise ArgumentError, "max_queue_bytes must be non-negative" if @max_queue_bytes.negative?

        @id = Native.logger_create(@target, @max_queue_bytes)
        freeze
      end

      def write(msg)
        str = msg.is_a?(String) ? msg : msg.to_s
        return 0 if str.empty?

        Native.logger_write(@id, str)
        str.bytesize
      end

      def <<(msg)
        write(msg)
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
        Native.logger_flush(@id)
        self
      end

      def reopen(_logdev = nil, **)
        Native.logger_reopen(@id)
        self
      end

      def stats
        Native.logger_stats(@id)
      end

      def close
        Native.logger_close(@id)
        nil
      end

      def closed?
        stats[:closed]
      end

      private

      def normalize_target(target)
        case target
        when $stdout, :stdout, "stdout"
          "stdout"
        when $stderr, :stderr, "stderr"
          "stderr"
        when String
          raise ArgumentError, "logger path cannot be empty" if target.empty?

          target
        else
          if target.respond_to?(:to_path)
            path = target.to_path.to_s
            raise ArgumentError, "logger path cannot be empty" if path.empty?

            path
          else
            raise ArgumentError,
                  "Ferrox::Logger only supports $stdout, $stderr, or a file path (got #{target.class})"
          end
        end
      end
    end

    attr_reader :logdev
    alias device logdev

    def initialize(
      logdev = $stdout,
      level: DEBUG,
      progname: nil,
      formatter: nil,
      datetime_format: nil,
      max_queue_bytes: Device::DEFAULT_MAX_QUEUE_BYTES,
      shareable: false
    )
      self.level = level
      self.progname = progname
      @default_formatter = Formatter.new
      self.datetime_format = datetime_format
      self.formatter = formatter
      @level_override = {}
      @logdev = logdev.is_a?(Device) ? logdev : Device.new(logdev, max_queue_bytes: max_queue_bytes)
      Ractor.make_shareable(self) if shareable
    end

    def flush
      @logdev&.flush
      self
    end

    def reopen(_logdev = nil, **)
      @logdev&.reopen
      self
    end

    def stats
      @logdev ? @logdev.stats : {}
    end

    def close
      @logdev&.close
      nil
    end

    def closed?
      @logdev ? @logdev.closed? : true
    end
  end
end
