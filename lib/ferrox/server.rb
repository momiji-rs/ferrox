# frozen_string_literal: true

require "stringio"

module Ferrox
  class EmptyInput
    def gets = nil

    def read(length = nil, outbuf = nil)
      if outbuf
        outbuf.clear
        outbuf.force_encoding(Encoding::BINARY)
        length ? nil : outbuf
      else
        length ? nil : (+"").b
      end
    end

    def each = nil
    def rewind = 0
    def size = 0
    def eof? = true
    def binmode = self
    def set_encoding(*) = self
    def close = nil

    INSTANCE = Ractor.make_shareable(new.freeze)
  end

  class ErrorsStream
    def puts(*args) = $stderr.puts(*args)
    def write(str) = $stderr.write(str)
    def flush = $stderr.flush
    def close = nil

    INSTANCE = Ractor.make_shareable(new.freeze)
  end

  class Server
    ERROR_HEADERS = Ractor.make_shareable({ "content-type" => "text/plain" }.freeze)
    ERROR_BODY = Ractor.make_shareable(["Internal Server Error\n".freeze].freeze)
    EMPTY_STRING = "".freeze

    attr_reader :host, :port, :workers, :mode

    def initialize(app, host: "127.0.0.1", port: 9292, workers: 8, mode: :ractor, fiber_scheduler: true, cors: [])
      @app = Ractor.make_shareable(app) if mode == :ractor
      @app ||= app
      @host = host.to_s
      @port = Integer(port)
      @workers = Integer(workers)
      @mode = mode
      @fiber_scheduler = !!fiber_scheduler
      @cors_rules = normalize_cors_rules(cors)
      @server_id = nil
      @ractors = []
      @threads = []
    end

    def start
      @server_id, @port = Native.server_start(@host, @port, @workers, @cors_rules)
      Native.init_env_cache(
        @host,
        @port.to_s,
        EmptyInput::INSTANCE,
        ErrorsStream::INSTANCE,
        StringIO
      )

      if @mode == :ractor
        @workers.times do |wid|
          @ractors << Ractor.new(@server_id, wid, @app, @fiber_scheduler) do |sid, worker_id, app, use_sched|
            Ferrox::Server.run_worker_loop(sid, worker_id, app, use_sched, false)
          end
        end
        sleep 0.001 until Native.workers_ready?(@server_id)
      else
        @workers.times do |wid|
          @threads << Thread.new(@server_id, wid, @app, @fiber_scheduler) do |sid, worker_id, app, use_sched|
            Ferrox::Server.run_worker_loop(sid, worker_id, app, use_sched, true)
          end
        end
        sleep 0.001 until Native.workers_ready?(@server_id)
      end

      self
    end

    def stop
      return unless @server_id

      sid = @server_id
      @server_id = nil
      Native.server_stop(sid)
      @ractors.each(&:join)
      @ractors.clear
      @threads.each(&:join)
      @threads.clear
    end

    def run
      start
      trap_signals
      wait
    end

    def wait
      @ractors.each(&:join)
      @threads.each(&:join)
    end

    def self.prepare_response_body(status, body, is_head)
      if is_head || status == 204 || status == 304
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

    def self.dispatch_request(worker, cid, env, app)
      status, headers, body = app.call(env)
      payload = prepare_response_body(status, body, env["REQUEST_METHOD"] == "HEAD")
      worker.respond(cid, status, headers, payload)
    rescue StandardError
      worker.respond(cid, 500, ERROR_HEADERS, ERROR_BODY)
    end

    def self.run_worker_loop(server_id, worker_id, app, use_scheduler = true, threaded = false)
      worker = Native::Worker.new(server_id, worker_id, threaded)
      out_slot = [nil, nil]

      unless use_scheduler
        res = worker.take_one_us(50_000, out_slot)
        loop do
          break if res == -1

          if res == 1
            cid = out_slot[0]
            env = out_slot[1]
            out_slot[1] = nil
            begin
              status, headers, body = app.call(env)
              payload = prepare_response_body(status, body, env["REQUEST_METHOD"] == "HEAD")
              res = worker.respond_and_take_one(cid, status, headers, payload, 50_000, out_slot)
            rescue StandardError
              res = worker.respond_and_take_one(cid, 500, ERROR_HEADERS, ERROR_BODY, 50_000, out_slot)
            end
          else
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

        res = worker.take_one_us(timeout_us, out_slot)

        if res == 1
          cur_id = out_slot[0]
          cur_env = out_slot[1]
          out_slot[1] = nil
          fiber = idle_fibers.pop || Fiber.new(blocking: false) do
            loop do
              cid = cur_id
              env = cur_env
              cur_id = nil
              cur_env = nil
              dispatch_request(worker, cid, env, app)
              idle_fibers << Fiber.current
              Fiber.yield
            end
          end
          fiber.resume
        end

        scheduler.resume_due_work! if scheduler.has_pending?
        break if res == -1 && !scheduler.has_pending?
      end
    ensure
      Fiber.set_scheduler(nil) if use_scheduler
    end

    private

    def trap_signals
      %w[INT TERM].each do |sig|
        Signal.trap(sig) do
          Thread.new { stop }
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
