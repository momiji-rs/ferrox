# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "rackup/handler/ferrox"
require "open3"
require "rbconfig"
require "stringio"
require "tmpdir"

class CliAndRackupTest < Minitest::Test
  def test_configuration_dsl_load_file_and_server_precedence
    Dir.mktmpdir do |dir|
      cfg_path = File.join(dir, "ferrox.rb")
      File.write(cfg_path, <<~RUBY)
        bind "tcp://127.0.0.1:9456"
        workers 3
        mode :auto
        fiber_scheduler false
        max_connections 64
        queue_depth 32
        header_timeout 2.5
        keepalive_timeout 12.0
        request_timeout 8.0
        log_requests false
        cors origins: ["https://example.com"], paths: ["/api/*"], methods: %i[get post]
      RUBY

      cfg = Ferrox::Configuration.load_file(cfg_path)
      h = cfg.to_h
      assert_equal "127.0.0.1", h[:host]
      assert_equal 9456, h[:port]
      assert_equal 3, h[:workers]
      assert_equal :auto, h[:mode]
      assert_equal false, h[:fiber_scheduler]
      assert_equal 64, h[:max_connections]
      assert_equal 32, h[:queue_depth]
      assert_in_delta 2.5, h[:header_timeout], 0.001
      assert_in_delta 12.0, h[:keepalive_timeout], 0.001
      assert_in_delta 8.0, h[:request_timeout], 0.001
      assert_equal 1, h[:cors].size

      app = Ractor.shareable_proc { |_env| [200, { "content-type" => "text/plain" }, ["cfg ok"]] }
      server = Ferrox::Server.new(app, config_file: cfg_path, port: 0, workers: 1)
      assert_equal "127.0.0.1", server.host
      assert_equal 1, server.workers
      assert_equal :ractor, server.mode

      server.start
      res = Net::HTTP.start("127.0.0.1", server.port) do |http|
        req = Net::HTTP::Get.new("/api/ping", "Origin" => "https://example.com")
        http.request(req)
      end
      assert_equal "200", res.code
      assert_equal "cfg ok", res.body
      assert_equal "https://example.com", res["access-control-allow-origin"]
      server.stop
    end
  end

  def test_configuration_bind_and_validation_errors
    cfg = Ferrox::Configuration.new do
      bind "[::1]:8443"
    end
    assert_equal "::1", cfg.to_h[:host]
    assert_equal 8443, cfg.to_h[:port]

    assert_raises(ArgumentError) { Ferrox::Configuration.validate_mode("invalid") }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_positive_int("workers", 0) }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_port(70_000) }
    assert_raises(ArgumentError) { Ferrox::Configuration.validate_non_negative_float("header_timeout", -1) }
    assert_raises(ArgumentError) { Ferrox::Configuration.parse_bind("http://127.0.0.1:9292") }
    assert_raises(ArgumentError) { Ferrox::Configuration.new { cors(paths: ["/*"]) } }
  end

  def test_cli_parse_flags_and_env_port
    parsed = Ferrox::CLI.parse(
      %w[
        -b tcp://0.0.0.0:9300
        -w 4
        -m auto
        -C /tmp/ferrox.rb
        -P /tmp/ferrox.pid
        --max-connections 512
        --queue-depth 256
        --header-timeout 1.5
        --keepalive-timeout 10
        --request-timeout 20
        --log-requests
        app.ru
      ],
      {}
    )

    assert_equal :run, parsed[:action]
    assert_equal "0.0.0.0", parsed[:host]
    assert_equal 9300, parsed[:port]
    assert_equal 4, parsed[:workers]
    assert_equal :auto, parsed[:mode]
    assert_equal "/tmp/ferrox.rb", parsed[:config_file]
    assert_equal "/tmp/ferrox.pid", parsed[:pidfile]
    assert_equal 512, parsed[:max_connections]
    assert_equal 256, parsed[:queue_depth]
    assert_in_delta 1.5, parsed[:header_timeout], 0.001
    assert_in_delta 10.0, parsed[:keepalive_timeout], 0.001
    assert_in_delta 20.0, parsed[:request_timeout], 0.001
    assert_equal true, parsed[:log_requests]
    assert_equal "app.ru", parsed[:rackup_file]

    from_env = Ferrox::CLI.parse([], { "PORT" => "4567" })
    assert_equal 4567, from_env[:port]
    assert_equal "config.ru", from_env[:rackup_file]

    unix_parsed = Ferrox::CLI.parse(
      %w[-b unix:///tmp/ferrox-test.sock --tls-cert /tmp/cert.pem --tls-key /tmp/key.pem],
      {}
    )
    assert_equal "/tmp/ferrox-test.sock", unix_parsed[:unix]
    assert_equal "/tmp/cert.pem", unix_parsed[:tls_cert]
    assert_equal "/tmp/key.pem", unix_parsed[:tls_key]

    unix_flag = Ferrox::CLI.parse(%w[--unix /tmp/alt.sock], {})
    assert_equal "/tmp/alt.sock", unix_flag[:unix]

    tls_cfg = Ferrox::Configuration.new do
      bind "unix:///tmp/dsl.sock"
      tls cert: "/tmp/dsl-cert.pem", key: "/tmp/dsl-key.pem"
    end
    assert_equal "/tmp/dsl.sock", tls_cfg.to_h[:unix]
    assert_equal "/tmp/dsl-cert.pem", tls_cfg.to_h[:tls_cert]
    assert_equal "/tmp/dsl-key.pem", tls_cfg.to_h[:tls_key]
  end

  def test_cli_run_version_help_and_error_exits
    out = StringIO.new
    err = StringIO.new
    assert_equal 0, Ferrox::CLI.run(["--version"], {}, stdout: out, stderr: err)
    assert_includes out.string, "ferrox #{Ferrox::VERSION}"
    assert_empty err.string

    help_out = StringIO.new
    assert_equal 0, Ferrox::CLI.run(["--help"], {}, stdout: help_out, stderr: err)
    assert_includes help_out.string, "Usage: ferrox"
    assert_includes help_out.string, "--max-connections"

    missing_err = StringIO.new
    assert_equal 1, Ferrox::CLI.run(["/nonexistent_#{Process.pid}.ru"], {}, stdout: StringIO.new, stderr: missing_err)
    assert_includes missing_err.string, "rackup file not found"

    bad_opt_err = StringIO.new
    assert_equal 1, Ferrox::CLI.run(["--unknown-flag"], {}, stdout: StringIO.new, stderr: bad_opt_err)
    assert_includes bad_opt_err.string, "invalid option"

    eq_parsed = Ferrox::CLI.parse(%w[--host=0.0.0.0 -p9400 --no-log-requests -- app.ru], {})
    assert_equal "0.0.0.0", eq_parsed[:host]
    assert_equal 9400, eq_parsed[:port]
    assert_equal false, eq_parsed[:log_requests]
    assert_equal "app.ru", eq_parsed[:rackup_file]

    missing_arg_err = StringIO.new
    assert_equal 1, Ferrox::CLI.run(["--port"], {}, stdout: StringIO.new, stderr: missing_arg_err)
    assert_includes missing_arg_err.string, "missing argument"

    short_missing_err = StringIO.new
    assert_equal 1, Ferrox::CLI.run(["-p"], {}, stdout: StringIO.new, stderr: short_missing_err)
    assert_includes short_missing_err.string, "missing argument"

    extra_err = StringIO.new
    assert_equal 1, Ferrox::CLI.run(%w[a.ru b.ru], {}, stdout: StringIO.new, stderr: extra_err)
    assert_includes extra_err.string, "unexpected extra arguments"

    Dir.mktmpdir do |dir|
      ru = File.join(dir, "config.ru")
      File.write(ru, "run ->(_env) { [200, {}, ['ok']] }\n")
      missing_cfg_err = StringIO.new
      assert_equal 1, Ferrox::CLI.run(["-C", File.join(dir, "missing.rb"), ru], {}, stdout: StringIO.new, stderr: missing_cfg_err)
      assert_includes missing_cfg_err.string, "config file not found"
    end
  end

  def test_cli_load_rackup_fast_path_and_fallback
    Dir.mktmpdir do |dir|
      simple_ru = File.join(dir, "simple.ru")
      File.write(simple_ru, "run Ractor.shareable_proc { |env| [200, {}, [env['PATH_INFO']]] }\n__END__\nignored\n")
      simple_app = Ferrox::CLI.load_rackup(simple_ru)
      assert_equal [200, {}, ["/hi"]], simple_app.call({ "PATH_INFO" => "/hi" })

      middleware_ru = File.join(dir, "middleware.ru")
      File.write(middleware_ru, <<~RUBY)
        class PositionalMiddleware
          def initialize(app, prefix)
            @app = app
            @prefix = prefix
          end

          def call(env)
            status, headers, body = @app.call(env)
            [status, headers, body.map { |s| @prefix + s }]
          end
        end

        class UpperMiddleware
          def initialize(app, suffix: "!")
            @app = app
            @suffix = suffix
          end

          def call(env)
            status, headers, body = @app.call(env)
            [status, headers, body.map { |s| s.upcase + @suffix }]
          end
        end

        warmup { |app| ENV["FERROX_WARMUP_HIT"] = app.call({ "PATH_INFO" => "/warm" }).last.first }
        use PositionalMiddleware, ">"
        use UpperMiddleware, suffix: "?"
        run ->(env) { [200, {}, ["ok:" + env["PATH_INFO"]]] }
      RUBY
      ENV.delete("FERROX_WARMUP_HIT")
      mw_app = Ferrox::CLI.load_rackup(middleware_ru)
      assert_equal ">OK:/WARM?", ENV.delete("FERROX_WARMUP_HIT")
      assert_equal [200, {}, [">OK:/TEST?"]], mw_app.call({ "PATH_INFO" => "/test" })

      no_run_ru = File.join(dir, "empty.ru")
      File.write(no_run_ru, "# missing run\n")
      assert_raises(ArgumentError) { Ferrox::CLI.load_rackup(no_run_ru) }

      map_ru = File.join(dir, "map.ru")
      File.write(map_ru, <<~RUBY)
        map "/ping" do
          run ->(_env) { [200, {}, ["pong"]] }
        end
      RUBY
      mapped_app = Ferrox::CLI.load_rackup(map_ru)
      assert_equal [200, {}, ["pong"]], mapped_app.call({ "PATH_INFO" => "/ping", "SCRIPT_NAME" => "" })
    end
  end

  def test_string_and_empty_input_rack_lint_contract
    empty = Ferrox::EmptyInput::INSTANCE
    assert_equal Encoding::BINARY, empty.external_encoding
    assert_predicate empty, :binmode?
    assert_equal empty, empty.binmode
    assert_equal empty, empty.set_encoding(Encoding::UTF_8)
    assert_equal 0, empty.size
    assert_equal 0, empty.rewind
    assert_predicate empty, :eof?
    assert_nil empty.gets
    assert_nil empty.each
    assert_nil empty.close
    assert_equal (+"").b, empty.read(0)
    ebuf0 = +"x"
    assert_equal ebuf0, empty.read(0, ebuf0)
    assert_equal "", ebuf0
    assert_equal Encoding::BINARY, ebuf0.encoding
    ebuf_nil = +"x"
    assert_equal ebuf_nil, empty.read(nil, ebuf_nil)
    assert_equal "", ebuf_nil
    ebuf4 = +"x"
    assert_nil empty.read(4, ebuf4)
    assert_equal "", ebuf4
    assert_raises(ArgumentError) { empty.read(-1) }

    io = Ferrox::StringInput.new("hello\nworld")
    assert_equal Encoding::BINARY, io.external_encoding
    assert_predicate io, :binmode?
    assert_equal "hello\nworld".b, io.string
    assert_equal 11, io.size
    assert_equal 0, io.pos
    refute_predicate io, :eof?
    assert_equal io, io.binmode
    assert_equal io, io.set_encoding(Encoding::UTF_8)

    assert_equal "hello\n", io.gets
    assert_equal "world", io.gets
    assert_nil io.gets
    assert_predicate io, :eof?

    assert_equal 0, io.rewind
    assert_equal "hel".b, io.read(3)
    out = +""
    assert_equal out, io.read(2, out)
    assert_equal "lo", out
    assert_equal Encoding::BINARY, out.encoding
    assert_equal (+"").b, io.read(0)
    zout = +"dirty"
    assert_equal zout, io.read(0, zout)
    assert_equal "", zout
    assert_equal Encoding::BINARY, zout.encoding
    assert_equal "\nworld".b, io.read
    assert_equal (+"").b, io.read
    assert_nil io.read(4)
    eof_out = +"dirty"
    assert_nil io.read(4, eof_out)
    assert_equal "", eof_out
    assert_equal Encoding::BINARY, eof_out.encoding

    io.rewind
    assert_equal ["hello\n", "world"], io.each.to_a

    assert_raises(ArgumentError) { io.read(-1) }
    refute_predicate io, :closed?
    assert_nil io.close
    assert_predicate io, :closed?
  end

  def test_rackup_handler_ferrox_serves_and_stops
    app = Ractor.shareable_proc { |env| [200, { "content-type" => "text/plain" }, ["rackup:#{env['PATH_INFO']}"]] }
    assert_kind_of Hash, Rackup::Handler::Ferrox.valid_options
    if defined?(Rackup::Handler) && Rackup::Handler.respond_to?(:get)
      assert_equal Rackup::Handler::Ferrox, Rackup::Handler.get("ferrox")
    end

    handler_server = nil
    thread = Thread.new do
      Rackup::Handler::Ferrox.run(app, Host: "127.0.0.1", Port: 0, Workers: 1, Mode: :auto, log_requests: "false") do |srv|
        handler_server = srv
      end
    end

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
    until handler_server&.port&.positive? && handler_server.stats[:ready_workers] >= 1
      raise "Rackup handler failed to start in time" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.01
    end

    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{handler_server.port}/ping"))
    assert_equal "200", res.code
    assert_equal "rackup:/ping", res.body
  ensure
    handler_server&.stop
    thread&.join(3)
  end

  def test_exe_ferrox_subprocess_lifecycle_usr1_and_sigterm
    root_dir = File.expand_path("..", __dir__)
    exe_path = File.join(root_dir, "exe", "ferrox")

    # Reserve an ephemeral port briefly for subprocess bind
    probe = TCPServer.new("127.0.0.1", 0)
    port = probe.addr[1]
    probe.close

    Dir.mktmpdir do |dir|
      ru_path = File.join(dir, "config.ru")
      pid_path = File.join(dir, "ferrox.pid")
      File.write(ru_path, <<~RUBY)
        run ->(_env) { [200, { "content-type" => "text/plain" }, ["cli ok"]] }
      RUBY

      read_err, write_err = IO.pipe
      pid = Process.spawn(
        RbConfig.ruby, "-I#{File.join(root_dir, 'lib')}", exe_path,
        "-o", "127.0.0.1", "-p", port.to_s, "-w", "1", "-m", "auto", "-P", pid_path, ru_path,
        err: write_err, out: File::NULL
      )
      write_err.close

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 8.0
      body = nil
      while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        begin
          res = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/"))
          if res.code == "200" && File.exist?(pid_path)
            body = res.body
            break
          end
        rescue SystemCallError, EOFError
          sleep 0.02
        end
      end
      assert_equal "cli ok", body
      assert_equal pid, File.read(pid_path).strip.to_i

      Process.kill("USR1", pid) if Signal.list.key?("USR1")
      sleep 0.1
      Process.kill("TERM", pid)
      _, status = Process.wait2(pid)
      assert status.success?, "expected clean exit status, got #{status.inspect}"
      refute File.exist?(pid_path), "expected pidfile to be deleted after SIGTERM"

      stderr_output = read_err.read
      read_err.close
      assert_includes stderr_output, "[ferrox]" if Signal.list.key?("USR1")
    end
  end

  def test_cli_and_configuration_control_plane_and_lifecycle_hooks
    opts = Ferrox::CLI.parse(["--control-bind", "127.0.0.1:9293", "--control-token=secret", "config.ru"])
    assert_equal "127.0.0.1:9293", opts[:control_bind]
    assert_equal "secret", opts[:control_token]

    opts_eq = Ferrox::CLI.parse(["--control-bind=unix:///tmp/ferrox-ctl.sock", "--control-token", "tok", "config.ru"])
    assert_equal "unix:///tmp/ferrox-ctl.sock", opts_eq[:control_bind]
    assert_equal "tok", opts_eq[:control_token]

    help_opts = Ferrox::CLI.parse(["--help"])
    assert_includes help_opts[:help_text], "--control-bind"
    assert_includes help_opts[:help_text], "--control-token"

    err_cb = ->(_err, _env) { :reported }
    cfg = Ferrox::Configuration.new do
      control_bind "127.0.0.1:9393"
      control_token "abc"
      on_error err_cb
      after_boot { :booted }
      after_worker_boot { |wid| wid }
      after_request_complete { |env, status| [env, status] }
      before_shutdown { :shutting_down }
      on_worker_exit { |wid, cause| [wid, cause] }
    end

    assert_equal "127.0.0.1:9393", cfg.control_bind
    assert_equal "abc", cfg.control_token
    assert_equal err_cb, cfg.on_error
    assert_equal :booted, cfg.after_boot.call
    assert_equal 3, cfg.after_worker_boot.call(3)
    assert_equal [{}, 200], cfg.after_request_complete.call({}, 200)
    assert_equal :shutting_down, cfg.before_shutdown.call
    assert_equal [1, :exited], cfg.on_worker_exit.call(1, :exited)

    h = cfg.to_h
    assert_equal "127.0.0.1:9393", h[:control_bind]
    assert_equal "abc", h[:control_token]
    assert_equal err_cb, h[:on_error]
    assert_kind_of Proc, h[:after_boot]
    assert_kind_of Proc, h[:after_worker_boot]
    assert_kind_of Proc, h[:after_request_complete]
    assert_kind_of Proc, h[:before_shutdown]
    assert_kind_of Proc, h[:on_worker_exit]
  end

  def test_configuration_multi_hook_chaining_and_lowlevel_error_handler
    ll_cb = ->(err, _env, _status) { [500, {}, [err.message]] }
    cfg = Ferrox::Configuration.new do
      lowlevel_error_handler ll_cb
      before_fork { :bf1 }
      before_fork { :bf2 }
      after_worker_boot { :wb1 }
      after_worker_boot { :wb2 }
      before_worker_shutdown { :ws1 }
      before_worker_shutdown { :ws2 }
      after_stopped { :as1 }
      after_stopped { :as2 }
      on_error { :e1 }
      on_error { :e2 }
    end

    assert_equal ll_cb, cfg.lowlevel_error_handler
    assert_equal %i[bf1 bf2], cfg.before_fork.map(&:call)
    assert_equal %i[wb1 wb2], cfg.after_worker_boot.map(&:call)
    assert_equal %i[ws1 ws2], cfg.before_worker_shutdown.map(&:call)
    assert_equal %i[as1 as2], cfg.after_stopped.map(&:call)
    assert_equal %i[e1 e2], cfg.on_error.map(&:call)

    h = cfg.to_h
    assert_equal ll_cb, h[:lowlevel_error_handler]
    assert_equal 2, h[:before_fork].size
    assert_equal 2, h[:before_worker_shutdown].size
    assert_equal 2, h[:after_stopped].size

    # Mutating duped array returned by to_h must not mutate config state
    h[:on_error] << -> { :extra }
    assert_equal 2, cfg.on_error.size
  end

  def test_state_path_cli_dsl_rackup_and_ctl_delegation
    opts = Ferrox::CLI.parse(["-S", "tmp/pids/custom.state", "config.ru"])
    assert_equal "tmp/pids/custom.state", opts[:state_path]

    opts_long = Ferrox::CLI.parse(["--state=tmp/pids/long.state", "config.ru"])
    assert_equal "tmp/pids/long.state", opts_long[:state_path]

    help_opts = Ferrox::CLI.parse(["--help"])
    assert_includes help_opts[:help_text], "--state"
    assert_includes help_opts[:help_text], "ferrox ctl"

    cfg = Ferrox::Configuration.new do
      state_path "tmp/pids/dsl.state"
    end
    assert_equal "tmp/pids/dsl.state", cfg.state_path
    assert_equal "tmp/pids/dsl.state", cfg.to_h[:state_path]

    valid = Rackup::Handler::Ferrox.valid_options
    assert valid.key?("state_path=PATH")
    assert valid.key?("control_bind=ADDRESS")
    assert valid.key?("control_token=TOKEN")

    mapped = Rackup::Handler::Ferrox.send(
      :map_options,
      state_path: "tmp/pids/rackup.state",
      control_bind: "127.0.0.1:9299",
      control_token: "rackup-tok"
    )
    assert_equal "tmp/pids/rackup.state", mapped[:state_path]
    assert_equal "127.0.0.1:9299", mapped[:control_bind]
    assert_equal "rackup-tok", mapped[:control_token]

    out = StringIO.new
    err = StringIO.new
    code = Ferrox::CLI.run(["ctl", "--version"], {}, stdout: out, stderr: err)
    assert_equal 0, code
    assert_equal "ferroxctl #{Ferrox::VERSION}\n", out.string
    assert_equal "", err.string
  end

  def test_tls_handshake_timeout_cli_dsl_and_rackup
    opts = Ferrox::CLI.parse(["--tls-handshake-timeout", "2.5", "config.ru"])
    assert_equal 2.5, opts[:tls_handshake_timeout]

    help_opts = Ferrox::CLI.parse(["--help"])
    assert_includes help_opts[:help_text], "--tls-handshake-timeout"

    cfg = Ferrox::Configuration.new do
      tls_handshake_timeout 1.75
    end
    assert_equal 1.75, cfg.tls_handshake_timeout
    assert_equal 1.75, cfg.to_h[:tls_handshake_timeout]

    valid = Rackup::Handler::Ferrox.valid_options
    assert valid.key?("tls_handshake_timeout=SEC")
    mapped = Rackup::Handler::Ferrox.send(:map_options, tls_handshake_timeout: "3.25")
    assert_equal 3.25, mapped[:tls_handshake_timeout]
  end
end
