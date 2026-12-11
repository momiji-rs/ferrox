# frozen_string_literal: true

require_relative "test_helper"
require "ferrox/cli"
require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "stringio"
require "tmpdir"

class InitAndRailtieTest < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  LIB_DIR = File.join(ROOT, "lib")
  BIN_FERROX = File.join(ROOT, "exe", "ferrox")

  def run_init(*argv)
    out = StringIO.new
    err = StringIO.new
    code = Ferrox::Init.run(argv, ENV, stdout: out, stderr: err)
    [code, out.string, err.string]
  end

  def test_init_generates_valid_rack_config_skips_and_overwrites_with_force
    Dir.mktmpdir do |dir|
      code, out, err = run_init("-d", dir)
      assert_equal 0, code, err
      assert_includes out, "create    config/ferrox.rb"

      cfg_path = File.join(dir, "config", "ferrox.rb")
      assert File.exist?(cfg_path)

      parsed = Ferrox::Configuration.load_file(cfg_path).to_h
      assert_equal 9292, parsed[:port]
      assert_equal :auto, parsed[:mode]
      assert_equal true, parsed[:preload_app]
      assert_equal true, parsed[:nakayoshi_fork]
      assert_equal "tmp/pids/ferrox.pid", parsed[:pidfile]
      assert_equal "tmp/pids/ferrox.state", parsed[:state_path]
      assert_nil parsed[:before_fork]

      # Re-running without --force must skip
      File.write(cfg_path, "port 9999\n")
      code2, out2, = run_init("--dir=#{dir}")
      assert_equal 0, code2
      assert_includes out2, "skip      config/ferrox.rb"
      assert_equal "port 9999\n", File.read(cfg_path)

      # Re-running with --force must overwrite
      code3, out3, = run_init("-d", dir, "--force")
      assert_equal 0, code3
      assert_includes out3, "overwrite config/ferrox.rb"
      parsed2 = Ferrox::Configuration.load_file(cfg_path).to_h
      assert_equal 9292, parsed2[:port]
    end
  end

  def test_init_autodetects_rails_and_generates_systemd_and_kamal_templates
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "config"))
      File.write(File.join(dir, "config", "application.rb"), "# stub rails app\n")

      code, out, err = run_init("-d", dir, "--systemd", "--kamal")
      assert_equal 0, code, err
      assert_includes out, "create    config/ferrox.rb"
      assert_includes out, "create    deploy/ferrox.service"
      assert_includes out, "create    deploy/kamal.ferrox.yml"

      parsed = Ferrox::Configuration.load_file(File.join(dir, "config", "ferrox.rb")).to_h
      assert_equal 3000, parsed[:port]
      assert_equal :threaded, parsed[:mode]
      assert_respond_to parsed[:before_fork], :call

      unit = File.read(File.join(dir, "deploy", "ferrox.service"))
      assert_includes unit, "ExecStart=/usr/bin/env bundle exec ferrox -C config/ferrox.rb config.ru"
      assert_includes unit, "ExecReload=/usr/bin/env bundle exec ferroxctl -S tmp/pids/ferrox.state phased-restart"

      kamal = File.read(File.join(dir, "deploy", "kamal.ferrox.yml"))
      assert_includes kamal, "app_port: 3000"
      assert_includes kamal, "FERROX_CONTROL_TOKEN"
    end
  end

  def test_init_cli_flags_errors_and_exe_subprocess
    code_help, out_help, = run_init("--help")
    assert_equal 0, code_help
    assert_includes out_help, "Usage: ferrox init"

    code_conflict, _out_c, err_c = run_init("--rails", "--rack")
    assert_equal 1, code_conflict
    assert_includes err_c, "cannot pass both"

    code_bad, _out_b, err_b = run_init("--unknown-flag")
    assert_equal 1, code_bad
    assert_includes err_b, "invalid option"

    Dir.mktmpdir do |dir|
      out, status = Open3.capture2e(RbConfig.ruby, "-I#{LIB_DIR}", BIN_FERROX, "init", "-d", dir, "--rails")
      assert_predicate status, :success?, out
      assert File.exist?(File.join(dir, "config", "ferrox.rb"))
      parsed = Ferrox::Configuration.load_file(File.join(dir, "config", "ferrox.rb")).to_h
      assert_equal 3000, parsed[:port]
      assert_equal :threaded, parsed[:mode]
    end
  end

  def test_railtie_not_defined_without_rails_and_integrates_when_rails_present
    refute Ferrox.const_defined?(:Railtie, false), "Ferrox::Railtie must not be loaded when Rails is absent"

    Dir.mktmpdir do |dir|
      script = File.join(dir, "railtie_check.rb")
      File.write(script, <<~RUBY)
        require "json"

        module Rails
          class Railtie
            def self.initializer(name, &block)
              (@initializers ||= []) << [name, block]
            end

            def self.generators(&block)
              (@generator_blocks ||= []) << block
            end

            def self.initializers
              @initializers || []
            end

            def self.generator_blocks
              @generator_blocks || []
            end
          end

          module Generators
            class Base
              def self.desc(text = nil)
                @desc = text if text
                @desc
              end

              def self.class_option(name, **opts)
                (@class_options ||= {})[name] = opts
              end

              def self.class_options
                @class_options || {}
              end

              attr_reader :created_files, :options

              def initialize(options = {})
                @options = options
                @created_files = {}
              end

              def create_file(path, content)
                @created_files[path] = content
              end
            end
          end
        end

        require "ferrox"
        raise "Ferrox::Railtie missing" unless defined?(Ferrox::Railtie)

        init_names = Ferrox::Railtie.initializers.map(&:first)
        Ferrox::Railtie.initializers.each { |_, blk| blk.call }
        Ferrox::Railtie.generator_blocks.each(&:call)

        gen = Ferrox::Generators::InstallGenerator.new(systemd: true, kamal: true)
        gen.create_config_file
        gen.create_deploy_templates

        puts JSON.generate(
          "initializers" => init_names,
          "handler_defined" => defined?(::Rackup::Handler::Ferrox) ? true : false,
          "files" => gen.created_files.keys.sort,
          "config_has_port" => gen.created_files.fetch("config/ferrox.rb").include?("3000"),
          "class_options" => Ferrox::Generators::InstallGenerator.class_options.keys.map(&:to_s).sort
        )
      RUBY

      out, status = Open3.capture2e(RbConfig.ruby, "-I#{LIB_DIR}", script)
      assert_predicate status, :success?, out
      res = JSON.parse(out.lines.last)
      assert_equal ["ferrox.register_handler"], res["initializers"]
      assert_equal true, res["handler_defined"]
      assert_equal ["config/ferrox.rb", "deploy/ferrox.service", "deploy/kamal.ferrox.yml"], res["files"]
      assert_equal true, res["config_has_port"]
      assert_equal %w[kamal systemd], res["class_options"]
    end
  end
end
