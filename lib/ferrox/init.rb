# frozen_string_literal: true

require "fileutils"

module Ferrox
  # Project configuration and deployment template generator (`ferrox init`).
  module Init
    HELP_TEXT = <<~HELP
      Usage: ferrox init [options]
          -d, --dir PATH     Target project directory (default: current directory)
              --rails        Force Rails-oriented config/ferrox.rb template
              --rack         Force generic Rack config/ferrox.rb template
              --systemd      Also generate deploy/ferrox.service systemd unit
              --kamal        Also generate deploy/kamal.ferrox.yml Kamal proxy snippet
              --force        Overwrite existing generated files
          -h, --help         Show this help message and exit
    HELP

    def self.detect_rails?(dir = Dir.pwd)
      File.exist?(File.join(dir, "config", "application.rb"))
    end

    def self.render_config(rails: false)
      default_port = rails ? 3000 : 9292
      default_mode = rails ? ":threaded" : ":auto"
      rails_hooks = if rails
        <<~RUBY

          # Disconnect ActiveRecord pools in master before forking worker processes.
          before_fork do
            if defined?(ActiveRecord::Base)
              ActiveRecord::Base.connection_handler.clear_all_connections!(:all)
            end
          end
        RUBY
      else
        "\n# before_fork { }\n# after_fork { |_worker_idx| }\n"
      end

      <<~RUBY
        # frozen_string_literal: true

        # Ferrox server configuration (`ferrox -C config/ferrox.rb config.ru`).
        host ENV.fetch("FERROX_HOST", "0.0.0.0")
        port ENV.fetch("PORT", #{default_port}).to_i

        workers ENV.fetch("FERROX_WORKERS", 8).to_i
        processes ENV.fetch("WEB_CONCURRENCY", 1).to_i
        mode #{default_mode}

        preload_app true
        nakayoshi_fork true

        pidfile "tmp/pids/ferrox.pid"
        state_path "tmp/pids/ferrox.state"
        tmp_restart "tmp/restart.txt"

        # Enable HAProxy PROXY protocol when running behind NLB / HAProxy:
        # proxy_protocol :auto

        # Optional warmed worker-0 CoW reforking (N requests, or 0 for manual SIGURG / ferroxctl refork):
        # fork_worker 1000
        # out_of_band { |_worker_id| GC.start(full_mark: false, immediate_sweep: true) }

        # Native control plane (TCP or Unix socket) for ferroxctl / Prometheus / readiness probes:
        # control_bind "127.0.0.1:9293"
        # control_token ENV["FERROX_CONTROL_TOKEN"]

        # Optional Rails 8 single-host Solid Queue sidecar supervision:
        # plugin :solid_queue if ENV["SOLID_QUEUE_IN_FERROX"] || ENV["SOLID_QUEUE_IN_PUMA"]
        #{rails_hooks.chomp}
      RUBY
    end

    def self.render_systemd_unit(app_name: "app", working_dir: "/srv/app/current")
      <<~INI
        [Unit]
        Description=#{app_name} Ferrox HTTP Server
        After=network.target

        [Service]
        Type=simple
        WorkingDirectory=#{working_dir}
        Environment=RAILS_ENV=production
        ExecStart=/usr/bin/env bundle exec ferrox -C config/ferrox.rb config.ru
        ExecReload=/usr/bin/env bundle exec ferroxctl -S tmp/pids/ferrox.state phased-restart
        KillMode=mixed
        TimeoutStopSec=35
        Restart=always
        RestartSec=2

        [Install]
        WantedBy=multi-user.target
      INI
    end

    def self.render_kamal_snippet
      <<~YAML
        # Merge into config/deploy.yml when running Ferrox behind Kamal Proxy
        proxy:
          app_port: 3000
          healthcheck:
            path: /up
            interval: 2
            timeout: 5

        env:
          clear:
            PORT: "3000"
            WEB_CONCURRENCY: "2"
            FERROX_WORKERS: "4"
          secret:
            - FERROX_CONTROL_TOKEN
      YAML
    end

    def self.parse_options(argv)
      opts = {
        dir: Dir.pwd,
        rails: nil,
        force: false,
        systemd: false,
        kamal: false,
        help: false
      }
      i = 0
      while i < argv.length
        arg = argv[i]
        i += 1
        case arg
        when "-h", "--help"
          opts[:help] = true
        when "--force"
          opts[:force] = true
        when "--rails"
          raise ArgumentError, "cannot pass both --rails and --rack" if opts[:rails] == false

          opts[:rails] = true
        when "--rack"
          raise ArgumentError, "cannot pass both --rails and --rack" if opts[:rails] == true

          opts[:rails] = false
        when "--systemd"
          opts[:systemd] = true
        when "--kamal"
          opts[:kamal] = true
        when "-d", "--dir"
          raise ArgumentError, "missing argument: #{arg}" if i >= argv.length

          opts[:dir] = argv[i]
          i += 1
        else
          if arg.start_with?("--dir=")
            opts[:dir] = arg.split("=", 2)[1]
          elsif arg.start_with?("-d") && arg.length > 2
            opts[:dir] = arg[2..]
          else
            raise ArgumentError, "invalid option: #{arg}"
          end
        end
      end
      opts
    end
    private_class_method :parse_options

    def self.write_template(base_dir, rel_path, content, force:, stdout:)
      abs_path = File.join(base_dir, rel_path)
      existed = File.exist?(abs_path)
      if existed && !force
        stdout.puts("skip      #{rel_path} (exists; pass --force to overwrite)")
        return
      end

      FileUtils.mkdir_p(File.dirname(abs_path))
      File.write(abs_path, content)
      verb = existed ? "overwrite" : "create   "
      stdout.puts("#{verb} #{rel_path}")
    end
    private_class_method :write_template

    def self.run(argv = ARGV, _env = ENV, stdout: $stdout, stderr: $stderr)
      opts = parse_options(argv)
      if opts[:help]
        stdout.puts(HELP_TEXT)
        return 0
      end

      target_dir = File.expand_path(opts[:dir])
      rails_mode = opts[:rails].nil? ? detect_rails?(target_dir) : opts[:rails]
      app_name = File.basename(target_dir)

      write_template(target_dir, "config/ferrox.rb", render_config(rails: rails_mode), force: opts[:force], stdout: stdout)
      if opts[:systemd]
        write_template(
          target_dir,
          "deploy/ferrox.service",
          render_systemd_unit(app_name: app_name),
          force: opts[:force],
          stdout: stdout
        )
      end
      if opts[:kamal]
        write_template(
          target_dir,
          "deploy/kamal.ferrox.yml",
          render_kamal_snippet,
          force: opts[:force],
          stdout: stdout
        )
      end
      0
    rescue ArgumentError => e
      stderr.puts("ferrox init: #{e.message}")
      1
    end
  end
end
