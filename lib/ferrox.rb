# frozen_string_literal: true

ruby_minor = RUBY_VERSION[/\A\d+\.\d+/]
versioned_base = File.join(__dir__, "ferrox", ruby_minor, "ferrox")
if File.exist?("#{versioned_base}.so") || File.exist?("#{versioned_base}.bundle")
  require "ferrox/#{ruby_minor}/ferrox"
else
  require "ferrox/ferrox"
end
require_relative "ferrox/version"
require_relative "ferrox/server"

module Ferrox
  autoload :Scheduler, File.expand_path("ferrox/scheduler", __dir__)
  autoload :Cache, File.expand_path("ferrox/cache", __dir__)
  autoload :CacheStore, File.expand_path("ferrox/cache_store", __dir__)
  autoload :Check, File.expand_path("ferrox/check", __dir__)
  autoload :CLI, File.expand_path("ferrox/cli", __dir__)
  autoload :ControlCLI, File.expand_path("ferrox/control_cli", __dir__)
  autoload :Configuration, File.expand_path("ferrox/configuration", __dir__)
  autoload :Init, File.expand_path("ferrox/init", __dir__)
  autoload :Logger, File.expand_path("ferrox/logger", __dir__)
  autoload :Plugin, File.expand_path("ferrox/plugin", __dir__)
  autoload :SidecarSupervisor, File.expand_path("ferrox/plugin", __dir__)
  autoload :WebSocket, File.expand_path("ferrox/websocket", __dir__)
end

require_relative "ferrox/railtie" if defined?(::Rails::Railtie)
