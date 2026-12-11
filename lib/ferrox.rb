# frozen_string_literal: true

begin
  RUBY_VERSION =~ /(\d+\.\d+)/
  require_relative "ferrox/#{Regexp.last_match(1)}/ferrox"
rescue LoadError
  require_relative "ferrox/ferrox"
end
require_relative "ferrox/server"

module Ferrox
  VERSION = "0.1.0"

  autoload :Scheduler, File.expand_path("ferrox/scheduler", __dir__)
  autoload :Cache, File.expand_path("ferrox/cache", __dir__)
  autoload :CacheStore, File.expand_path("ferrox/cache_store", __dir__)
  autoload :Configuration, File.expand_path("ferrox/configuration", __dir__)
end
