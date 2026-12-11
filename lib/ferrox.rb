# frozen_string_literal: true

begin
  RUBY_VERSION =~ /(\d+\.\d+)/
  require_relative "ferrox/#{Regexp.last_match(1)}/ferrox"
rescue LoadError
  require_relative "ferrox/ferrox"
end
require_relative "ferrox/scheduler"
require_relative "ferrox/cache"
require_relative "ferrox/cache_store"
require_relative "ferrox/configuration"
require_relative "ferrox/server"

module Ferrox
  VERSION = "0.1.0"
end
