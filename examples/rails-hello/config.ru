# frozen_string_literal: true

require_relative "app"

if RACTOR_MODE
  HelloApp.ractorize!
  require "i18n/ractorize"
  run HelloApp.instance
else
  run HelloApp
end
