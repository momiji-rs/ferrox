# frozen_string_literal: true

module Ferrox
  # Rails Railtie integrating Ferrox's Rackup handler and install generator.
  class Railtie < ::Rails::Railtie
    initializer "ferrox.register_handler" do
      require "rackup/handler/ferrox"
    end

    generators do
      require_relative "../generators/ferrox/install/install_generator"
    end
  end
end
