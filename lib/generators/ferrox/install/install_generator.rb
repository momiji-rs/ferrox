# frozen_string_literal: true

require "ferrox/init"

module Ferrox
  module Generators
    # Rails generator creating `config/ferrox.rb` and optional deployment templates.
    class InstallGenerator < ::Rails::Generators::Base
      desc "Creates a Ferrox configuration file (config/ferrox.rb) and optional deployment templates."

      class_option :systemd, type: :boolean, default: false, desc: "Generate deploy/ferrox.service systemd unit"
      class_option :kamal, type: :boolean, default: false, desc: "Generate deploy/kamal.ferrox.yml Kamal snippet"

      def create_config_file
        create_file "config/ferrox.rb", Ferrox::Init.render_config(rails: true)
      end

      def create_deploy_templates
        if options[:systemd]
          create_file "deploy/ferrox.service", Ferrox::Init.render_systemd_unit
        end
        if options[:kamal]
          create_file "deploy/kamal.ferrox.yml", Ferrox::Init.render_kamal_snippet
        end
      end
    end
  end
end
