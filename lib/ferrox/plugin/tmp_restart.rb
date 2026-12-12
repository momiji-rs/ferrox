# frozen_string_literal: true

Ferrox::Plugin.create(:tmp_restart) do
  def config(dsl)
    dsl.tmp_restart(options[:path] || "tmp/restart.txt")
  end
end
