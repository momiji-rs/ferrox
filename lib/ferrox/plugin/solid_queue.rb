# frozen_string_literal: true

Ferrox::Plugin.create(:solid_queue) do
  def start(launcher)
    sup_class = options[:supervisor_class] || (defined?(::SolidQueue::Supervisor) ? ::SolidQueue::Supervisor : nil)
    if sup_class.nil?
      launcher.error("plugin :solid_queue: SolidQueue::Supervisor is not loaded; skipping")
      return
    end

    launcher.supervise(
      :solid_queue,
      respawn: options.fetch(:respawn, true),
      max_restarts: options[:max_restarts],
      grace_timeout: options.fetch(:grace_timeout, 15.0)
    ) do
      if defined?(::ActiveRecord::Base) && ::ActiveRecord::Base.respond_to?(:connection_handler)
        ::ActiveRecord::Base.connection_handler.clear_all_connections!(:all)
      end

      start_meth = sup_class.method(:start)
      if start_meth.arity.zero?
        sup_class.start
      else
        sup_class.start(
          mode: options.fetch(:mode, :all),
          standalone: options.fetch(:standalone, false)
        )
      end
    end
  end
end
