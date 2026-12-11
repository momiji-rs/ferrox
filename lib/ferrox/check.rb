# frozen_string_literal: true

module Ferrox
  # Non-destructive static analyzer inspecting whether a Rack application (or object graph)
  # can be shared across Ruby 4.0 Ractors (`Ractor.make_shareable(app)`).
  module Check
    DEFAULT_MAX_DEPTH = 12
    DEFAULT_MAX_ISSUES = 50

    Issue = Data.define(:path, :kind, :type, :location, :message, :hint)
    Warning = Data.define(:path, :kind, :type, :message)

    Result = Data.define(:shareable, :issues, :warnings) do
      alias_method :shareable?, :shareable
      alias_method :ok?, :shareable

      def to_s
        lines = []
        if shareable
          lines << "✓ App is Ractor-shareable (0 blockers found)"
        else
          lines << "✗ Found #{issues.size} Ractor-shareability blocker(s):"
          issues.each_with_index do |iss, idx|
            loc_str = iss.location ? " (#{iss.location})" : ""
            lines << "  #{idx + 1}. [#{iss.kind}] #{iss.path} — #{iss.message}#{loc_str}"
            lines << "     Type: #{iss.type}" if iss.type
            lines << "     Hint: #{iss.hint}" if iss.hint
          end
        end

        unless warnings.empty?
          lines << ""
          lines << "Warnings (#{warnings.size} — auto-frozen by Ractor.make_shareable at boot):"
          warnings.each do |w|
            lines << "  - #{w.path} (#{w.type}): #{w.message}"
          end
        end

        "#{lines.join("\n")}\n"
      end
    end

    CORE_SKIP_MODULES = begin
      mods = [Object, BasicObject, Kernel, Module, Class]
      mods << Ractor if defined?(Ractor)
      mods.freeze
    end

    CORE_NAME_PREFIXES = %w[
      Ruby::
      Ractor
      Thread
      Fiber
      IO
      File
      Encoding
      Gem
      Bundler
    ].freeze

    def self.analyze(app, max_depth: DEFAULT_MAX_DEPTH, max_issues: DEFAULT_MAX_ISSUES)
      analyzer = Analyzer.new(max_depth: max_depth, max_issues: max_issues)
      analyzer.inspect_value(app, "app", 0)
      Result.new(
        shareable: analyzer.issues.empty?,
        issues: analyzer.issues.dup.freeze,
        warnings: analyzer.warnings.dup.freeze
      )
    end

    def self.report(app, **opts)
      analyze(app, **opts).to_s
    end

    class Analyzer
      attr_reader :issues, :warnings

      def initialize(max_depth:, max_issues:)
        @max_depth = max_depth
        @max_issues = max_issues
        @issues = []
        @warnings = []
        @visited = {}
        @checked_modules = {}
        @unshareable_specs = build_unshareable_specs
      end

      def inspect_value(obj, path, depth)
        return if @issues.size >= @max_issues
        return if obj.nil? || obj.equal?(true) || obj.equal?(false)
        return if obj.is_a?(Integer) || obj.is_a?(Float) || obj.is_a?(Symbol)
        return if depth > @max_depth

        oid = obj.object_id
        return if @visited[oid]

        @visited[oid] = true

        if obj.is_a?(Module)
          check_module_ivars(obj)
          return
        end

        check_module_ivars(obj.class)

        if obj.is_a?(Proc)
          inspect_proc(obj, path, depth)
          return
        end

        return if Ractor.shareable?(obj)

        if (spec = find_unshareable_spec(obj))
          add_issue(
            path: path,
            kind: spec[:kind],
            type: obj.class.name || obj.class.inspect,
            location: nil,
            message: spec[:message],
            hint: spec[:hint]
          )
          return
        end

        if defined?(::Logger) && obj.is_a?(::Logger) && (!defined?(Ferrox::Logger) || !obj.is_a?(Ferrox::Logger))
          add_issue(
            path: path,
            kind: :stdlib_logger,
            type: obj.class.name || "::Logger",
            location: nil,
            message: "Standard ::Logger uses a non-shareable Monitor/IO logdev",
            hint: "Use Ferrox::Logger.new(..., shareable: true) for Ractor-safe async logging"
          )
          return
        end

        case obj
        when Array
          add_warning(path, :unfrozen_container, "Array", "unfrozen Array will be frozen on boot")
          obj.each_with_index do |elem, idx|
            break if @issues.size >= @max_issues

            inspect_value(elem, "#{path}[#{idx}]", depth + 1)
          end
        when Hash
          add_warning(path, :unfrozen_container, "Hash", "unfrozen Hash will be frozen on boot")
          inspect_value(obj.default_proc, "#{path}.default_proc", depth + 1) if obj.default_proc
          obj.each do |k, v|
            break if @issues.size >= @max_issues

            inspect_value(k, "#{path}[key:#{safe_inspect(k)}]", depth + 1)
            inspect_value(v, "#{path}[#{safe_inspect(k)}]", depth + 1)
          end
        when Struct
          obj.members.each do |member|
            break if @issues.size >= @max_issues

            inspect_value(obj[member], "#{path}.#{member}", depth + 1)
          end
        when String, Regexp, Range, Rational, Complex, Time
          if depth <= 2
            add_warning(path, :unfrozen_value, obj.class.name || obj.class.inspect, "unfrozen #{obj.class} will be frozen on boot")
          end
        else
          obj.instance_variables.each do |ivar|
            break if @issues.size >= @max_issues

            val = obj.instance_variable_get(ivar)
            inspect_value(val, "#{path}.#{ivar}", depth + 1)
          end
        end
      end

      private

      def inspect_proc(fn, path, depth)
        return if Ractor.shareable?(fn)

        loc = fn.source_location ? "#{fn.source_location[0]}:#{fn.source_location[1]}" : nil
        binding_obj = begin
          fn.binding
        rescue ArgumentError
          nil
        end

        if binding_obj.nil?
          add_issue(
            path: path,
            kind: :unshareable_proc,
            type: "Proc",
            location: loc,
            message: "Proc cannot be inspected via binding and is not Ractor-shareable",
            hint: "Use Ractor.shareable_proc { |env| ... } or wrap in a stateless class with #call"
          )
          return
        end

        recv = binding_obj.receiver
        unless Ractor.shareable?(recv)
          add_issue(
            path: "#{path} [self]",
            kind: :closure_receiver,
            type: recv.class.name || recv.class.inspect,
            location: loc,
            message: "Proc captures unshareable self (#{recv.class})",
            hint: "Use Ractor.shareable_proc { |env| ... } or wrap in a stateless class with #call"
          )
        end

        binding_obj.local_variables.each do |var_name|
          break if @issues.size >= @max_issues

          val = binding_obj.local_variable_get(var_name)
          next if val.equal?(fn) || Ractor.shareable?(val)

          add_issue(
            path: "#{path} [closure #{var_name}]",
            kind: :closure_var,
            type: val.class.name || val.class.inspect,
            location: loc,
            message: "Proc captures unshareable local variable '#{var_name}' (#{val.class})",
            hint: "Freeze '#{var_name}' with Ractor.make_shareable or avoid capturing mutable locals in closures"
          )
          inspect_value(val, "#{path} [closure #{var_name}]", depth + 1)
        end
      end

      def check_module_ivars(mod)
        return unless mod.is_a?(Module)

        ancestors = mod.respond_to?(:ancestors) ? mod.ancestors : [mod]
        ancestors.each do |anc|
          break if @issues.size >= @max_issues

          check_single_module_ivars(anc)
        end
      end

      def check_single_module_ivars(mod)
        return unless mod.is_a?(Module)

        mid = mod.object_id
        return if @checked_modules[mid]

        @checked_modules[mid] = true
        return if CORE_SKIP_MODULES.include?(mod)

        mod_name = mod.name
        return if mod_name && CORE_NAME_PREFIXES.any? { |prefix| mod_name.start_with?(prefix) }

        label = mod_name || mod.inspect
        mod.instance_variables.each do |ivar|
          break if @issues.size >= @max_issues

          val = mod.instance_variable_get(ivar)
          next if Ractor.shareable?(val)

          add_issue(
            path: "#{label}.#{ivar}",
            kind: :class_ivar,
            type: val.class.name || val.class.inspect,
            location: nil,
            message: "Class/module instance variable #{ivar} holds unshareable #{val.class}",
            hint: "Call Ractor.make_shareable(#{label}.#{ivar}) at boot or move shared mutable state to Ferrox::Cache"
          )
        end
      end

      def build_unshareable_specs
        specs = []
        add_spec = lambda do |const_name, kind, message, hint|
          klass = Object.const_get(const_name)
          specs << { klass: klass, kind: kind, message: message, hint: hint }
        rescue NameError
          nil
        end

        add_spec.call("Thread::Mutex", :unshareable_sync, "Mutex cannot be shared across Ractors", "Use Ferrox::Cache, Ferrox::Logger, or Ractor-local synchronization initialized in after_worker_boot")
        add_spec.call("Monitor", :unshareable_sync, "Monitor cannot be shared across Ractors", "Replace Monitor with Ferrox::Cache, Ferrox::Logger, or Ractor-local state")
        add_spec.call("Thread::ConditionVariable", :unshareable_sync, "ConditionVariable cannot be shared across Ractors", "Use Ractor::Port or per-Ractor state in after_worker_boot")
        add_spec.call("Thread::Queue", :unshareable_queue, "Thread::Queue cannot be shared across Ractors", "Replace Thread::Queue with Ractor::Port or Ferrox::Cache")
        add_spec.call("Thread::SizedQueue", :unshareable_queue, "Thread::SizedQueue cannot be shared across Ractors", "Replace Thread::SizedQueue with Ractor::Port or Ferrox::Cache")
        add_spec.call("Thread", :unshareable_thread, "Thread objects are bound to a single Ractor", "Spawn threads inside after_worker_boot or run in :threaded mode")
        add_spec.call("Fiber", :unshareable_fiber, "Fiber objects are bound to a single Ractor", "Create Fibers per-request or inside worker Ractors")
        add_spec.call("IO", :unshareable_io, "IO / File / Socket objects cannot be shared across Ractors", "Use Ferrox::Logger for logging or open connections lazily / in after_worker_boot")
        add_spec.call("Dir", :unshareable_io, "Dir handles cannot be shared across Ractors", "Open directories per-request rather than at app boot")
        add_spec.call("Binding", :unshareable_binding, "Binding captures non-shareable execution frame", "Avoid retaining Binding objects in long-lived app state")
        add_spec.call("Method", :unshareable_method, "Bound Method captures its receiver object", "Check that receiver is shareable or invoke directly instead of storing Method")
        add_spec.call("UnboundMethod", :unshareable_method, "UnboundMethod objects are not Ractor-shareable", "Store symbols or stateless callables instead")
        add_spec.call("ObjectSpace::WeakMap", :unshareable_weakmap, "ObjectSpace::WeakMap is not Ractor-shareable", "Use Ferrox::Cache or per-Ractor caches")
        add_spec.call("Enumerator", :unshareable_enumerator, "Enumerator objects are not Ractor-shareable", "Materialize into a frozen Array or build per-request")
        add_spec.call("TracePoint", :unshareable_tracepoint, "TracePoint objects are not Ractor-shareable", "Install TracePoint per-Ractor in after_worker_boot")
        specs.freeze
      end

      def find_unshareable_spec(obj)
        @unshareable_specs.find { |spec| obj.is_a?(spec[:klass]) }
      end

      def add_issue(path:, kind:, type:, location:, message:, hint:)
        return if @issues.size >= @max_issues

        @issues << Issue.new(
          path: path,
          kind: kind,
          type: type,
          location: location,
          message: message,
          hint: hint
        )
      end

      def add_warning(path, kind, type, message)
        return if @warnings.size >= 25

        @warnings << Warning.new(path: path, kind: kind, type: type, message: message)
      end

      def safe_inspect(obj)
        s = obj.inspect
        s.length > 32 ? "#{s[0, 29]}..." : s
      rescue StandardError
        obj.class.name || "object"
      end
    end
  end
end
