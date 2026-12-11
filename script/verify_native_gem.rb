#!/usr/bin/env ruby
# frozen_string_literal: true

require "net/http"
require "optparse"
require "rbconfig"
require "rubygems/package"
require "socket"
require "tmpdir"

install_smoke = false
OptionParser.new do |opts|
  opts.banner = "Usage: ruby script/verify_native_gem.rb [--install-smoke] <gem_path>"
  opts.on("--install-smoke", "Install the gem into an isolated directory and run a live HTTP smoke test") do
    install_smoke = true
  end
end.parse!

gem_path = ARGV.shift
abort("Usage: ruby script/verify_native_gem.rb [--install-smoke] <gem_path>") unless gem_path && !gem_path.empty?
gem_path = File.expand_path(gem_path)
abort("Gem file not found: #{gem_path}") unless File.file?(gem_path)

pkg = Gem::Package.new(gem_path)
spec = pkg.spec
contents = pkg.contents

errors = []
errors << "expected non-ruby platform, got #{spec.platform}" if spec.platform == Gem::Platform::RUBY
errors << "expected empty spec.extensions, got #{spec.extensions.inspect}" unless spec.extensions.empty?

if spec.runtime_dependencies.any? { |d| d.name == "rb_sys" }
  errors << "expected rb_sys to be stripped from runtime dependencies"
end
unless spec.runtime_dependencies.any? { |d| d.name == "rack" }
  errors << "expected rack runtime dependency to remain present"
end

forbidden = proc do |files|
  files.select do |f|
    f.end_with?(".rs") ||
      f.match?(/Cargo\.(toml|lock)\z/) ||
      f.start_with?("ext/", "crates/")
  end
end

bad_spec_files = forbidden.call(spec.files)
errors << "forbidden source files in spec.files: #{bad_spec_files.join(', ')}" unless bad_spec_files.empty?

bad_archive_files = forbidden.call(contents)
errors << "forbidden source files in gem archive: #{bad_archive_files.join(', ')}" unless bad_archive_files.empty?

native_re = %r{\Alib/ferrox/(?:\d+\.\d+/)?ferrox\.(?:so|bundle)\z}
unless spec.files.any? { |f| f.match?(native_re) }
  errors << "missing precompiled native extension in spec.files (#{native_re})"
end
unless contents.any? { |f| f.match?(native_re) }
  errors << "missing precompiled native extension in gem archive (#{native_re})"
end

unless errors.empty?
  abort("Native gem verification failed for #{gem_path}:\n  - #{errors.join("\n  - ")}")
end

native_binaries = contents.select { |f| f.match?(native_re) }
puts "Verified native gem #{File.basename(gem_path)} (platform=#{spec.platform}, binaries=#{native_binaries.join(', ')})"

exit 0 unless install_smoke

Dir.mktmpdir("ferrox-native-smoke-") do |raw_tmpdir|
  tmpdir = File.realpath(raw_tmpdir)
  install_cmd = [
    RbConfig.ruby,
    "-S",
    "gem",
    "install",
    "--local",
    "--no-document",
    "--ignore-dependencies",
    "--install-dir",
    tmpdir,
    gem_path
  ]
  clean_env = {}
  ENV.each_key do |k|
    clean_env[k] = nil if k.start_with?("BUNDLE_", "BUNDLER_") || k == "RUBYOPT" || k == "RUBYLIB"
  end

  unless system(clean_env, *install_cmd)
    abort("gem install failed for #{gem_path}")
  end

  existing_gem_path = Gem.path.reject(&:empty?).join(File::PATH_SEPARATOR)
  smoke_gem_path = [tmpdir, existing_gem_path].reject(&:empty?).join(File::PATH_SEPARATOR)
  smoke_env = clean_env.merge(
    "GEM_HOME" => tmpdir,
    "GEM_PATH" => smoke_gem_path,
    "SMOKE_GEM_DIR" => tmpdir
  )

  smoke_script = <<~'RUBY'
    require "ferrox"
    require "net/http"
    require "socket"

    loaded_spec = Gem.loaded_specs["ferrox"]
    abort("ferrox was not loaded via RubyGems") unless loaded_spec

    expected_prefix = File.realpath(ENV.fetch("SMOKE_GEM_DIR"))
    actual_path = File.realpath(loaded_spec.full_gem_path)
    unless actual_path.start_with?("#{expected_prefix}/")
      abort("ferrox loaded from #{actual_path}, expected under #{expected_prefix}")
    end

    sock = TCPServer.new("127.0.0.1", 0)
    port = sock.addr[1]
    sock.close

    app = Ractor.shareable_proc do |env|
      [200, { "content-type" => "text/plain" }, ["ok:#{Ferrox::VERSION}:#{env['PATH_INFO']}"]]
    end
    server = Ferrox::Server.new(app, host: "127.0.0.1", port: port, workers: 1, mode: :ractor)
    thread = Thread.new { server.run }

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10.0
    response = nil
    loop do
      begin
        response = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/smoke"))
        break
      rescue Errno::ECONNREFUSED, Errno::ECONNRESET, EOFError
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
          server.stop
          thread.join(2)
          abort("Timed out waiting for smoke server on port #{port}")
        end
        sleep 0.02
      end
    end

    server.stop
    thread.join(5)

    abort("Expected 200, got #{response.code}") unless response.code == "200"
    expected_body = "ok:#{Ferrox::VERSION}:/smoke"
    abort("Expected #{expected_body.inspect}, got #{response.body.inspect}") unless response.body == expected_body
    puts "Smoke test passed: #{loaded_spec.full_gem_path} -> #{response.body}"
  RUBY

  unless system(smoke_env, RbConfig.ruby, "-e", smoke_script, chdir: tmpdir)
    abort("Isolated install smoke test failed for #{gem_path}")
  end
end
