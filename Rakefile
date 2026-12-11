# frozen_string_literal: true

require "rake/testtask"
require "rubygems/package_task"
require "rb_sys/extensiontask"

PLATFORMS = %w[
  x86_64-linux
  aarch64-linux
  x86_64-linux-musl
  aarch64-linux-musl
  arm64-darwin
  x86_64-darwin
].freeze

gemspec = Gem::Specification.load("ferrox.gemspec")

Gem::PackageTask.new(gemspec) do |pkg|
  pkg.need_zip = false
  pkg.need_tar = false
end

RbSys::ExtensionTask.new("ferrox", gemspec) do |ext|
  ext.lib_dir = "lib/ferrox"
  ext.cross_compile = true
  ext.cross_platform = ENV["RUBY_TARGET"] ? [ENV["RUBY_TARGET"]] : PLATFORMS
  ext.cross_compiling do |spec|
    spec.files.reject! { |f| f.start_with?("ext/", "crates/") }
  end
end

if (target = ENV["RUBY_TARGET"]) && (ver = ENV["RUBY_CC_VERSION"]) && !ver.include?(":")
  dlext = target.include?("darwin") ? "bundle" : "so"
  bin = "lib/ferrox/ferrox.#{dlext}"
  copy_task = "copy:ferrox:#{target}:#{ver}"
  if Rake::Task.task_defined?(bin) && Rake::Task.task_defined?(copy_task)
    Rake::Task[bin].prerequisites.replace([copy_task])
  end
end

Rake::TestTask.new(:test) do |t|
  t.libs << "lib" << "test"
  t.ruby_opts = ["--yjit", "-rtest_helper"]
  t.test_files = FileList["test/*_test.rb"]
end

desc "Run mixed-protocol chaos & soak test harness (set DURATION, MODE, PROCESSES, WORKERS, FORK_WORKER, TLS)"
task :soak do
  args = [File.expand_path("script/soak.rb", __dir__)]
  args << "--duration=#{ENV['DURATION']}" if ENV["DURATION"]
  args << "--mode=#{ENV['MODE']}" if ENV["MODE"]
  args << "--processes=#{ENV['PROCESSES']}" if ENV["PROCESSES"]
  args << "--workers=#{ENV['WORKERS']}" if ENV["WORKERS"]
  args << "--fork-worker" if %w[1 true yes].include?(ENV["FORK_WORKER"]&.downcase)
  args << "--tls" if %w[1 true yes].include?(ENV["TLS"]&.downcase)
  sh RbConfig.ruby, "--yjit", *args
end

task default: %i[compile test]
