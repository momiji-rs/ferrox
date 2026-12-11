# frozen_string_literal: true

require "rake/testtask"
require "rb_sys/extensiontask"

gemspec = Gem::Specification.load("ferrox.gemspec")

RbSys::ExtensionTask.new("ferrox", gemspec) do |ext|
  ext.lib_dir = "lib/ferrox"
end

Rake::TestTask.new(:test) do |t|
  t.libs << "lib" << "test"
  t.ruby_opts = ["--yjit", "-rtest_helper"]
  t.test_files = FileList["test/*_test.rb"]
end

task default: %i[compile test]
