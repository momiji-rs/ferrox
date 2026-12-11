# frozen_string_literal: true

require "test_helper"
require "open3"

class PackagingTest < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  EXPECTED_PLATFORMS = %w[
    x86_64-linux
    aarch64-linux
    x86_64-linux-musl
    aarch64-linux-musl
    arm64-darwin
    x86_64-darwin
  ].freeze

  def test_gemspec_metadata_and_source_file_list
    spec = Gem::Specification.load(File.join(ROOT, "ferrox.gemspec"))
    refute_nil spec
    assert_equal "ferrox", spec.name
    assert_equal Ferrox::VERSION, spec.version.to_s
    assert spec.required_ruby_version.satisfied_by?(Gem::Version.new("4.0.0"))

    assert_includes spec.files, "exe/ferrox"
    assert_includes spec.files, "exe/ferroxctl"
    assert_equal %w[ferrox ferroxctl], spec.executables
    assert spec.files.any? { |f| f.start_with?("crates/ferrox-core/src/") && f.end_with?(".rs") }
    assert spec.files.any? { |f| f.start_with?("ext/ferrox/src/") && f.end_with?(".rs") }
    refute spec.files.any? { |f| /\.(?:so|bundle|dll)\z/.match?(f) }
  end

  def test_rakefile_configures_cross_compile_platforms_and_gem_tasks
    stdout, stderr, status = Open3.capture3(
      RbConfig.ruby,
      "-S",
      "bundle",
      "exec",
      "rake",
      "-T",
      "--all",
      chdir: ROOT
    )
    assert status.success?, "rake -T failed: #{stderr}"
    assert_match(/^rake gem\b/, stdout)
    assert_match(/^rake native\b/, stdout)
    assert_match(/^rake cross\b/, stdout)

    plat_out, plat_err, plat_status = Open3.capture3(
      RbConfig.ruby,
      "-S",
      "bundle",
      "exec",
      "ruby",
      "-rrake",
      "-e",
      'load "Rakefile"; puts PLATFORMS.join("\n")',
      chdir: ROOT
    )
    assert plat_status.success?, "loading Rakefile failed: #{plat_err}"
    assert_equal EXPECTED_PLATFORMS, plat_out.lines.map(&:strip)
  end

  def test_verify_native_gem_script_syntax
    script_path = File.join(ROOT, "script", "verify_native_gem.rb")
    assert File.file?(script_path), "expected #{script_path} to exist"
    _stdout, stderr, status = Open3.capture3(RbConfig.ruby, "-c", script_path)
    assert status.success?, "syntax check failed: #{stderr}"
  end
end
