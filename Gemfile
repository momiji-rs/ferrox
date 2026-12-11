# frozen_string_literal: true

source "https://rubygems.org"

gemspec

gem "rack", ">= 3.0"
gem "rb_sys", "~> 0.9"
gem "rake", ">= 13.0"
gem "rake-compiler", ">= 1.2"
gem "minitest", ">= 5.0"
# Install benchmark-only servers (`bundle install --with benchmark`) to run bench/vs_kino.rb.
group :benchmark, optional: true do
  gem "kino", "= 0.8.0"
  gem "puma", ">= 8.0"
  gem "rack-cors", "= 3.0.0"
end
