# frozen_string_literal: true

# Minimal Rails (edge) app for Ferrox's :ractor mode, modeled after Kino's examples/rails-hello.
ENV["RAILS_ENV"] ||= "production"
require "bundler/setup"
require "rails"
require "active_record/railtie"
require "action_controller/railtie"
require "fileutils"

FileUtils.mkdir_p(File.expand_path("storage", __dir__))
ENV["DATABASE_URL"] = "sqlite3:#{File.expand_path("storage/hello.sqlite3", __dir__)}?max_connections=64"

RACTOR_MODE = ENV["RAILS_RACTOR"] != "0"
ActiveSupport::Ractors.unshareable_proc_action = :raise if RACTOR_MODE

class HelloController < ActionController::Base
  def index
    render plain: "Hello from Rails #{Rails.version}"
  end
end

class PostsController < ActionController::Base
  skip_forgery_protection

  def index
    posts = Post.order(id: :desc).limit(10)
    render_json({ count: Post.count, posts: posts.as_json(only: %i[id body]) })
  end

  def cached
    payload = Rails.cache.fetch("posts:recent", expires_in: 60) do
      posts = Post.order(id: :desc).limit(10)
      { count: Post.count, posts: posts.as_json(only: %i[id body]) }
    end
    render_json(payload)
  end

  def create
    post = Post.new(body: params.require(:body))
    if post.save
      render_json(post.as_json(only: %i[id body]), status: :created)
    else
      render_json({ errors: post.errors.full_messages }, status: :unprocessable_content)
    end
  end

  private

  def render_json(payload, status: :ok)
    render body: payload.to_json, content_type: "application/json", status: status
  end
end

class Post < ActiveRecord::Base
  validates :body, length: { maximum: 280 }
end

class HelloApp < Rails::Application
  config.load_defaults Rails::VERSION::STRING.to_f.floor(1)
  config.eager_load = true
  config.enable_reloading = false
  config.consider_all_requests_local = false
  config.secret_key_base = "ferrox-rails-hello-not-a-secret"
  config.hosts.clear

  quiet = ENV["RAILS_QUIET"] == "1"
  if RACTOR_MODE
    log_io = quiet ? File.open(File::NULL, "w") : $stdout
    config.logger = ActiveSupport::TaggedLogging.ractor_logger(log_io)
  else
    config.logger = ActiveSupport::Logger.new(quiet ? File::NULL : $stdout)
  end

  config.public_file_server.enabled = false
  if ENV["FERROX_CACHE"] == "1"
    require "ferrox"
    config.cache_store = Ferrox::CacheStore.new(max_entries: 10_000)
  else
    config.cache_store = :null_store
  end
  config.i18n.fallbacks = true

  routes.append do
    root to: "hello#index"
    get "posts/cached", to: "posts#cached"
    resources :posts, only: %i[index create]
  end
end

HelloApp.initialize!

ActiveRecord::Base.connection_pool.with_connection do |connection|
  connection.create_table(:posts, if_not_exists: true) do |t|
    t.string :body, null: false
    t.timestamps
  end
end
Post.create!(["First post", "Second post", "Third post"].map { |b| { body: b } }) if Post.none?
Post.define_attribute_methods

Rails.backtrace_cleaner.remove_filters!
