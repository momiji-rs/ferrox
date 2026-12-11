# frozen_string_literal: true

module Ferrox
  # Ractor-shareable Rails.cache-compatible store backed by Ferrox::Cache.
  # Serializes arbitrary Ruby objects via Marshal (or passes raw strings directly when raw: true).
  class CacheStore
    def self.supports_cache_versioning?
      true
    end

    def initialize(max_entries: 10_000)
      @cache = Cache.new(max_entries: max_entries)
      Ractor.make_shareable(self)
    end

    def read(name, version: nil, raw: false, **_opts)
      bytes = @cache.read(name.to_s)
      return nil if bytes.nil?
      return bytes if raw

      payload = Marshal.load(bytes)
      if payload.is_a?(Array) && payload.length == 3 && payload[0] == :__fxv1__
        return nil if version && payload[1] != version

        payload[2]
      else
        payload
      end
    end

    def write(name, value, expires_in: nil, version: nil, raw: false, **_opts)
      payload = if raw
                  value.to_s
                elsif version
                  Marshal.dump([:__fxv1__, version, value])
                else
                  Marshal.dump(value)
                end
      @cache.write(name.to_s, payload, expires_in: expires_in)
    end

    def fetch(name, expires_in: nil, version: nil, force: false, raw: false, **_opts)
      key = name.to_s
      unless force
        existing = read(key, version: version, raw: raw)
        return existing unless existing.nil?
      end

      return nil unless block_given?

      value = yield
      write(key, value, expires_in: expires_in, version: version, raw: raw) unless value.nil?
      value
    end

    def delete(name, **_opts)
      @cache.delete(name.to_s)
    end

    def exist?(name, version: nil, **_opts)
      return @cache.exist?(name.to_s) unless version

      !read(name, version: version).nil?
    end

    def clear(**_opts)
      @cache.clear
    end

    def size
      @cache.size
    end

    def mute
      yield
    end

    def silence!
      self
    end

    def logger
      nil
    end
  end
end
