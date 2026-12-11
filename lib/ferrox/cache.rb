# frozen_string_literal: true

require_relative "../ferrox" unless defined?(Ferrox::Native)

module Ferrox
  # Ractor-shareable handle backed by a 32-shard Rust cache in native memory.
  # No TypedData crosses Ractor boundaries; workers address the store by integer ID.
  class Cache
    attr_reader :id

    def initialize(max_entries: 10_000)
      @id = Native.cache_create(Integer(max_entries))
      Ractor.make_shareable(self)
    end

    def read(key)
      Native.cache_read(@id, key.to_s)
    end

    def write(key, value, expires_in: nil)
      ttl_ms = expires_in ? (expires_in.to_f * 1000.0).ceil.clamp(1, 2**62) : nil
      Native.cache_write(@id, key.to_s, value.to_s, ttl_ms)
    end

    def delete(key)
      Native.cache_delete(@id, key.to_s)
    end

    def exist?(key)
      Native.cache_exist?(@id, key.to_s)
    end

    def fetch(key, expires_in: nil)
      val = read(key)
      return val unless val.nil?

      val = yield
      write(key, val, expires_in: expires_in) unless val.nil?
      val
    end

    def clear
      Native.cache_clear(@id)
    end

    def size
      Native.cache_size(@id)
    end

    def destroy
      Native.cache_destroy(@id)
    end
  end
end
