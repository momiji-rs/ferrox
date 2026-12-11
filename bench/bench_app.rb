# frozen_string_literal: true

module BenchWork
  def self.fib(n) = (n < 2) ? n : fib(n - 1) + fib(n - 2)
end

BENCH_APP = Ractor.shareable_proc do |env|
  case env["PATH_INFO"]
  when "/plaintext"
    [200, { "content-type" => "text/plain" }, ["Hello, World!"]]
  when "/10k"
    [200, { "content-type" => "application/octet-stream" }, ["x" * 10_240]]
  when "/cpu"
    [200, { "content-type" => "text/plain" }, [BenchWork.fib(20).to_s]]
  when "/io"
    sleep 0.005
    [200, { "content-type" => "text/plain" }, ["io done"]]
  else
    [200, { "content-type" => "text/plain" }, ["ok"]]
  end
end

SMALL_HEADERS = %w[Authorization Content-Type X-Request-Id X-CSRF-Token].freeze
SMALL_METHODS = %i[get post put patch delete options].freeze

LARGE_CORS_RULES = Ractor.make_shareable(
  Array.new(50) do |i|
    exact = Array.new(5) { |j| "https://exact-#{i}-#{j}.example.com" }
    wildcards = Array.new(5) { |j| "https://*.tenant-#{i}-#{j}.example.com" }
    {
      origins: exact + wildcards,
      paths: ["/tenants/t#{i}/*"],
      methods: SMALL_METHODS,
      headers: SMALL_HEADERS,
      max_age: 7200
    }
  end
)

# Ractor-shareable modern Ruby CORS middleware for Kino :ractor comparison
# (rack-cors 3.0.0 is NOT Ractor-safe).
class RactorSafeCors
  SAFELISTED_HEADERS = Ractor.make_shareable({
    "accept" => true,
    "accept-language" => true,
    "content-language" => true,
    "content-type" => true,
    "range" => true
  })

  DEFAULT_VARY_PREFLIGHT = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"

  def self.build_origin_matcher(origins)
    exact = {}
    wildcard_schemes = {}
    origins.each do |raw|
      scheme, authority = raw.split("://", 2)
      if authority.start_with?("*.")
        rest = authority.byteslice(2, authority.bytesize - 2)
        root = (wildcard_schemes[scheme.downcase] ||= {})
        node = root
        rest.split(".").reverse_each do |label|
          node = (node[label.downcase] ||= {})
        end
        node[:__terminal__] = true
      else
        exact[raw] = true
      end
    end
    { exact: exact, wildcard_schemes: wildcard_schemes }
  end

  def self.compile_rules(rules)
    rules.map do |r|
      om = build_origin_matcher(r[:origins])
      methods = {}
      r[:methods].each { |m| methods[m.to_s.upcase] = true }
      headers = {}
      r[:headers].each { |h| headers[h.to_s.downcase] = true }
      prefixes = r[:paths].map { |p| p.sub(/\/\*$/, "") }
      {
        exact: om[:exact],
        wildcard_schemes: om[:wildcard_schemes],
        prefixes: prefixes,
        methods: methods,
        methods_hdr: r[:methods].map { |m| m.to_s.upcase }.join(", "),
        headers: headers,
        max_age: (r[:max_age] || 7200).to_s,
        vary_actual: "Origin",
        vary_preflight: DEFAULT_VARY_PREFLIGHT
      }
    end
  end

  def initialize(app, rules)
    @app = app
    @rules = Ractor.make_shareable(self.class.compile_rules(rules))
    Ractor.make_shareable(self)
  end

  def call(env)
    origin = env["HTTP_ORIGIN"]
    return @app.call(env) if origin.nil? || origin.empty?

    acrm = env["HTTP_ACCESS_CONTROL_REQUEST_METHOD"]
    path = env["PATH_INFO"] || "/"

    if env["REQUEST_METHOD"] == "OPTIONS" && acrm && !acrm.empty?
      return handle_preflight(env, origin, path, acrm)
    end

    matched = match_rule(origin, path)
    status, headers, body = @app.call(env)
    return [status, headers, body] unless matched

    headers = headers.frozen? ? headers.dup : headers
    headers["access-control-allow-origin"] ||= origin
    headers["vary"] ||= "Origin"
    [status, headers, body]
  end

  private

  def match_path?(rule, path)
    rule[:prefixes].any? do |prefix|
      path.start_with?(prefix) && ((b = path.getbyte(prefix.bytesize)).nil? || b == 47)
    end
  end

  def match_origin?(rule, origin)
    return true if rule[:exact].key?(origin)

    ws = rule[:wildcard_schemes]
    return false if ws.empty?

    scheme, authority = origin.split("://", 2)
    return false unless scheme && authority

    node = ws[scheme.downcase]
    return false unless node

    labels = authority.split(".")
    idx = labels.length - 1
    while idx >= 0
      node = node[labels[idx].downcase]
      return false unless node
      return idx.positive? if node[:__terminal__]

      idx -= 1
    end
    false
  end

  def match_rule(origin, path)
    @rules.each do |rule|
      next unless match_path?(rule, path)
      return rule if match_origin?(rule, origin)
    end
    nil
  end

  def handle_preflight(env, origin, path, acrm)
    req_method = acrm.upcase
    acrh = env["HTTP_ACCESS_CONTROL_REQUEST_HEADERS"]

    @rules.each do |rule|
      next unless match_path?(rule, path)
      next unless match_origin?(rule, origin)
      return [204, { "vary" => rule[:vary_preflight] }, []] unless rule[:methods].key?(req_method)

      if acrh && !acrh.empty?
        ok = acrh.split(",").all? do |raw|
          t = raw.strip.downcase
          t.empty? || SAFELISTED_HEADERS.key?(t) || rule[:headers].key?(t)
        end
        return [204, { "vary" => rule[:vary_preflight] }, []] unless ok
      end

      h = {
        "access-control-allow-origin" => origin,
        "access-control-allow-methods" => rule[:methods_hdr],
        "access-control-max-age" => rule[:max_age],
        "vary" => rule[:vary_preflight]
      }
      h["access-control-allow-headers"] = acrh if acrh && !acrh.empty?
      return [204, h, []]
    end

    [204, { "vary" => DEFAULT_VARY_PREFLIGHT }, []]
  end
end
