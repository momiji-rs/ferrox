use ferrox_core::cors::{
    normalize_path, CorsEngine, CorsRuleConfig, NormalizedPath, OriginMatcher, PathMatcher,
};
use proptest::prelude::*;

fn base_rule() -> CorsRuleConfig {
    CorsRuleConfig {
        origins: vec!["https://example.com".to_string()],
        paths: vec!["/*".to_string()],
        methods: None,
        headers_any: false,
        headers_list: vec![],
        expose: vec![],
        max_age: None,
        credentials: false,
        allow_private_network: false,
        vary: vec![],
        preflight_status: 204,
    }
}

fn header_lines(resp: &str) -> Vec<&str> {
    resp.split("\r\n").collect()
}

// ============================================================================
// OriginMatcher tests
// ============================================================================

#[test]
fn origin_matcher_exact_and_ports() {
    let mut m = OriginMatcher::default();
    m.add_origin("https://example.com").unwrap();
    m.add_origin("https://app.example.com:8443").unwrap();

    assert!(m.matches("https://example.com"));
    assert!(!m.matches("http://example.com"));
    assert!(!m.matches("https://example.com:8443"));
    assert!(!m.matches("https://sub.example.com"));

    assert!(m.matches("https://app.example.com:8443"));
    assert!(!m.matches("https://app.example.com"));
    assert!(!m.matches("https://app.example.com:9000"));
}

#[test]
fn origin_matcher_wildcard_subdomain_trie() {
    let mut m = OriginMatcher::default();
    m.add_origin("https://*.example.com").unwrap();
    m.add_origin("https://*.api.internal:8443").unwrap();

    // Single and multi-level subdomains match.
    assert!(m.matches("https://app.example.com"));
    assert!(m.matches("https://a.b.example.com"));
    assert!(m.matches("https://a.b.c.example.com"));

    // Case-insensitive host and scheme for wildcards.
    assert!(m.matches("HTTPS://A.B.EXAMPLE.COM"));
    assert!(m.matches("HtTpS://Sub.Example.Com"));

    // Bare apex must NOT match wildcard.
    assert!(!m.matches("https://example.com"));

    // Partial suffix spoofing must NOT match.
    assert!(!m.matches("https://notexample.com"));
    assert!(!m.matches("https://evil-example.com"));
    assert!(!m.matches("https://example.com.evil.org"));

    // Scheme isolation.
    assert!(!m.matches("http://app.example.com"));
    assert!(!m.matches("ws://app.example.com"));

    // Ports on wildcard origins.
    assert!(!m.matches("https://app.example.com:8443"));
    assert!(m.matches("https://v1.api.internal:8443"));
    assert!(m.matches("https://x.y.api.internal:8443"));
    assert!(!m.matches("https://api.internal:8443"));
    assert!(!m.matches("https://v1.api.internal"));
    assert!(!m.matches("https://v1.api.internal:9000"));

    // Malformed runtime origin strings rejected safely.
    assert!(!m.matches("https://.example.com"));
    assert!(!m.matches("https://a..example.com"));
    assert!(!m.matches("https://a.example.com/path"));
    assert!(!m.matches("https://a.example.com?q=1"));
    assert!(!m.matches("https://a.example.com#frag"));
    assert!(!m.matches("https://user@a.example.com"));
}

#[test]
fn origin_matcher_null_and_allow_any() {
    let mut only_any = OriginMatcher::default();
    only_any.add_origin("*").unwrap();
    assert!(only_any.allow_any);
    assert!(only_any.matches("https://anything.example"));
    assert!(only_any.matches("http://localhost:3000"));
    // Fetch spec: "null" origin is NOT matched by "*" unless explicitly allowed.
    assert!(!only_any.matches("null"));

    let mut with_null = OriginMatcher::default();
    with_null.add_origin("null").unwrap();
    assert!(with_null.matches("null"));
    assert!(!with_null.matches("https://example.com"));

    let mut both = OriginMatcher::default();
    both.add_origin("*").unwrap();
    both.add_origin("null").unwrap();
    assert!(both.matches("null"));
    assert!(both.matches("https://example.com"));
}

#[test]
fn origin_matcher_rejects_invalid_patterns() {
    let invalid = [
        "",
        "example.com",
        "://example.com",
        "ht!tp://example.com",
        "https://",
        "https://user@example.com",
        "https://example.com/path",
        "https://example.com?query=1",
        "https://example.com#hash",
        "https://a.*.example.com",
        "https://example.*",
        "https://foo*.example.com",
        "https://*foo.example.com",
        "https://*.",
        "https://*..example.com",
        "https://*.example.com.",
    ];

    for pat in invalid {
        let mut m = OriginMatcher::default();
        assert!(
            m.add_origin(pat).is_err(),
            "expected origin '{pat}' to be rejected"
        );
    }
}

// ============================================================================
// CorsEngine config validation tests
// ============================================================================

#[test]
fn config_validation_errors() {
    // Empty origins
    let mut cfg = base_rule();
    cfg.origins = vec![];
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());

    // Empty paths
    let mut cfg = base_rule();
    cfg.paths = vec![];
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());

    // Wildcard '*' + credentials: true
    let mut cfg = base_rule();
    cfg.origins = vec!["*".to_string()];
    cfg.credentials = true;
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());

    // Invalid scheme in origin
    let mut cfg = base_rule();
    cfg.origins = vec!["http$://example.com".to_string()];
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());

    // Partial-segment wildcard path
    let mut cfg = base_rule();
    cfg.paths = vec!["/a*b".to_string()];
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());

    // Negative max_age
    let mut cfg = base_rule();
    cfg.max_age = Some(-1);
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());

    // Invalid HTTP method
    let mut cfg = base_rule();
    cfg.methods = Some(vec!["GET".to_string(), "BREW".to_string()]);
    assert!(CorsEngine::from_configs(vec![cfg]).is_err());
}

#[test]
fn config_accepts_zero_max_age_and_empty_methods_fallback() {
    let mut cfg = base_rule();
    cfg.max_age = Some(0);
    cfg.methods = Some(vec![]);
    let engine = CorsEngine::from_configs(vec![cfg]).unwrap();
    assert!(engine.has_rules());

    let mut out = Vec::new();
    engine.write_preflight_response(
        b"/test",
        b"https://example.com",
        b"GET",
        None,
        false,
        true,
        "Fri, 11 Dec 2026 00:00:00 GMT",
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(resp.starts_with("HTTP/1.1 204 No Content\r\n"));
    assert!(resp.contains("access-control-max-age: 0\r\n"));
    assert!(resp.contains("access-control-allow-methods: GET\r\n"));
}

// ============================================================================
// normalize_path tests
// ============================================================================

#[test]
fn normalize_path_cases() {
    // Fast path returns Borrowed
    match normalize_path(b"/api/v1/items").unwrap() {
        NormalizedPath::Borrowed(s) => assert_eq!(s, "/api/v1/items"),
        NormalizedPath::Owned(_) => panic!("expected borrowed fast path"),
    }

    assert_eq!(normalize_path(b"").unwrap().as_str(), "/");
    assert_eq!(normalize_path(b"/").unwrap().as_str(), "/");
    assert_eq!(normalize_path(b"///").unwrap().as_str(), "/");
    assert_eq!(normalize_path(b".").unwrap().as_str(), "/");
    assert_eq!(
        normalize_path(b"//api//v1/./items").unwrap().as_str(),
        "/api/v1/items"
    );
    assert_eq!(normalize_path(b"/%61%70%69").unwrap().as_str(), "/api");
    assert_eq!(
        normalize_path(b"api/%76%31/./users").unwrap().as_str(),
        "/api/v1/users"
    );

    // Traversal rejections
    assert!(normalize_path(b"..").is_err());
    assert!(normalize_path(b"/..").is_err());
    assert!(normalize_path(b"/api/../secret").is_err());
    assert!(normalize_path(b"/%2e%2e/secret").is_err());
    assert!(normalize_path(b"/%2E%2E").is_err());
    assert!(normalize_path(b"/api/%2e./x").is_err());

    // NUL byte rejections
    assert!(normalize_path(b"/api\0").is_err());
    assert!(normalize_path(b"/api%00").is_err());

    // Truncated / malformed percent encoding
    assert!(normalize_path(b"/api%").is_err());
    assert!(normalize_path(b"/api%2").is_err());
    assert!(normalize_path(b"/api%zz").is_err());

    // Non-UTF-8 bytes (raw and percent-decoded)
    assert!(normalize_path(b"/api/\xff\xfe").is_err());
    assert!(normalize_path(b"/api/%ff").is_err());
}

// ============================================================================
// PathMatcher tests
// ============================================================================

#[test]
fn path_matcher_segment_safety_and_patterns() {
    let api_prefix = PathMatcher::parse("/api/*").unwrap();
    assert!(api_prefix.matches("/api"));
    assert!(api_prefix.matches("/api/1"));
    assert!(api_prefix.matches("/api/v1/users"));
    assert!(!api_prefix.matches("/api2"));
    assert!(!api_prefix.matches("/api2/1"));
    assert!(!api_prefix.matches("/other/api"));

    let any = PathMatcher::parse("*").unwrap();
    assert!(any.matches("/"));
    assert!(any.matches("/anything/here"));

    let slash_any = PathMatcher::parse("/*").unwrap();
    assert!(slash_any.matches("/"));
    assert!(slash_any.matches("/anything/here"));

    let exact = PathMatcher::parse("/health").unwrap();
    assert!(exact.matches("/health"));
    assert!(!exact.matches("/health/"));
    assert!(!exact.matches("/healthz"));

    let param = PathMatcher::parse("/users/:id/posts").unwrap();
    assert!(param.matches("/users/42/posts"));
    assert!(!param.matches("/users/posts"));
    assert!(!param.matches("/users/42/posts/1"));

    let mid_star = PathMatcher::parse("/orgs/*/members").unwrap();
    assert!(mid_star.matches("/orgs/acme/members"));
    assert!(!mid_star.matches("/orgs/members"));
    assert!(!mid_star.matches("/orgs/acme/teams/members"));

    let param_tail = PathMatcher::parse("/users/:id/*").unwrap();
    assert!(param_tail.matches("/users/42"));
    assert!(param_tail.matches("/users/42/profile"));
    assert!(param_tail.matches("/users/42/a/b"));
    assert!(!param_tail.matches("/users"));

    assert!(PathMatcher::parse("/a*b").is_err());
    assert!(PathMatcher::parse("/api/v*").is_err());
}

// ============================================================================
// Preflight response wire serialization tests
// ============================================================================

#[test]
fn preflight_allowed_full_headers_and_vary_dedup() {
    let cfg = CorsRuleConfig {
        origins: vec!["https://*.example.com".to_string()],
        paths: vec!["/api/*".to_string()],
        methods: Some(vec![
            "get".to_string(),
            "POST".to_string(),
            "get".to_string(),
        ]),
        headers_any: false,
        headers_list: vec!["X-Custom".to_string(), "Authorization".to_string()],
        expose: vec!["X-Request-Id".to_string()],
        max_age: Some(3600),
        credentials: true,
        allow_private_network: true,
        vary: vec![
            "Origin".to_string(),
            "Access-Control-Request-Method".to_string(),
            "Accept-Encoding".to_string(),
            "accept-encoding".to_string(),
        ],
        preflight_status: 200,
    };
    let engine = CorsEngine::from_configs(vec![cfg]).unwrap();
    let date = "Fri, 11 Dec 2026 00:00:00 GMT";

    let mut out = Vec::new();
    engine.write_preflight_response(
        b"/api/users",
        b"https://app.example.com",
        b"post",
        Some(b"Authorization, X-Custom"),
        true,
        true,
        date,
        &mut out,
    );

    let resp = std::str::from_utf8(&out).unwrap();
    let lines = header_lines(resp);
    assert_eq!(lines[0], "HTTP/1.1 200 OK");
    assert!(lines.contains(&"date: Fri, 11 Dec 2026 00:00:00 GMT"));
    assert!(lines.contains(&"connection: keep-alive"));
    assert!(lines.contains(&"content-length: 0"));
    assert!(lines.contains(&"access-control-allow-origin: https://app.example.com"));
    assert!(lines.contains(&"access-control-allow-methods: GET, POST"));
    assert!(lines.contains(&"access-control-allow-headers: Authorization, X-Custom"));
    assert!(lines.contains(&"access-control-allow-credentials: true"));
    assert!(lines.contains(&"access-control-allow-private-network: true"));
    assert!(lines.contains(&"access-control-max-age: 3600"));
    assert!(lines.contains(
        &"vary: Origin, Access-Control-Request-Method, Accept-Encoding, Access-Control-Request-Headers"
    ));
    assert!(resp.ends_with("\r\n\r\n"));
}

#[test]
fn preflight_allow_any_and_connection_close_and_custom_status() {
    let mut cfg = base_rule();
    cfg.origins = vec!["*".to_string()];
    cfg.preflight_status = 202;
    let engine = CorsEngine::from_configs(vec![cfg]).unwrap();
    let date = "Fri, 11 Dec 2026 00:00:00 GMT";

    let mut out = Vec::new();
    engine.write_preflight_response(
        b"/items",
        b"https://client.test",
        b"GET",
        None,
        false,
        false,
        date,
        &mut out,
    );

    let resp = std::str::from_utf8(&out).unwrap();
    let lines = header_lines(resp);
    assert_eq!(lines[0], "HTTP/1.1 202 OK");
    assert!(lines.contains(&"connection: close"));
    assert!(lines.contains(&"content-length: 0"));
    assert!(lines.contains(&"access-control-allow-origin: *"));
    assert!(lines.contains(&"access-control-max-age: 7200"));
    assert!(!resp.contains("access-control-allow-headers:"));
    assert!(!resp.contains("access-control-allow-credentials:"));
    assert!(!resp.contains("access-control-allow-private-network:"));
}

#[test]
fn preflight_safelisted_headers_allowed_without_explicit_list() {
    let cfg = base_rule();
    let engine = CorsEngine::from_configs(vec![cfg]).unwrap();
    let date = "Fri, 11 Dec 2026 00:00:00 GMT";

    let mut out = Vec::new();
    engine.write_preflight_response(
        b"/items",
        b"https://example.com",
        b"POST",
        Some(b"Accept, Accept-Language, Content-Language, Content-Type, Range"),
        false,
        true,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(resp.contains("access-control-allow-origin: https://example.com\r\n"));
    assert!(resp.contains(
        "access-control-allow-headers: Accept, Accept-Language, Content-Language, Content-Type, Range\r\n"
    ));
}

#[test]
fn preflight_denials_method_header_pna_origin_and_malformed() {
    let mut cfg = base_rule();
    cfg.methods = Some(vec!["GET".to_string()]);
    cfg.headers_list = vec!["X-Allowed".to_string()];
    cfg.allow_private_network = false;
    cfg.vary = vec!["Accept-Encoding".to_string()];
    let engine = CorsEngine::from_configs(vec![cfg]).unwrap();
    let date = "Fri, 11 Dec 2026 00:00:00 GMT";

    // Disallowed method
    let mut out = Vec::new();
    engine.write_preflight_response(
        b"/items",
        b"https://example.com",
        b"DELETE",
        None,
        false,
        true,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(resp.starts_with("HTTP/1.1 204 No Content\r\n"));
    assert!(!resp.contains("access-control-allow-origin:"));
    assert!(resp.contains("vary: Origin, Accept-Encoding, Access-Control-Request-Method, Access-Control-Request-Headers\r\n"));

    // Disallowed header
    out.clear();
    engine.write_preflight_response(
        b"/items",
        b"https://example.com",
        b"GET",
        Some(b"X-Allowed, X-Forbidden"),
        false,
        true,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(!resp.contains("access-control-allow-origin:"));
    assert!(resp.contains("vary: Origin, Accept-Encoding, Access-Control-Request-Method, Access-Control-Request-Headers\r\n"));

    // Disallowed PNA
    out.clear();
    engine.write_preflight_response(
        b"/items",
        b"https://example.com",
        b"GET",
        None,
        true,
        true,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(!resp.contains("access-control-allow-origin:"));
    assert!(!resp.contains("access-control-allow-private-network:"));
    assert!(resp.contains("vary: Origin, Accept-Encoding, Access-Control-Request-Method, Access-Control-Request-Headers\r\n"));

    // Disallowed origin still returns Vary from matching path rule
    out.clear();
    engine.write_preflight_response(
        b"/items",
        b"https://evil.com",
        b"GET",
        None,
        false,
        true,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(!resp.contains("access-control-allow-origin:"));
    assert!(resp.contains("vary: Origin, Accept-Encoding, Access-Control-Request-Method, Access-Control-Request-Headers\r\n"));

    // Malformed path returns 400
    out.clear();
    engine.write_preflight_response(
        b"/api/../secret",
        b"https://example.com",
        b"GET",
        None,
        false,
        false,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(resp.contains("content-length: 0\r\n"));
    assert!(resp.contains("connection: close\r\n"));
    assert!(resp.ends_with("\r\n\r\n"));

    // Non-UTF-8 origin returns 400
    out.clear();
    engine.write_preflight_response(
        b"/items",
        b"https://\xff\xfe.com",
        b"GET",
        None,
        false,
        true,
        date,
        &mut out,
    );
    let resp = std::str::from_utf8(&out).unwrap();
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
}

// ============================================================================
// Actual request evaluation tests
// ============================================================================

#[test]
fn evaluate_actual_cases() {
    let empty_engine = CorsEngine::default();
    assert!(!empty_engine.has_rules());
    assert!(empty_engine
        .evaluate_actual(b"/api", b"https://example.com")
        .is_none());

    let mut rule_any = base_rule();
    rule_any.origins = vec!["*".to_string()];
    rule_any.paths = vec!["/public/*".to_string()];
    rule_any.expose = vec![" X-Public ".to_string(), "".to_string()];

    let mut rule_cred = base_rule();
    rule_cred.origins = vec!["https://*.trusted.com".to_string()];
    rule_cred.paths = vec!["/private/*".to_string()];
    rule_cred.credentials = true;
    rule_cred.expose = vec!["X-One".to_string(), "X-Two".to_string()];
    rule_cred.vary = vec!["Accept-Language".to_string()];

    let mut rule_exact = base_rule();
    rule_exact.origins = vec!["https://exact.com".to_string()];
    rule_exact.paths = vec!["/exact".to_string()];

    let engine = CorsEngine::from_configs(vec![rule_any, rule_cred, rule_exact]).unwrap();

    // Empty origin returns None
    assert!(engine.evaluate_actual(b"/public/1", b"").is_none());
    // Invalid path or non-UTF8 origin returns None
    assert!(engine
        .evaluate_actual(b"/public/../x", b"https://a.com")
        .is_none());
    assert!(engine
        .evaluate_actual(b"/public/1", b"https://\xff.com")
        .is_none());

    // Unmatched path returns None
    assert!(engine
        .evaluate_actual(b"/unknown", b"https://exact.com")
        .is_none());

    // allow_any emits "*"
    let res_any = engine
        .evaluate_actual(b"/public/data", b"https://random.org")
        .unwrap();
    assert_eq!(res_any.allow_origin.as_deref(), Some("*"));
    assert!(!res_any.credentials);
    assert_eq!(res_any.expose_header.as_deref(), Some("X-Public"));
    assert_eq!(res_any.vary, "Origin");

    // Credentialed wildcard emits exact request origin
    let res_cred = engine
        .evaluate_actual(b"/private/me", b"https://app.trusted.com")
        .unwrap();
    assert_eq!(
        res_cred.allow_origin.as_deref(),
        Some("https://app.trusted.com")
    );
    assert!(res_cred.credentials);
    assert_eq!(res_cred.expose_header.as_deref(), Some("X-One, X-Two"));
    assert_eq!(res_cred.vary, "Origin, Accept-Language");

    // Exact origin
    let res_exact = engine
        .evaluate_actual(b"/exact", b"https://exact.com")
        .unwrap();
    assert_eq!(res_exact.allow_origin.as_deref(), Some("https://exact.com"));
    assert!(!res_exact.credentials);
    assert!(res_exact.expose_header.is_none());

    // Disallowed origin on matched path emits PendingCors { allow_origin: None, vary }
    let res_denied = engine
        .evaluate_actual(b"/private/me", b"https://untrusted.com")
        .unwrap();
    assert!(res_denied.allow_origin.is_none());
    assert!(!res_denied.credentials);
    assert!(res_denied.expose_header.is_none());
    assert_eq!(res_denied.vary, "Origin, Accept-Language");
}

// ============================================================================
// Property tests (proptest)
// ============================================================================

proptest! {
    #[test]
    fn prop_origin_matcher_never_panics(origin in "\\PC*") {
        let mut exact_and_wild = OriginMatcher::default();
        exact_and_wild.add_origin("https://exact.example.com").unwrap();
        exact_and_wild.add_origin("https://*.example.com").unwrap();
        exact_and_wild.add_origin("http://*.sub.example.org:8080").unwrap();
        let _ = exact_and_wild.matches(&origin);

        let mut any_and_null = OriginMatcher::default();
        any_and_null.add_origin("*").unwrap();
        any_and_null.add_origin("null").unwrap();
        let _ = any_and_null.matches(&origin);
    }

    #[test]
    fn prop_normalize_path_never_panics_and_invariants_hold(raw in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(norm) = normalize_path(&raw) {
            let s = norm.as_str();
            prop_assert!(s.starts_with('/'));
            prop_assert!(!s.contains('\0'));
            prop_assert!(!s.contains("//"));
            for seg in s.split('/').skip(1) {
                if s != "/" {
                    prop_assert!(!seg.is_empty());
                }
                prop_assert_ne!(seg, ".");
                prop_assert_ne!(seg, "..");
            }
        }
    }

    #[test]
    fn prop_write_preflight_response_valid_framing(
        path in proptest::collection::vec(any::<u8>(), 0..128),
        origin in proptest::collection::vec(any::<u8>(), 0..128),
        acrm in proptest::collection::vec(any::<u8>(), 0..32),
        acrh in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
        req_pna in any::<bool>(),
        keep_alive in any::<bool>(),
    ) {
        let mut cfg = base_rule();
        cfg.origins = vec!["https://*.example.com".to_string(), "https://exact.test".to_string()];
        cfg.paths = vec!["/api/*".to_string()];
        cfg.headers_list = vec!["X-Custom".to_string()];
        cfg.allow_private_network = true;
        let engine = CorsEngine::from_configs(vec![cfg]).unwrap();

        let mut out = Vec::new();
        engine.write_preflight_response(
            &path,
            &origin,
            &acrm,
            acrh.as_deref(),
            req_pna,
            keep_alive,
            "Fri, 11 Dec 2026 00:00:00 GMT",
            &mut out,
        );

        prop_assert!(out.starts_with(b"HTTP/1.1 "));
        prop_assert!(out.ends_with(b"\r\n\r\n"));

        let s = std::str::from_utf8(&out);
        if let Ok(text) = s {
            prop_assert!(text.contains("\r\ndate: Fri, 11 Dec 2026 00:00:00 GMT\r\n"));
            if keep_alive {
                prop_assert!(text.contains("\r\nconnection: keep-alive\r\n"));
            } else {
                prop_assert!(text.contains("\r\nconnection: close\r\n"));
            }
            if !text.starts_with("HTTP/1.1 400 Bad Request") {
                prop_assert!(text.contains("\r\nvary: "));
            }
        }
    }
}
