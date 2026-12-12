use std::collections::{HashMap, HashSet};

// ============================================================================
// Method bitmask
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodMask(u16);

impl MethodMask {
    const GET: u16 = 1 << 0;
    const HEAD: u16 = 1 << 1;
    const POST: u16 = 1 << 2;
    const PUT: u16 = 1 << 3;
    const PATCH: u16 = 1 << 4;
    const DELETE: u16 = 1 << 5;
    const OPTIONS: u16 = 1 << 6;
    const QUERY: u16 = 1 << 7;

    const ALL_STANDARD: u16 = Self::GET
        | Self::HEAD
        | Self::POST
        | Self::PUT
        | Self::PATCH
        | Self::DELETE
        | Self::OPTIONS
        | Self::QUERY;

    pub fn from_bytes(b: &[u8]) -> Option<u16> {
        if b.eq_ignore_ascii_case(b"GET") {
            Some(Self::GET)
        } else if b.eq_ignore_ascii_case(b"HEAD") {
            Some(Self::HEAD)
        } else if b.eq_ignore_ascii_case(b"POST") {
            Some(Self::POST)
        } else if b.eq_ignore_ascii_case(b"PUT") {
            Some(Self::PUT)
        } else if b.eq_ignore_ascii_case(b"PATCH") {
            Some(Self::PATCH)
        } else if b.eq_ignore_ascii_case(b"DELETE") {
            Some(Self::DELETE)
        } else if b.eq_ignore_ascii_case(b"OPTIONS") {
            Some(Self::OPTIONS)
        } else if b.eq_ignore_ascii_case(b"QUERY") {
            Some(Self::QUERY)
        } else {
            None
        }
    }

    #[inline]
    pub fn contains_bytes(self, b: &[u8]) -> bool {
        match Self::from_bytes(b) {
            Some(bit) => (self.0 & bit) != 0,
            None => false,
        }
    }
}

// ============================================================================
// Origin Matcher: Exact HashSet + Scheme-scoped Reversed-Label Suffix Trie
// ============================================================================

#[derive(Default, Debug)]
struct LabelNode {
    children: HashMap<String, LabelNode>,
    wildcard_terminal: bool,
}

#[derive(Default, Debug)]
pub struct OriginMatcher {
    pub allow_any: bool,
    allow_null: bool,
    exact: HashSet<String>,
    wildcard_schemes: HashMap<String, LabelNode>,
}

impl OriginMatcher {
    pub fn add_origin(&mut self, raw: &str) -> Result<(), String> {
        if raw == "*" {
            self.allow_any = true;
            return Ok(());
        }
        if raw == "null" {
            self.allow_null = true;
            return Ok(());
        }

        let Some((scheme, authority)) = raw.split_once("://") else {
            return Err(format!(
                "Invalid origin pattern '{raw}': must include scheme (e.g. 'https://example.com') or be '*' / 'null'"
            ));
        };

        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            return Err(format!("Invalid origin scheme in '{raw}'"));
        }

        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
        {
            return Err(format!("Invalid origin authority in '{raw}'"));
        }

        if let Some(rest) = authority.strip_prefix("*.") {
            if rest.is_empty() || rest.contains('*') || rest.starts_with('.') || rest.ends_with('.')
            {
                return Err(format!("Invalid wildcard origin '{raw}'"));
            }
            let root = self
                .wildcard_schemes
                .entry(scheme.to_ascii_lowercase())
                .or_default();
            let mut node = root;
            for label in rest.rsplit('.') {
                if label.is_empty() {
                    return Err(format!("Invalid wildcard origin '{raw}'"));
                }
                node = node.children.entry(label.to_ascii_lowercase()).or_default();
            }
            node.wildcard_terminal = true;
        } else if authority.contains('*') {
            return Err(format!(
                "Invalid wildcard origin '{raw}': wildcard '*' is only supported as leftmost subdomain label"
            ));
        } else {
            self.exact.insert(raw.to_string());
        }

        Ok(())
    }

    #[inline]
    pub fn matches(&self, origin: &str) -> bool {
        if origin == "null" {
            return self.allow_null;
        }
        if self.allow_any {
            return true;
        }
        if self.exact.contains(origin) {
            return true;
        }
        if self.wildcard_schemes.is_empty() {
            return false;
        }
        self.matches_wildcard(origin)
    }

    fn matches_wildcard(&self, origin: &str) -> bool {
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        if authority.is_empty()
            || authority
                .bytes()
                .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b' ' | b'\t'))
        {
            return false;
        }

        let root = if scheme.bytes().all(|b| !b.is_ascii_uppercase()) {
            self.wildcard_schemes.get(scheme)
        } else {
            let lower = scheme.to_ascii_lowercase();
            self.wildcard_schemes.get(&lower)
        };
        let Some(mut node) = root else {
            return false;
        };

        let mut iter = authority.rsplit('.');
        while let Some(label) = iter.next() {
            if label.is_empty() {
                return false;
            }
            let next = if label.bytes().all(|b| !b.is_ascii_uppercase()) {
                node.children.get(label)
            } else {
                let lower = label.to_ascii_lowercase();
                node.children.get(&lower)
            };
            match next {
                Some(child) => {
                    node = child;
                    if node.wildcard_terminal {
                        let mut has_remaining = false;
                        for rem in iter {
                            if rem.is_empty() {
                                return false;
                            }
                            has_remaining = true;
                        }
                        return has_remaining;
                    }
                }
                None => return false,
            }
        }
        false
    }
}

// ============================================================================
// Path Matcher: Segment-safe, zero regex, zero ReDoS
// ============================================================================

#[derive(Debug)]
pub enum Segment {
    Literal(String),
    Param,
    Wildcard,
}

#[derive(Debug)]
pub enum PathMatcher {
    Any,
    Exact(String),
    Prefix(String),
    Segments {
        parts: Vec<Segment>,
        tail_wildcard: bool,
    },
}

impl PathMatcher {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw == "*" || raw == "/*" {
            return Ok(Self::Any);
        }

        if let Some(prefix) = raw.strip_suffix("/*") {
            if !prefix.contains('*') && !prefix.contains(':') {
                let norm = if prefix.is_empty() {
                    "/".to_string()
                } else {
                    prefix.to_string()
                };
                if norm == "/" {
                    return Ok(Self::Any);
                }
                return Ok(Self::Prefix(norm));
            }
        }

        if !raw.contains('*') && !raw.contains(':') {
            return Ok(Self::Exact(raw.to_string()));
        }

        let (base, tail_wildcard) = if let Some(stripped) = raw.strip_suffix("/*") {
            (stripped, true)
        } else {
            (raw, false)
        };

        let mut parts = Vec::new();
        for seg in base.split('/').filter(|s| !s.is_empty()) {
            if seg == "*" {
                parts.push(Segment::Wildcard);
            } else if seg.starts_with(':') && seg.len() > 1 {
                parts.push(Segment::Param);
            } else if seg.contains('*') {
                return Err(format!(
                    "Unsupported partial-segment wildcard in path '{raw}'"
                ));
            } else {
                parts.push(Segment::Literal(seg.to_string()));
            }
        }

        Ok(Self::Segments {
            parts,
            tail_wildcard,
        })
    }

    #[inline]
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => {
                if !path.starts_with(prefix.as_str()) {
                    return false;
                }
                let rest = &path.as_bytes()[prefix.len()..];
                rest.is_empty() || rest[0] == b'/'
            }
            Self::Segments {
                parts,
                tail_wildcard,
            } => {
                let mut segs = path.split('/').filter(|s| !s.is_empty());
                for expected in parts {
                    let Some(actual) = segs.next() else {
                        return false;
                    };
                    match expected {
                        Segment::Literal(lit) => {
                            if actual != lit {
                                return false;
                            }
                        }
                        Segment::Param | Segment::Wildcard => {
                            if actual.is_empty() {
                                return false;
                            }
                        }
                    }
                }
                if *tail_wildcard {
                    true
                } else {
                    segs.next().is_none()
                }
            }
        }
    }
}

// ============================================================================
// Header Policy & Path Normalization
// ============================================================================

#[derive(Debug)]
enum HeaderPolicy {
    Any,
    List(HashSet<String>),
}

impl HeaderPolicy {
    #[inline]
    fn is_safelisted(lower: &str) -> bool {
        matches!(
            lower,
            "accept" | "accept-language" | "content-language" | "content-type" | "range"
        )
    }

    fn allows(&self, acrh: &str) -> bool {
        match self {
            Self::Any => true,
            Self::List(allowed) => {
                for raw in acrh.split(',') {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let ok = if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
                        Self::is_safelisted(trimmed) || allowed.contains(trimmed)
                    } else {
                        let lower = trimmed.to_ascii_lowercase();
                        Self::is_safelisted(&lower) || allowed.contains(&lower)
                    };
                    if !ok {
                        return false;
                    }
                }
                true
            }
        }
    }
}

pub enum NormalizedPath<'a> {
    Borrowed(&'a str),
    Owned(String),
}

impl<'a> NormalizedPath<'a> {
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// Returns Err(()) on invalid traversal/UTF-8 so callers keep error paths allocation-free.
#[allow(clippy::result_unit_err)]
pub fn normalize_path<'a>(raw: &'a [u8]) -> Result<NormalizedPath<'a>, ()> {
    if raw.is_empty() {
        return Ok(NormalizedPath::Borrowed("/"));
    }

    let mut needs_slow = raw[0] != b'/';
    if !needs_slow {
        let mut prev = 0u8;
        for &b in raw {
            if b == b'%' || b == 0 || (prev == b'/' && (b == b'/' || b == b'.')) {
                needs_slow = true;
                break;
            }
            prev = b;
        }
    }

    if !needs_slow {
        return std::str::from_utf8(raw)
            .map(NormalizedPath::Borrowed)
            .map_err(|_| ());
    }

    let mut decoded = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b == 0 {
            return Err(());
        }
        if b == b'%' {
            if i + 2 >= raw.len() {
                return Err(());
            }
            let h1 = hex_val(raw[i + 1]).ok_or(())?;
            let h2 = hex_val(raw[i + 2]).ok_or(())?;
            let ch = (h1 << 4) | h2;
            if ch == 0 {
                return Err(());
            }
            decoded.push(ch);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    let decoded_str = std::str::from_utf8(&decoded).map_err(|_| ())?;
    let mut segments = Vec::new();
    for seg in decoded_str.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err(()),
            s => segments.push(s),
        }
    }

    if segments.is_empty() {
        Ok(NormalizedPath::Owned("/".to_string()))
    } else {
        let mut out = String::with_capacity(decoded_str.len());
        for seg in segments {
            out.push('/');
            out.push_str(seg);
        }
        Ok(NormalizedPath::Owned(out))
    }
}

// ============================================================================
// CORS Rule & Engine (Pre-Ruby HTTP Wire Serialization)
// ============================================================================

#[derive(Debug)]
pub struct CorsRuleConfig {
    pub origins: Vec<String>,
    pub paths: Vec<String>,
    pub methods: Option<Vec<String>>,
    pub headers_any: bool,
    pub headers_list: Vec<String>,
    pub expose: Vec<String>,
    pub max_age: Option<i64>,
    pub credentials: bool,
    pub allow_private_network: bool,
    pub vary: Vec<String>,
    pub preflight_status: u16,
}

#[derive(Debug)]
struct Rule {
    origins: OriginMatcher,
    paths: Vec<PathMatcher>,
    methods: MethodMask,
    headers: HeaderPolicy,
    credentials: bool,
    allow_private_network: bool,
    preflight_status: u16,
    methods_header: String,
    expose_header: Option<String>,
    max_age_header: String,
    vary_actual: String,
    vary_preflight: String,
}

impl Rule {
    #[inline]
    fn matches_path(&self, path: &str) -> bool {
        self.paths.iter().any(|p| p.matches(path))
    }
}

#[derive(Debug, Clone)]
pub struct PendingCors {
    pub allow_origin: Option<String>,
    pub credentials: bool,
    pub expose_header: Option<String>,
    pub vary: String,
}

#[derive(Default, Debug)]
pub struct CorsEngine {
    rules: Vec<Rule>,
}

enum PreflightOutcome<'a, 'b> {
    BadRequest,
    Deny {
        status: u16,
        vary: &'a str,
    },
    Allow {
        rule: &'a Rule,
        req_headers: Option<&'b str>,
    },
}

impl CorsEngine {
    pub fn from_configs(configs: Vec<CorsRuleConfig>) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(configs.len());
        for cfg in configs {
            if cfg.origins.is_empty() {
                return Err("CORS origins cannot be empty".to_string());
            }
            if cfg.paths.is_empty() {
                return Err("CORS paths cannot be empty".to_string());
            }

            let mut origin_matcher = OriginMatcher::default();
            for o in &cfg.origins {
                origin_matcher.add_origin(o)?;
            }
            if origin_matcher.allow_any && cfg.credentials {
                return Err(
                    "Allowing credentials for wildcard '*' origins is insecure per Fetch spec"
                        .to_string(),
                );
            }

            let mut path_matchers = Vec::with_capacity(cfg.paths.len());
            for p in &cfg.paths {
                path_matchers.push(PathMatcher::parse(p)?);
            }

            let (method_mask, methods_header) = match cfg.methods {
                None => (
                    MethodMask(MethodMask::ALL_STANDARD),
                    "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, QUERY".to_string(),
                ),
                Some(list) if list.is_empty() => (MethodMask(MethodMask::GET), "GET".to_string()),
                Some(list) => {
                    let mut mask = 0u16;
                    let mut names = Vec::with_capacity(list.len());
                    for m in list {
                        let upper = m.to_ascii_uppercase();
                        if let Some(bit) = MethodMask::from_bytes(upper.as_bytes()) {
                            mask |= bit;
                        } else {
                            return Err(format!("Unsupported HTTP method: {m}"));
                        }
                        if !names.contains(&upper) {
                            names.push(upper);
                        }
                    }
                    (MethodMask(mask), names.join(", "))
                }
            };

            let header_policy = if cfg.headers_any {
                HeaderPolicy::Any
            } else {
                let set = cfg
                    .headers_list
                    .into_iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect();
                HeaderPolicy::List(set)
            };

            let expose_header = {
                let cleaned: Vec<String> = cfg
                    .expose
                    .into_iter()
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty())
                    .collect();
                if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned.join(", "))
                }
            };

            let max_age_header = match cfg.max_age {
                Some(secs) if secs >= 0 => secs.to_string(),
                Some(_) => return Err("max_age must be non-negative".to_string()),
                None => "7200".to_string(),
            };

            let mut actual_vary = vec!["Origin".to_string()];
            for v in cfg.vary {
                let t = v.trim();
                if !t.is_empty() && !actual_vary.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    actual_vary.push(t.to_string());
                }
            }
            let vary_actual = actual_vary.join(", ");

            let mut preflight_vary = actual_vary;
            for h in [
                "Access-Control-Request-Method",
                "Access-Control-Request-Headers",
            ] {
                if !preflight_vary.iter().any(|x| x.eq_ignore_ascii_case(h)) {
                    preflight_vary.push(h.to_string());
                }
            }
            let vary_preflight = preflight_vary.join(", ");

            rules.push(Rule {
                origins: origin_matcher,
                paths: path_matchers,
                methods: method_mask,
                headers: header_policy,
                credentials: cfg.credentials,
                allow_private_network: cfg.allow_private_network,
                preflight_status: cfg.preflight_status,
                methods_header,
                expose_header,
                max_age_header,
                vary_actual,
                vary_preflight,
            });
        }

        Ok(Self { rules })
    }

    #[inline]
    pub fn has_rules(&self) -> bool {
        !self.rules.is_empty()
    }

    fn resolve_preflight<'a, 'b>(
        &'a self,
        path_bytes: &[u8],
        origin_bytes: &[u8],
        acrm_bytes: &[u8],
        acrh_bytes: Option<&'b [u8]>,
        req_pna: bool,
    ) -> PreflightOutcome<'a, 'b> {
        let Ok(norm_path) = normalize_path(path_bytes) else {
            return PreflightOutcome::BadRequest;
        };
        let Ok(origin_str) = std::str::from_utf8(origin_bytes) else {
            return PreflightOutcome::BadRequest;
        };
        let req_headers = acrh_bytes
            .filter(|b| !b.is_empty())
            .and_then(|b| std::str::from_utf8(b).ok());

        let path = norm_path.as_str();
        let mut first_path_rule: Option<&Rule> = None;

        for rule in &self.rules {
            if !rule.matches_path(path) {
                continue;
            }
            if first_path_rule.is_none() {
                first_path_rule = Some(rule);
            }
            if !rule.origins.matches(origin_str) {
                continue;
            }
            if !rule.methods.contains_bytes(acrm_bytes)
                || req_headers.is_some_and(|acrh| !rule.headers.allows(acrh))
                || (req_pna && !rule.allow_private_network)
            {
                return PreflightOutcome::Deny {
                    status: rule.preflight_status,
                    vary: &rule.vary_preflight,
                };
            }
            return PreflightOutcome::Allow { rule, req_headers };
        }

        match first_path_rule {
            Some(r) => PreflightOutcome::Deny {
                status: r.preflight_status,
                vary: &r.vary_preflight,
            },
            None => PreflightOutcome::Deny {
                status: 204,
                vary: "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            },
        }
    }

    /// Evaluates a CORS preflight request and returns `(status, headers)` for H2/H3 serialization.
    pub fn evaluate_preflight_headers(
        &self,
        path_bytes: &[u8],
        origin_bytes: &[u8],
        acrm_bytes: &[u8],
        acrh_bytes: Option<&[u8]>,
        req_pna: bool,
    ) -> (u16, Vec<(String, String)>) {
        match self.resolve_preflight(path_bytes, origin_bytes, acrm_bytes, acrh_bytes, req_pna) {
            PreflightOutcome::BadRequest => (400, vec![("content-length".into(), "0".into())]),
            PreflightOutcome::Deny { status, vary } => (
                status,
                vec![
                    ("vary".into(), vary.to_string()),
                    ("content-length".into(), "0".into()),
                ],
            ),
            PreflightOutcome::Allow { rule, req_headers } => {
                let origin_hdr = if rule.origins.allow_any && !rule.credentials {
                    "*".to_string()
                } else {
                    String::from_utf8_lossy(origin_bytes).into_owned()
                };
                let mut hdrs = vec![
                    ("access-control-allow-origin".into(), origin_hdr),
                    (
                        "access-control-allow-methods".into(),
                        rule.methods_header.clone(),
                    ),
                ];
                if let Some(acrh) = req_headers {
                    hdrs.push(("access-control-allow-headers".into(), acrh.to_string()));
                }
                if rule.credentials {
                    hdrs.push(("access-control-allow-credentials".into(), "true".into()));
                }
                if req_pna && rule.allow_private_network {
                    hdrs.push(("access-control-allow-private-network".into(), "true".into()));
                }
                hdrs.push(("access-control-max-age".into(), rule.max_age_header.clone()));
                hdrs.push(("vary".into(), rule.vary_preflight.clone()));
                hdrs.push(("content-length".into(), "0".into()));
                (rule.preflight_status, hdrs)
            }
        }
    }

    /// Evaluates a CORS preflight request and writes a complete HTTP/1.1 response directly into `out`.
    /// Zero Ruby allocations, zero GVL interaction.
    #[allow(clippy::too_many_arguments)]
    pub fn write_preflight_response(
        &self,
        path_bytes: &[u8],
        origin_bytes: &[u8],
        acrm_bytes: &[u8],
        acrh_bytes: Option<&[u8]>,
        req_pna: bool,
        keep_alive: bool,
        date_str: &str,
        out: &mut Vec<u8>,
    ) {
        match self.resolve_preflight(path_bytes, origin_bytes, acrm_bytes, acrh_bytes, req_pna) {
            PreflightOutcome::BadRequest => {
                write_preflight_head(400, keep_alive, date_str, out);
                out.extend_from_slice(b"\r\n");
            }
            PreflightOutcome::Deny { status, vary } => {
                write_preflight_deny(status, vary, keep_alive, date_str, out);
            }
            PreflightOutcome::Allow { rule, req_headers } => {
                write_preflight_head(rule.preflight_status, keep_alive, date_str, out);
                out.extend_from_slice(b"access-control-allow-origin: ");
                if rule.origins.allow_any && !rule.credentials {
                    out.extend_from_slice(b"*");
                } else {
                    out.extend_from_slice(origin_bytes);
                }
                out.extend_from_slice(b"\r\naccess-control-allow-methods: ");
                out.extend_from_slice(rule.methods_header.as_bytes());
                if let Some(acrh) = req_headers {
                    out.extend_from_slice(b"\r\naccess-control-allow-headers: ");
                    out.extend_from_slice(acrh.as_bytes());
                }
                if rule.credentials {
                    out.extend_from_slice(b"\r\naccess-control-allow-credentials: true");
                }
                if req_pna && rule.allow_private_network {
                    out.extend_from_slice(b"\r\naccess-control-allow-private-network: true");
                }
                out.extend_from_slice(b"\r\naccess-control-max-age: ");
                out.extend_from_slice(rule.max_age_header.as_bytes());
                out.extend_from_slice(b"\r\nvary: ");
                out.extend_from_slice(rule.vary_preflight.as_bytes());
                out.extend_from_slice(b"\r\n\r\n");
            }
        }
    }

    pub fn evaluate_actual(&self, path_bytes: &[u8], origin_bytes: &[u8]) -> Option<PendingCors> {
        if self.rules.is_empty() || origin_bytes.is_empty() {
            return None;
        }
        let Ok(norm_path) = normalize_path(path_bytes) else {
            return None;
        };
        let Ok(origin_str) = std::str::from_utf8(origin_bytes) else {
            return None;
        };
        let path = norm_path.as_str();
        let mut first_path_rule: Option<&Rule> = None;

        for rule in &self.rules {
            if !rule.matches_path(path) {
                continue;
            }
            if first_path_rule.is_none() {
                first_path_rule = Some(rule);
            }
            if rule.origins.matches(origin_str) {
                let allow_origin = if rule.origins.allow_any && !rule.credentials {
                    "*".to_string()
                } else {
                    origin_str.to_string()
                };
                return Some(PendingCors {
                    allow_origin: Some(allow_origin),
                    credentials: rule.credentials,
                    expose_header: rule.expose_header.clone(),
                    vary: rule.vary_actual.clone(),
                });
            }
        }

        first_path_rule.map(|rule| PendingCors {
            allow_origin: None,
            credentials: false,
            expose_header: None,
            vary: rule.vary_actual.clone(),
        })
    }
}

#[inline]
fn write_preflight_head(status: u16, keep_alive: bool, date_str: &str, out: &mut Vec<u8>) {
    match status {
        204 => out.extend_from_slice(b"HTTP/1.1 204 No Content\r\ndate: "),
        200 => out.extend_from_slice(b"HTTP/1.1 200 OK\r\ndate: "),
        400 => out.extend_from_slice(b"HTTP/1.1 400 Bad Request\r\ndate: "),
        _ => {
            out.extend_from_slice(b"HTTP/1.1 ");
            let mut buf = itoa::Buffer::new();
            out.extend_from_slice(buf.format(status).as_bytes());
            out.extend_from_slice(b" OK\r\ndate: ");
        }
    }
    out.extend_from_slice(date_str.as_bytes());
    if keep_alive {
        out.extend_from_slice(b"\r\nconnection: keep-alive\r\n");
    } else {
        out.extend_from_slice(b"\r\nconnection: close\r\n");
    }
    if status != 204 {
        out.extend_from_slice(b"content-length: 0\r\n");
    }
}

#[inline]
fn write_preflight_deny(
    status: u16,
    vary: &str,
    keep_alive: bool,
    date_str: &str,
    out: &mut Vec<u8>,
) {
    write_preflight_head(status, keep_alive, date_str, out);
    out.extend_from_slice(b"vary: ");
    out.extend_from_slice(vary.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
}
