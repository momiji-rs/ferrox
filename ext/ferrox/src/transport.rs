use mio::event::Source;
use mio::{Interest, Registry, Token};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::sync::Arc;

pub enum Listener {
    Tcp(mio::net::TcpListener),
    #[cfg(unix)]
    Unix(mio::net::UnixListener),
}

impl Listener {
    pub fn accept(&self) -> io::Result<(RawStream, Option<std::net::IpAddr>)> {
        match self {
            Listener::Tcp(l) => l
                .accept()
                .map(|(s, addr)| (RawStream::Tcp(s), Some(addr.ip().to_canonical()))),
            #[cfg(unix)]
            Listener::Unix(l) => l.accept().map(|(s, _)| (RawStream::Unix(s), None)),
        }
    }

    #[cfg(unix)]
    pub fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        match self {
            Listener::Tcp(l) => l.as_raw_fd(),
            Listener::Unix(l) => l.as_raw_fd(),
        }
    }
}

impl Source for Listener {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            Listener::Tcp(l) => l.register(registry, token, interests),
            #[cfg(unix)]
            Listener::Unix(l) => l.register(registry, token, interests),
        }
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            Listener::Tcp(l) => l.reregister(registry, token, interests),
            #[cfg(unix)]
            Listener::Unix(l) => l.reregister(registry, token, interests),
        }
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        match self {
            Listener::Tcp(l) => l.deregister(registry),
            #[cfg(unix)]
            Listener::Unix(l) => l.deregister(registry),
        }
    }
}

pub enum RawStream {
    Tcp(mio::net::TcpStream),
    #[cfg(unix)]
    Unix(mio::net::UnixStream),
}

impl RawStream {
    #[inline]
    pub fn set_nodelay(&self, nodelay: bool) {
        match self {
            RawStream::Tcp(s) => {
                let _ = s.set_nodelay(nodelay);
            }
            #[cfg(unix)]
            RawStream::Unix(_) => {}
        }
    }

    #[inline]
    pub fn shutdown_write(&self) {
        match self {
            RawStream::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            #[cfg(unix)]
            RawStream::Unix(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    }
}

impl Read for RawStream {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            RawStream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            RawStream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for RawStream {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            RawStream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            RawStream::Unix(s) => s.write(buf),
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            RawStream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            RawStream::Unix(s) => s.flush(),
        }
    }
}

impl Source for RawStream {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            RawStream::Tcp(s) => s.register(registry, token, interests),
            #[cfg(unix)]
            RawStream::Unix(s) => s.register(registry, token, interests),
        }
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            RawStream::Tcp(s) => s.reregister(registry, token, interests),
            #[cfg(unix)]
            RawStream::Unix(s) => s.reregister(registry, token, interests),
        }
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        match self {
            RawStream::Tcp(s) => s.deregister(registry),
            #[cfg(unix)]
            RawStream::Unix(s) => s.deregister(registry),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthMode {
    None,
    Optional,
    Required,
}
pub enum ConnStream {
    Plain(RawStream),
    Tls {
        io: RawStream,
        tls: Box<ServerConnection>,
    },
}

impl ConnStream {
    #[inline]
    pub fn is_tls(&self) -> bool {
        matches!(self, ConnStream::Tls { .. })
    }

    #[inline]
    pub fn wants_write(&self) -> bool {
        match self {
            ConnStream::Plain(_) => false,
            ConnStream::Tls { tls, .. } => tls.wants_write(),
        }
    }

    #[inline]
    pub fn is_handshaking(&self) -> bool {
        match self {
            ConnStream::Plain(_) => false,
            ConnStream::Tls { tls, .. } => tls.is_handshaking(),
        }
    }

    #[inline]
    pub fn negotiated_h2(&self) -> bool {
        match self {
            ConnStream::Plain(_) => false,
            ConnStream::Tls { tls, .. } => {
                !tls.is_handshaking() && tls.alpn_protocol() == Some(b"h2")
            }
        }
    }

    pub fn send_close_notify(&mut self) {
        if let ConnStream::Tls { io, tls } = self {
            if !tls.is_handshaking() {
                tls.send_close_notify();
                let _ = tls.write_tls(io);
            }
        }
    }

    #[inline]
    pub fn has_verified_client_cert(&self) -> bool {
        match self {
            ConnStream::Plain(_) => false,
            ConnStream::Tls { tls, .. } => {
                !tls.is_handshaking() && tls.peer_certificates().is_some_and(|c| !c.is_empty())
            }
        }
    }

    #[inline]
    fn flush_tls_pair(io: &mut RawStream, tls: &mut ServerConnection) -> io::Result<bool> {
        while tls.wants_write() {
            match tls.write_tls(io) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "tls write_tls returned 0",
                    ))
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    #[inline]
    pub fn flush_tls(&mut self) -> io::Result<bool> {
        match self {
            ConnStream::Plain(_) => Ok(true),
            ConnStream::Tls { io, tls } => Self::flush_tls_pair(io, tls),
        }
    }

    pub fn into_tls(
        mut self,
        tls_cfg: Arc<ServerConfig>,
        prefixed_bytes: &[u8],
    ) -> Result<Self, (Self, io::Error)> {
        let mut tls = match ServerConnection::new(tls_cfg) {
            Ok(c) => c,
            Err(e) => return Err((self, io::Error::new(ErrorKind::InvalidData, e))),
        };
        if !prefixed_bytes.is_empty() {
            let mut cursor = io::Cursor::new(prefixed_bytes);
            while (cursor.position() as usize) < prefixed_bytes.len() {
                match tls.read_tls(&mut cursor) {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Err(e) = tls.process_new_packets() {
                            return Err((self, io::Error::new(ErrorKind::InvalidData, e)));
                        }
                    }
                    Err(e) => return Err((self, e)),
                }
            }
        }
        match self {
            ConnStream::Plain(ref mut raw) => {
                if let Err(e) = Self::flush_tls_pair(raw, &mut tls) {
                    return Err((self, e));
                }
            }
            ConnStream::Tls { .. } => {
                return Err((
                    self,
                    io::Error::new(ErrorKind::InvalidInput, "stream is already TLS"),
                ));
            }
        }
        let ConnStream::Plain(io) = self else {
            unreachable!()
        };
        Ok(ConnStream::Tls {
            io,
            tls: Box::new(tls),
        })
    }

    pub fn shutdown_write(&mut self) {
        match self {
            ConnStream::Plain(io) => io.shutdown_write(),
            ConnStream::Tls { io, tls } => {
                tls.send_close_notify();
                let _ = Self::flush_tls_pair(io, tls);
                io.shutdown_write();
            }
        }
    }

    #[inline]
    pub fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ConnStream::Plain(io) => io.read(buf),
            ConnStream::Tls { io, tls } => {
                match tls.reader().read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }

                loop {
                    match tls.read_tls(io) {
                        Ok(0) => return Ok(0),
                        Ok(_) => {
                            tls.process_new_packets()
                                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
                            Self::flush_tls_pair(io, tls)?;
                            match tls.reader().read(buf) {
                                Ok(n) => return Ok(n),
                                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                                Err(e) => return Err(e),
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            Self::flush_tls_pair(io, tls)?;
                            return Err(io::Error::from(ErrorKind::WouldBlock));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    #[inline]
    pub fn write_plain(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            ConnStream::Plain(io) => io.write(buf),
            ConnStream::Tls { io, tls } => {
                if buf.is_empty() {
                    Self::flush_tls_pair(io, tls)?;
                    return Ok(0);
                }
                let n = tls.writer().write(buf)?;
                Self::flush_tls_pair(io, tls)?;
                Ok(n)
            }
        }
    }

    pub fn sendfile_chunk(
        &mut self,
        file: &File,
        offset: &mut u64,
        remaining: &mut u64,
    ) -> io::Result<bool> {
        #[cfg(target_os = "macos")]
        if let ConnStream::Plain(RawStream::Tcp(ref tcp)) = self {
            while *remaining > 0 {
                let mut len = (*remaining).min(i64::MAX as u64) as libc::off_t;
                let ret = unsafe {
                    libc::sendfile(
                        file.as_raw_fd(),
                        tcp.as_raw_fd(),
                        *offset as libc::off_t,
                        &mut len,
                        std::ptr::null_mut(),
                        0,
                    )
                };
                if len > 0 {
                    let sent = len as u64;
                    *offset += sent;
                    *remaining = remaining.saturating_sub(sent);
                }
                if ret == 0 {
                    if *remaining == 0 {
                        return Ok(true);
                    }
                    if len == 0 {
                        return Err(io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "sendfile reached EOF",
                        ));
                    }
                    continue;
                }
                let err = io::Error::last_os_error();
                match err.kind() {
                    ErrorKind::WouldBlock => return Ok(false),
                    ErrorKind::Interrupted => continue,
                    _ => return Err(err),
                }
            }
            return Ok(true);
        }

        #[cfg(target_os = "linux")]
        if let ConnStream::Plain(RawStream::Tcp(ref tcp)) = self {
            while *remaining > 0 {
                let mut off = *offset as libc::off_t;
                let count = (*remaining).min(usize::MAX as u64) as usize;
                let n =
                    unsafe { libc::sendfile(tcp.as_raw_fd(), file.as_raw_fd(), &mut off, count) };
                if n > 0 {
                    let sent = n as u64;
                    *offset = off as u64;
                    *remaining = remaining.saturating_sub(sent);
                    continue;
                }
                if n == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "sendfile reached EOF",
                    ));
                }
                let err = io::Error::last_os_error();
                match err.kind() {
                    ErrorKind::WouldBlock => return Ok(false),
                    ErrorKind::Interrupted => continue,
                    _ => return Err(err),
                }
            }
            return Ok(true);
        }

        // Fallback path for TLS, Unix domain sockets, or other platforms.
        let mut buf = [0u8; 32 * 1024];
        while *remaining > 0 {
            let to_read = (*remaining as usize).min(buf.len());
            #[cfg(unix)]
            let n = file.read_at(&mut buf[..to_read], *offset)?;
            #[cfg(not(unix))]
            let n = {
                use std::io::Seek;
                let mut f = file;
                f.seek(io::SeekFrom::Start(*offset))?;
                f.read(&mut buf[..to_read])?
            };
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "sendfile fallback reached EOF",
                ));
            }
            let mut pos = 0usize;
            while pos < n {
                match self.write_plain(&buf[pos..n]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            ErrorKind::WriteZero,
                            "sendfile write_plain returned 0",
                        ))
                    }
                    Ok(w) => {
                        pos += w;
                        *offset += w as u64;
                        *remaining = remaining.saturating_sub(w as u64);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        self.flush_tls()
    }

    #[cfg(unix)]
    pub fn into_hijacked_fd(self) -> io::Result<(i32, bool)> {
        match self {
            ConnStream::Plain(raw) => {
                let (raw_fd, is_unix) = match &raw {
                    RawStream::Tcp(s) => (s.as_raw_fd(), false),
                    RawStream::Unix(s) => (s.as_raw_fd(), true),
                };
                let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
                if dup_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
                if flags >= 0 {
                    let _ =
                        unsafe { libc::fcntl(dup_fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
                }
                drop(raw);
                Ok((dup_fd, is_unix))
            }
            ConnStream::Tls { .. } => Err(io::Error::new(
                ErrorKind::Unsupported,
                "full rack.hijack is not supported on TLS connections",
            )),
        }
    }
}

impl Source for ConnStream {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            ConnStream::Plain(io) => io.register(registry, token, interests),
            ConnStream::Tls { io, .. } => io.register(registry, token, interests),
        }
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            ConnStream::Plain(io) => io.reregister(registry, token, interests),
            ConnStream::Tls { io, .. } => io.reregister(registry, token, interests),
        }
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        match self {
            ConnStream::Plain(io) => io.deregister(registry),
            ConnStream::Tls { io, .. } => io.deregister(registry),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TlsCertPair {
    pub cert_path: String,
    pub key_path: String,
    pub hostnames: Vec<String>,
}

#[derive(Debug)]
struct SniCertResolver {
    default: Arc<CertifiedKey>,
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: Vec<(String, Arc<CertifiedKey>)>,
}

impl SniCertResolver {
    fn normalize_hostname(raw: &str) -> Result<(bool, String), String> {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err("SNI hostname cannot be empty".to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("*.") {
            if rest.is_empty() || rest.contains('*') || rest.starts_with('.') {
                return Err(format!("Invalid wildcard SNI hostname: {raw}"));
            }
            Ok((true, format!(".{rest}")))
        } else {
            if trimmed.contains('*') {
                return Err(format!(
                    "Wildcard '*' is only permitted as leftmost label in SNI hostname: {raw}"
                ));
            }
            Ok((false, trimmed))
        }
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let normalized = sni.trim_end_matches('.').to_ascii_lowercase();
            if let Some(ck) = self.exact.get(&normalized) {
                return Some(Arc::clone(ck));
            }
            for (suffix, ck) in &self.wildcards {
                if let Some(prefix) = normalized.strip_suffix(suffix.as_str()) {
                    if !prefix.is_empty() && !prefix.contains('.') {
                        return Some(Arc::clone(ck));
                    }
                }
            }
        }
        Some(Arc::clone(&self.default))
    }
}

fn load_pem_certs_and_key<'a>(
    cert_path: &str,
    key_path: &str,
) -> Result<
    (
        Vec<CertificateDer<'a>>,
        rustls::pki_types::PrivateKeyDer<'a>,
    ),
    String,
> {
    let cert_file =
        File::open(cert_path).map_err(|e| format!("Failed to open tls_cert {cert_path}: {e}"))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse tls_cert {cert_path}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("No certificates found in tls_cert {cert_path}"));
    }

    let key_file =
        File::open(key_path).map_err(|e| format!("Failed to open tls_key {key_path}: {e}"))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("Failed to parse tls_key {key_path}: {e}"))?
        .ok_or_else(|| format!("No private key found in tls_key {key_path}"))?;

    Ok((certs, key))
}

fn load_certified_key(
    cert_path: &str,
    key_path: &str,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, String> {
    let (certs, key) = load_pem_certs_and_key(cert_path, key_path)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("TLS certificate/key mismatch ({cert_path}): {e}"))?;
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match()
        .map_err(|e| format!("TLS certificate/key mismatch ({cert_path}): {e}"))?;
    Ok(Arc::new(ck))
}

#[allow(deprecated)]
pub fn load_tls_config_with_sni(
    cert_path: &str,
    key_path: &str,
    sni_certs: &[TlsCertPair],
    ca_path: Option<&str>,
    client_auth: ClientAuthMode,
) -> Result<Arc<ServerConfig>, String> {
    load_tls_config_with_sni_alpn(
        cert_path,
        key_path,
        sni_certs,
        ca_path,
        client_auth,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        false,
    )
}

#[allow(deprecated)]
pub fn load_h3_tls_config_with_sni(
    cert_path: &str,
    key_path: &str,
    sni_certs: &[TlsCertPair],
    ca_path: Option<&str>,
    client_auth: ClientAuthMode,
) -> Result<Arc<ServerConfig>, String> {
    load_tls_config_with_sni_alpn(
        cert_path,
        key_path,
        sni_certs,
        ca_path,
        client_auth,
        vec![b"h3".to_vec()],
        true,
    )
}

#[allow(deprecated)]
pub fn load_tls_config_with_sni_alpn(
    cert_path: &str,
    key_path: &str,
    sni_certs: &[TlsCertPair],
    ca_path: Option<&str>,
    client_auth: ClientAuthMode,
    alpn_protocols: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(default_provider());
    let base_builder = ServerConfig::builder_with_provider(Arc::clone(&provider));
    let base = if tls13_only {
        base_builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("TLS 1.3 protocol config failed: {e}"))?
    } else {
        base_builder
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config failed: {e}"))?
    };

    let wants_certs = match client_auth {
        ClientAuthMode::None => base.with_no_client_auth(),
        ClientAuthMode::Optional | ClientAuthMode::Required => {
            let ca = ca_path.filter(|p| !p.is_empty()).ok_or_else(|| {
                "tls_ca is required when tls_verify_client is enabled".to_string()
            })?;
            let ca_file = File::open(ca).map_err(|e| format!("Failed to open tls_ca {ca}: {e}"))?;
            let mut ca_reader = BufReader::new(ca_file);
            let ca_certs: Vec<_> = rustls_pemfile::certs(&mut ca_reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Failed to parse tls_ca {ca}: {e}"))?;
            if ca_certs.is_empty() {
                return Err(format!("No CA certificates found in tls_ca {ca}"));
            }
            let mut roots = RootCertStore::empty();
            for cert in ca_certs {
                roots
                    .add(cert)
                    .map_err(|e| format!("Invalid CA certificate in tls_ca {ca}: {e}"))?;
            }
            let mut verifier_builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
            if client_auth == ClientAuthMode::Optional {
                verifier_builder = verifier_builder.allow_unauthenticated();
            }
            let verifier = verifier_builder
                .build()
                .map_err(|e| format!("Failed to build client cert verifier: {e}"))?;
            base.with_client_cert_verifier(verifier)
        }
    };

    let mut config = if sni_certs.is_empty() {
        let (certs, key) = load_pem_certs_and_key(cert_path, key_path)?;
        wants_certs
            .with_single_cert(certs, key)
            .map_err(|e| format!("TLS certificate/key mismatch: {e}"))?
    } else {
        let default = load_certified_key(cert_path, key_path, &provider)?;
        let mut exact = HashMap::new();
        let mut wildcards = Vec::new();
        for pair in sni_certs {
            let ck = load_certified_key(&pair.cert_path, &pair.key_path, &provider)?;
            if pair.hostnames.is_empty() {
                return Err("SNI certificate entry requires at least one hostname".to_string());
            }
            for raw_host in &pair.hostnames {
                let (is_wildcard, pattern) = SniCertResolver::normalize_hostname(raw_host)?;
                if is_wildcard {
                    if !wildcards.iter().any(|(existing, _)| existing == &pattern) {
                        wildcards.push((pattern, Arc::clone(&ck)));
                    }
                } else {
                    exact.insert(pattern, Arc::clone(&ck));
                }
            }
        }
        let resolver = Arc::new(SniCertResolver {
            default,
            exact,
            wildcards,
        });
        wants_certs.with_cert_resolver(resolver)
    };

    config.alpn_protocols = alpn_protocols;

    Ok(Arc::new(config))
}
