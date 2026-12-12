use bytes::{Bytes, BytesMut};
use ferrox_core::h3::{
    encode_client_trailers_frame, encode_control_stream_init, encode_data_frame,
    encode_request_headers_frame, H3ClientFrame, H3ClientStreamParser, H3_NO_ERROR,
};
use magnus::{prelude::*, DataTypeFunctions, Error, RArray, RHash, Ruby, TypedData, Value};
use parking_lot::Mutex;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event, StreamEvent, StreamId, TransportConfig, VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

struct StreamRespState {
    parser: H3ClientStreamParser,
    early_hints: Vec<Vec<(String, String)>>,
    status: Option<u16>,
    headers: Vec<(String, String)>,
    headers_delivered: bool,
    body_chunks: Vec<Vec<u8>>,
    trailers: Option<Vec<(String, String)>>,
    ended: bool,
    reset: bool,
}

impl StreamRespState {
    fn new() -> Self {
        Self {
            parser: H3ClientStreamParser::new(),
            early_hints: Vec::new(),
            status: None,
            headers: Vec::new(),
            headers_delivered: false,
            body_chunks: Vec::new(),
            trailers: None,
            ended: false,
            reset: false,
        }
    }
}

struct ClientInner {
    socket: UdpSocket,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    control_stream: Option<StreamId>,
    connected: bool,
    closed: bool,
    streams: HashMap<u64, StreamRespState>,
    tx_buf: Vec<u8>,
}

impl ClientInner {
    fn flush_transmits(&mut self, now: Instant) {
        loop {
            self.tx_buf.clear();
            let Some(tr) = self.conn.poll_transmit(now, 1, &mut self.tx_buf) else {
                break;
            };
            let len = tr.size.min(self.tx_buf.len());
            let _ = self.socket.send(&self.tx_buf[..len]);
        }
    }

    fn wait_and_recv(&mut self, max_wait: Duration) -> Result<(), String> {
        let mut tmp = [0u8; 65_536];
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = self.socket.as_raw_fd();
            let ms = max_wait.as_millis().clamp(1, 50) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe {
                let _ = libc::poll(&mut pfd, 1, ms);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = max_wait;
        }

        loop {
            match self.socket.recv_from(&mut tmp) {
                Ok((n, remote)) => {
                    let now = Instant::now();
                    let data = BytesMut::from(&tmp[..n]);
                    let mut tx = Vec::new();
                    let ev_opt = self.endpoint.handle(now, remote, None, None, data, &mut tx);
                    if !tx.is_empty() {
                        let _ = self.socket.send(&tx);
                    }
                    if let Some(DatagramEvent::ConnectionEvent(ch, ce)) = ev_opt {
                        if ch == self.handle {
                            self.conn.handle_event(ce);
                        }
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("UDP recv failed: {e}")),
            }
        }
        Ok(())
    }

    fn pump_once(&mut self, wait_budget: Duration) -> Result<(), String> {
        let now = Instant::now();
        if let Some(deadline) = self.conn.poll_timeout() {
            if deadline <= now {
                self.conn.handle_timeout(now);
            }
        }

        while let Some(ev) = self.conn.poll_endpoint_events() {
            if let Some(ce) = self.endpoint.handle_event(self.handle, ev) {
                self.conn.handle_event(ce);
            }
        }

        let mut readable = Vec::new();
        while let Some(ev) = self.conn.poll() {
            match ev {
                Event::Connected => {
                    self.connected = true;
                    if self.control_stream.is_none() {
                        if let Some(csid) = self.conn.streams().open(Dir::Uni) {
                            self.control_stream = Some(csid);
                            let init = encode_control_stream_init();
                            let _ = self.conn.send_stream(csid).write(&init);
                        }
                    }
                }
                Event::ConnectionLost { reason } => {
                    self.closed = true;
                    for st in self.streams.values_mut() {
                        st.reset = true;
                        st.ended = true;
                    }
                    return Err(format!("QUIC connection lost: {reason}"));
                }
                Event::Stream(StreamEvent::Opened { dir }) => {
                    while let Some(sid) = self.conn.streams().accept(dir) {
                        readable.push(sid);
                    }
                }
                Event::Stream(StreamEvent::Readable { id }) => {
                    readable.push(id);
                }
                Event::Stream(StreamEvent::Stopped { id, .. }) => {
                    if let Some(st) = self.streams.get_mut(&u64::from(id)) {
                        st.reset = true;
                        st.ended = true;
                    }
                }
                Event::HandshakeDataReady
                | Event::Stream(StreamEvent::Writable { .. })
                | Event::Stream(StreamEvent::Available { .. })
                | Event::Stream(StreamEvent::Finished { .. })
                | Event::DatagramReceived
                | Event::DatagramsUnblocked => {}
            }
        }

        for sid in readable {
            let is_uni = sid.dir() == Dir::Uni;
            let mut frames_in = Vec::new();
            let mut saw_reset = false;
            {
                let mut recv = self.conn.recv_stream(sid);
                if let Ok(mut chunks) = recv.read(true) {
                    loop {
                        match chunks.next(16_384) {
                            Ok(Some(c)) => {
                                if !is_uni && !c.bytes.is_empty() {
                                    frames_in.push((c.bytes.to_vec(), false));
                                }
                            }
                            Ok(None) => {
                                if !is_uni {
                                    frames_in.push((Vec::new(), true));
                                }
                                break;
                            }
                            Err(quinn_proto::ReadError::Blocked) => {
                                let _ = chunks.finalize();
                                break;
                            }
                            Err(quinn_proto::ReadError::Reset(_)) => {
                                saw_reset = true;
                                let _ = chunks.finalize();
                                break;
                            }
                        }
                    }
                };
            }

            if !is_uni {
                let sid_u64 = u64::from(sid);
                if saw_reset {
                    if let Some(st) = self.streams.get_mut(&sid_u64) {
                        st.reset = true;
                        st.ended = true;
                    }
                    continue;
                }
                if let Some(st) = self.streams.get_mut(&sid_u64) {
                    for (chunk, fin) in frames_in {
                        let mut parsed = Vec::new();
                        st.parser
                            .feed(&chunk, fin, &mut parsed)
                            .map_err(|code| format!("H3 client parse error 0x{code:x}"))?;
                        for pf in parsed {
                            match pf {
                                H3ClientFrame::EarlyHints(h) => st.early_hints.push(h),
                                H3ClientFrame::Headers { status, headers } => {
                                    st.status = Some(status);
                                    st.headers = headers;
                                }
                                H3ClientFrame::Data(d) => st.body_chunks.push(d),
                                H3ClientFrame::Trailers(t) => st.trailers = Some(t),
                            }
                        }
                        if fin {
                            st.ended = true;
                        }
                    }
                }
            }
        }

        self.flush_transmits(Instant::now());
        if wait_budget > Duration::ZERO {
            self.wait_and_recv(wait_budget)?;
            // Immediately process received packets
            let now2 = Instant::now();
            while let Some(ev) = self.conn.poll_endpoint_events() {
                if let Some(ce) = self.endpoint.handle_event(self.handle, ev) {
                    self.conn.handle_event(ce);
                }
            }
            self.flush_transmits(now2);
        }
        Ok(())
    }

    fn pump_until_connected(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        self.flush_transmits(Instant::now());
        while !self.connected {
            if Instant::now() >= deadline {
                return Err("QUIC handshake timeout".to_string());
            }
            self.pump_once(Duration::from_millis(5))?;
        }
        Ok(())
    }

    fn open_request_stream(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        trailers: Option<&[(String, String)]>,
        fin: bool,
    ) -> Result<u64, String> {
        let authority = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("127.0.0.1");
        let extra_hdrs: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        let sid = self
            .conn
            .streams()
            .open(Dir::Bi)
            .ok_or_else(|| "QUIC bidi streams exhausted".to_string())?;
        let sid_u64 = u64::from(sid);
        self.streams.insert(sid_u64, StreamRespState::new());

        let mut wire = Vec::with_capacity(256 + body.map_or(0, |b| b.len()));
        encode_request_headers_frame(method, path, "https", authority, &extra_hdrs, &mut wire);
        if let Some(b) = body {
            if !b.is_empty() {
                encode_data_frame(b, &mut wire);
            }
        }
        if let Some(tr) = trailers {
            if !tr.is_empty() {
                encode_client_trailers_frame(tr, &mut wire);
            }
        }

        self.write_stream_blocking(sid, &wire, fin)?;
        Ok(sid_u64)
    }

    fn write_stream_blocking(
        &mut self,
        sid: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<(), String> {
        let mut offset = 0usize;
        let deadline = Instant::now() + Duration::from_secs(10);
        while offset < data.len() {
            if Instant::now() >= deadline {
                return Err("QUIC send stream timeout".to_string());
            }
            let write_res = self.conn.send_stream(sid).write(&data[offset..]);
            match write_res {
                Ok(n) if n > 0 => offset += n,
                Ok(_) | Err(quinn_proto::WriteError::Blocked) => {
                    self.flush_transmits(Instant::now());
                    self.pump_once(Duration::from_millis(2))?;
                }
                Err(e) => return Err(format!("QUIC write failed: {e}")),
            }
        }
        if fin {
            let _ = self.conn.send_stream(sid).finish();
        }
        self.flush_transmits(Instant::now());
        Ok(())
    }
}

#[derive(TypedData)]
#[magnus(class = "Ferrox::Native::H3Client", free_immediately, size)]
pub struct NativeH3Client {
    inner: Mutex<ClientInner>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativeH3Client>();
};

impl DataTypeFunctions for NativeH3Client {
    fn size(&self) -> usize {
        std::mem::size_of::<Self>() + 65_536
    }
}

impl Drop for NativeH3Client {
    fn drop(&mut self) {
        if let Some(mut guard) = self.inner.try_lock() {
            if !guard.closed {
                guard.closed = true;
                guard.conn.close(
                    Instant::now(),
                    VarInt::try_from(H3_NO_ERROR).unwrap_or_default(),
                    Bytes::from_static(b"client drop"),
                );
                guard.flush_transmits(Instant::now());
            }
        }
    }
}

fn load_ca_roots(ca_path: &str) -> Result<RootCertStore, String> {
    let f = File::open(ca_path).map_err(|e| format!("Failed to open ca {ca_path}: {e}"))?;
    let mut reader = BufReader::new(f);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse ca {ca_path}: {e}"))?;
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| format!("Invalid CA cert in {ca_path}: {e}"))?;
    }
    Ok(roots)
}

fn load_client_cert_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cf = File::open(cert_path).map_err(|e| format!("Failed to open cert {cert_path}: {e}"))?;
    let mut cr = BufReader::new(cf);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cr)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse cert {cert_path}: {e}"))?;
    let kf = File::open(key_path).map_err(|e| format!("Failed to open key {key_path}: {e}"))?;
    let mut kr = BufReader::new(kf);
    let key = rustls_pemfile::private_key(&mut kr)
        .map_err(|e| format!("Failed to parse key {key_path}: {e}"))?
        .ok_or_else(|| format!("No private key found in {key_path}"))?;
    Ok((certs, key))
}

fn hash_opt(ruby: &Ruby, h: RHash, name: &str) -> Option<Value> {
    let sym = ruby.to_symbol(name);
    if let Some(v) = h.get(sym) {
        if !v.is_nil() {
            return Some(v);
        }
    }
    if let Some(v) = h.get(ruby.str_new(name)) {
        if !v.is_nil() {
            return Some(v);
        }
    }
    None
}

fn parse_headers_hash(val: Value) -> Result<Vec<(String, String)>, Error> {
    if val.is_nil() {
        return Ok(Vec::new());
    }
    let ruby = unsafe { Ruby::get_unchecked() };
    let h = RHash::from_value(val)
        .ok_or_else(|| Error::new(ruby.exception_type_error(), "headers must be a Hash"))?;
    let mut pairs = Vec::with_capacity(h.len());
    h.foreach(|k: Value, v: Value| {
        let ks = String::try_convert(k)?;
        let vs = String::try_convert(v)?;
        pairs.push((ks, vs));
        Ok(magnus::r_hash::ForEach::Continue)
    })?;
    Ok(pairs)
}

fn build_response_array(ruby: &Ruby, st: &mut StreamRespState) -> Result<RArray, Error> {
    let status = st
        .status
        .map(|s| ruby.integer_from_u64(u64::from(s)).as_value())
        .unwrap_or_else(|| ruby.qnil().as_value());

    let hdr_hash = ruby.hash_new_capa(st.headers.len());
    for (k, v) in &st.headers {
        let key_str = ruby.str_new(k);
        let val_str = ruby.str_new(v);
        if let Some(existing) = hdr_hash.get(key_str) {
            if let Ok(ex_s) = String::try_convert(existing) {
                let merged = format!("{ex_s}, {v}");
                hdr_hash.aset(key_str, ruby.str_new(&merged))?;
                continue;
            }
        }
        hdr_hash.aset(key_str, val_str)?;
    }

    let total_body: usize = st.body_chunks.iter().map(|c| c.len()).sum();
    let mut body = Vec::with_capacity(total_body);
    for c in st.body_chunks.drain(..) {
        body.extend_from_slice(&c);
    }
    let body_val = ruby.str_from_slice(&body).as_value();

    let trailers_val = if let Some(ref tr) = st.trailers {
        let th = ruby.hash_new_capa(tr.len());
        for (k, v) in tr {
            th.aset(ruby.str_new(k), ruby.str_new(v))?;
        }
        th.as_value()
    } else {
        ruby.qnil().as_value()
    };

    let eh_ary = ruby.ary_new_capa(st.early_hints.len());
    for hint in &st.early_hints {
        let hh = ruby.hash_new_capa(hint.len());
        for (k, v) in hint {
            hh.aset(ruby.str_new(k), ruby.str_new(v))?;
        }
        eh_ary.push(hh)?;
    }

    Ok(ruby.ary_from_iter([
        status,
        hdr_hash.as_value(),
        body_val,
        trailers_val,
        eh_ary.as_value(),
    ]))
}

impl NativeH3Client {
    #[allow(deprecated)]
    pub fn connect(ruby: &Ruby, host: String, port: u16, opts: Value) -> Result<Self, Error> {
        let mut server_name = host.clone();
        let mut ca_path: Option<String> = None;
        let mut cert_path: Option<String> = None;
        let mut key_path: Option<String> = None;
        let mut timeout_sec = 5.0_f64;

        if !opts.is_nil() {
            let h = RHash::from_value(opts).ok_or_else(|| {
                Error::new(ruby.exception_type_error(), "opts must be a Hash or nil")
            })?;
            if let Some(v) = hash_opt(ruby, h, "server_name") {
                server_name = String::try_convert(v)?;
            }
            if let Some(v) = hash_opt(ruby, h, "ca") {
                ca_path = Some(String::try_convert(v)?);
            }
            if let Some(v) = hash_opt(ruby, h, "cert") {
                cert_path = Some(String::try_convert(v)?);
            }
            if let Some(v) = hash_opt(ruby, h, "key") {
                key_path = Some(String::try_convert(v)?);
            }
            if let Some(v) = hash_opt(ruby, h, "timeout") {
                timeout_sec = f64::try_convert(v)?.clamp(0.1, 60.0);
            }
        }

        let remote: SocketAddr = format!("{host}:{port}").parse().map_err(|e| {
            Error::new(
                ruby.exception_arg_error(),
                format!("Invalid address {host}:{port}: {e}"),
            )
        })?;

        let provider = Arc::new(default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::new(ruby.exception_runtime_error(), format!("TLS1.3: {e}")))?;

        let mut tls_cfg = if let Some(ref ca) = ca_path {
            let roots = load_ca_roots(ca).map_err(|e| Error::new(ruby.exception_arg_error(), e))?;
            let with_roots = builder.with_root_certificates(roots);
            if let (Some(cp), Some(kp)) = (&cert_path, &key_path) {
                let (certs, key) = load_client_cert_and_key(cp, kp)
                    .map_err(|e| Error::new(ruby.exception_arg_error(), e))?;
                with_roots
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| Error::new(ruby.exception_arg_error(), format!("mTLS: {e}")))?
            } else {
                with_roots.with_no_client_auth()
            }
        } else {
            let custom = builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerifier));
            if let (Some(cp), Some(kp)) = (&cert_path, &key_path) {
                let (certs, key) = load_client_cert_and_key(cp, kp)
                    .map_err(|e| Error::new(ruby.exception_arg_error(), e))?;
                custom
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| Error::new(ruby.exception_arg_error(), format!("mTLS: {e}")))?
            } else {
                custom.with_no_client_auth()
            }
        };
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_crypto =
            Arc::new(QuicClientConfig::try_from(Arc::new(tls_cfg)).map_err(|e| {
                Error::new(ruby.exception_runtime_error(), format!("QUIC TLS: {e}"))
            })?);
        let mut quic_client_cfg = ClientConfig::new(quic_crypto);
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(1024u32.into());
        transport.max_concurrent_uni_streams(32u32.into());
        quic_client_cfg.transport_config(Arc::new(transport));

        let bind_addr = if remote.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr).map_err(|e| {
            Error::new(
                ruby.exception_io_error(),
                format!("UDP bind {bind_addr}: {e}"),
            )
        })?;
        socket.connect(remote).map_err(|e| {
            Error::new(
                ruby.exception_io_error(),
                format!("UDP connect {remote}: {e}"),
            )
        })?;
        socket
            .set_nonblocking(true)
            .map_err(|e| Error::new(ruby.exception_io_error(), format!("set_nonblocking: {e}")))?;

        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
        let (handle, conn) = endpoint
            .connect(Instant::now(), quic_client_cfg, remote, &server_name)
            .map_err(|e| {
                Error::new(
                    ruby.exception_runtime_error(),
                    format!("QUIC connect error: {e}"),
                )
            })?;

        let mut inner = ClientInner {
            socket,
            endpoint,
            handle,
            conn,
            control_stream: None,
            connected: false,
            closed: false,
            streams: HashMap::new(),
            tx_buf: Vec::with_capacity(2048),
        };
        let connect_timeout = Duration::from_secs_f64(timeout_sec);
        crate::gvl::without_gvl(|| inner.pump_until_connected(connect_timeout))
            .map_err(|e| Error::new(ruby.exception_runtime_error(), e))?;

        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    pub fn request(
        ruby: &Ruby,
        rb_self: &Self,
        method: String,
        path: String,
        headers_val: Value,
        body_val: Value,
        trailers_val: Value,
    ) -> Result<RArray, Error> {
        let headers = parse_headers_hash(headers_val)?;
        let trailers = parse_headers_hash(trailers_val)?;
        let body: Vec<u8> = if body_val.is_nil() {
            Vec::new()
        } else {
            let rs = magnus::RString::from_value(body_val).ok_or_else(|| {
                Error::new(ruby.exception_type_error(), "body must be a String or nil")
            })?;
            unsafe { rs.as_slice() }.to_vec()
        };

        let sid = crate::gvl::without_gvl(|| -> Result<u64, String> {
            let mut guard = rb_self.inner.lock();
            let sid = guard.open_request_stream(
                &method,
                &path,
                &headers,
                if body.is_empty() { None } else { Some(&body) },
                if trailers.is_empty() {
                    None
                } else {
                    Some(&trailers)
                },
                true,
            )?;

            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if guard.streams.get(&sid).is_some_and(|st| st.ended) {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("HTTP/3 response timeout".to_string());
                }
                guard.pump_once(Duration::from_millis(5))?;
            }
            Ok(sid)
        })
        .map_err(|e| Error::new(ruby.exception_runtime_error(), e))?;

        let mut guard = rb_self.inner.lock();
        let st = guard.streams.get_mut(&sid).unwrap();
        if st.reset && st.status.is_none() {
            return Err(Error::new(
                ruby.exception_io_error(),
                "HTTP/3 stream reset by peer",
            ));
        }
        build_response_array(ruby, st)
    }

    pub fn batch_requests(ruby: &Ruby, rb_self: &Self, reqs: RArray) -> Result<RArray, Error> {
        let mut parsed_reqs = Vec::with_capacity(reqs.len());
        for item in reqs.into_iter() {
            let arr = RArray::from_value(item).ok_or_else(|| {
                Error::new(ruby.exception_type_error(), "each entry must be an Array")
            })?;
            let method: String = arr.entry(0)?;
            let path: String = arr.entry(1)?;
            let headers = if arr.len() > 2 {
                parse_headers_hash(arr.entry::<Value>(2)?)?
            } else {
                Vec::new()
            };
            let body: Vec<u8> = if arr.len() > 3 && !arr.entry::<Value>(3)?.is_nil() {
                let rs = magnus::RString::from_value(arr.entry(3)?).ok_or_else(|| {
                    Error::new(ruby.exception_type_error(), "body must be String or nil")
                })?;
                unsafe { rs.as_slice() }.to_vec()
            } else {
                Vec::new()
            };
            parsed_reqs.push((method, path, headers, body));
        }

        let sids = crate::gvl::without_gvl(|| -> Result<Vec<u64>, String> {
            let mut guard = rb_self.inner.lock();
            let mut sids = Vec::with_capacity(parsed_reqs.len());
            for (method, path, headers, body) in &parsed_reqs {
                let sid = guard.open_request_stream(
                    method,
                    path,
                    headers,
                    if body.is_empty() { None } else { Some(body) },
                    None,
                    true,
                )?;
                sids.push(sid);
            }

            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let all_done = sids
                    .iter()
                    .all(|sid| guard.streams.get(sid).is_some_and(|st| st.ended));
                if all_done {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("HTTP/3 batch response timeout".to_string());
                }
                guard.pump_once(Duration::from_millis(5))?;
            }
            Ok(sids)
        })
        .map_err(|e| Error::new(ruby.exception_runtime_error(), e))?;

        let mut guard = rb_self.inner.lock();
        let out = ruby.ary_new_capa(sids.len());
        for sid in sids {
            let st = guard.streams.get_mut(&sid).unwrap();
            out.push(build_response_array(ruby, st)?)?;
        }
        Ok(out)
    }

    pub fn open_stream(
        ruby: &Ruby,
        rb_self: &Self,
        method: String,
        path: String,
        headers_val: Value,
    ) -> Result<u64, Error> {
        let headers = parse_headers_hash(headers_val)?;
        let mut guard = rb_self.inner.lock();
        guard
            .open_request_stream(&method, &path, &headers, None, None, false)
            .map_err(|e| Error::new(ruby.exception_runtime_error(), e))
    }

    pub fn send_data(
        ruby: &Ruby,
        rb_self: &Self,
        stream_id: u64,
        chunk_val: Value,
        fin: bool,
    ) -> Result<bool, Error> {
        let sid = VarInt::try_from(stream_id)
            .map(StreamId::from)
            .map_err(|_| Error::new(ruby.exception_arg_error(), "invalid stream_id"))?;
        let rs = magnus::RString::from_value(chunk_val)
            .ok_or_else(|| Error::new(ruby.exception_type_error(), "chunk must be a String"))?;
        let chunk = unsafe { rs.as_slice() }.to_vec();
        let mut wire = Vec::with_capacity(16 + chunk.len());
        encode_data_frame(&chunk, &mut wire);
        crate::gvl::without_gvl(|| {
            let mut guard = rb_self.inner.lock();
            guard.write_stream_blocking(sid, &wire, fin)
        })
        .map_err(|e| Error::new(ruby.exception_io_error(), e))?;
        Ok(true)
    }

    pub fn send_trailers(
        ruby: &Ruby,
        rb_self: &Self,
        stream_id: u64,
        trailers_val: Value,
    ) -> Result<bool, Error> {
        let sid = VarInt::try_from(stream_id)
            .map(StreamId::from)
            .map_err(|_| Error::new(ruby.exception_arg_error(), "invalid stream_id"))?;
        let trailers = parse_headers_hash(trailers_val)?;
        let mut wire = Vec::with_capacity(128);
        encode_client_trailers_frame(&trailers, &mut wire);
        crate::gvl::without_gvl(|| {
            let mut guard = rb_self.inner.lock();
            guard.write_stream_blocking(sid, &wire, true)
        })
        .map_err(|e| Error::new(ruby.exception_io_error(), e))?;
        Ok(true)
    }

    pub fn read_chunk(
        ruby: &Ruby,
        rb_self: &Self,
        stream_id: u64,
        timeout_sec: f64,
    ) -> Result<RArray, Error> {
        let timeout_dur = Duration::from_secs_f64(timeout_sec.clamp(0.05, 60.0));
        crate::gvl::without_gvl(|| -> Result<(), String> {
            let mut guard = rb_self.inner.lock();
            let deadline = Instant::now() + timeout_dur;
            loop {
                let ready = guard.streams.get(&stream_id).is_some_and(|st| {
                    (st.status.is_some() && !st.headers_delivered)
                        || !st.body_chunks.is_empty()
                        || st.ended
                });
                if ready {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err("HTTP/3 read_chunk timeout".to_string());
                }
                guard.pump_once(Duration::from_millis(5))?;
            }
        })
        .map_err(|e| Error::new(ruby.exception_runtime_error(), e))?;

        let mut guard = rb_self.inner.lock();
        let st = guard
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::new(ruby.exception_arg_error(), "unknown stream_id"))?;
        let (status_val, hdr_val) = if let (Some(status), false) = (st.status, st.headers_delivered)
        {
            st.headers_delivered = true;
            let hh = ruby.hash_new_capa(st.headers.len());
            for (k, v) in &st.headers {
                hh.aset(ruby.str_new(k), ruby.str_new(v))?;
            }
            (
                ruby.integer_from_u64(u64::from(status)).as_value(),
                hh.as_value(),
            )
        } else {
            (ruby.qnil().as_value(), ruby.qnil().as_value())
        };

        let chunk_val = if !st.body_chunks.is_empty() {
            let total: usize = st.body_chunks.iter().map(|c| c.len()).sum();
            let mut out = Vec::with_capacity(total);
            for c in st.body_chunks.drain(..) {
                out.extend_from_slice(&c);
            }
            ruby.str_from_slice(&out).as_value()
        } else {
            ruby.qnil().as_value()
        };

        let trailers_val = if st.ended {
            if let Some(ref tr) = st.trailers {
                let th = ruby.hash_new_capa(tr.len());
                for (k, v) in tr {
                    th.aset(ruby.str_new(k), ruby.str_new(v))?;
                }
                th.as_value()
            } else {
                ruby.qnil().as_value()
            }
        } else {
            ruby.qnil().as_value()
        };

        Ok(ruby.ary_from_iter([
            status_val,
            hdr_val,
            chunk_val,
            if st.ended {
                ruby.qtrue().as_value()
            } else {
                ruby.qfalse().as_value()
            },
            trailers_val,
        ]))
    }

    pub fn close(rb_self: &Self) -> bool {
        let mut guard = rb_self.inner.lock();
        if !guard.closed {
            guard.closed = true;
            guard.conn.close(
                Instant::now(),
                VarInt::try_from(H3_NO_ERROR).unwrap_or_default(),
                Bytes::from_static(b"client close"),
            );
            guard.flush_transmits(Instant::now());
        }
        true
    }
}
