use crate::io_shard::IoShardHandle;
use crate::server::ServerState;
use bytes::{Bytes, BytesMut};
use ferrox_core::dispatch::{pack_req_id, StreamControl};
use ferrox_core::h3::{
    encode_control_stream_init, encode_data_frame, encode_goaway_frame, encode_headers_frame,
    h3_request_to_parsed, H3Conn, H3Event, H3_INTERNAL_ERROR, H3_NO_ERROR,
};
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};
use quinn_proto::crypto::rustls::QuicServerConfig;
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event,
    ServerConfig as QuicProtoServerConfig, StreamEvent, StreamId, TransportConfig, VarInt,
    WriteError,
};
use rustls::pki_types::CertificateDer;
use rustls::ServerConfig;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const SHARD_WAKER_TOKEN: Token = Token(usize::MAX);
const MAX_UDP_RECV_BYTES: usize = 65_536;
const MAX_STREAM_READ_BYTES: usize = 16_384;

pub struct H3ListenerSpec {
    pub socket: UdpSocket,
    pub _port: u16,
    pub tls_config: Arc<ServerConfig>,
}

pub fn bind_h3_udp_socket(addr: SocketAddr, reuse_port: bool) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        let on: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&raw const on).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp))
}

struct PendingQuicWrite {
    chunks: VecDeque<Vec<u8>>,
    offset: usize,
    fin: bool,
    ctrl: Option<Arc<StreamControl>>,
}

struct QuicConnEntry {
    handle: ConnectionHandle,
    conn: Connection,
    gen: u16,
    listener_idx: usize,
    remote_addr: Option<Arc<str>>,
    client_cert_verified: bool,
    h3: H3Conn,
    wire_to_quic: HashMap<u32, StreamId>,
    quic_to_wire: HashMap<StreamId, u32>,
    pending_writes: HashMap<StreamId, PendingQuicWrite>,
    paused_input_streams: HashSet<StreamId>,
    in_flight_streams: HashSet<StreamId>,
    control_stream: Option<StreamId>,
    goaway_sent: bool,
    closed: bool,
}

struct H3EndpointSlot {
    socket: UdpSocket,
    endpoint: Endpoint,
    conns_by_handle: HashMap<ConnectionHandle, usize>,
}

#[inline]
fn quic_to_wire_sid(sid: StreamId) -> u32 {
    let raw = u64::from(sid);
    ((raw >> 2) + 1).min(u64::from(u32::MAX)) as u32
}

struct H3ShardState {
    shard_id: usize,
    handle: Arc<IoShardHandle>,
    server: Arc<ServerState>,
    slots: Vec<H3EndpointSlot>,
    conns: Vec<Option<QuicConnEntry>>,
    free_list: Vec<usize>,
    next_gen: u16,
    recv_buf: Vec<u8>,
    tx_buf: Vec<u8>,
}

impl H3ShardState {
    fn alloc_conn(
        &mut self,
        handle: ConnectionHandle,
        conn: Connection,
        listener_idx: usize,
        remote_addr: Option<Arc<str>>,
    ) -> usize {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let gen = self.next_gen;
        let entry = QuicConnEntry {
            handle,
            conn,
            gen,
            listener_idx,
            remote_addr,
            client_cert_verified: false,
            h3: H3Conn::new(
                self.server.limits.max_body_size,
                self.server.limits.stream_input,
            ),
            wire_to_quic: HashMap::new(),
            quic_to_wire: HashMap::new(),
            pending_writes: HashMap::new(),
            paused_input_streams: HashSet::new(),
            in_flight_streams: HashSet::new(),
            control_stream: None,
            goaway_sent: false,
            closed: false,
        };
        let cid = if let Some(idx) = self.free_list.pop() {
            self.conns[idx] = Some(entry);
            idx
        } else {
            let idx = self.conns.len();
            self.conns.push(Some(entry));
            idx
        };
        self.slots[listener_idx].conns_by_handle.insert(handle, cid);
        self.handle.active_conns.fetch_add(1, Ordering::Relaxed);
        cid
    }

    fn release_conn(&mut self, cid: usize) {
        let Some(mut entry) = self.conns.get_mut(cid).and_then(|c| c.take()) else {
            return;
        };
        self.slots[entry.listener_idx]
            .conns_by_handle
            .remove(&entry.handle);
        entry.h3.signal_all_closed();
        for (_, pw) in entry.pending_writes.drain() {
            if let Some(ctrl) = pw.ctrl {
                ctrl.mark_closed();
            }
        }
        let in_flight = entry.in_flight_streams.len();
        if in_flight > 0 {
            self.server
                .stats
                .in_flight_requests
                .fetch_sub(in_flight, Ordering::Relaxed);
        }
        entry.in_flight_streams.clear();
        self.handle.active_conns.fetch_sub(1, Ordering::Relaxed);
        self.free_list.push(cid);
    }

    fn flush_transmits(&mut self, cid: usize, now: Instant) {
        loop {
            let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
                return;
            };
            self.tx_buf.clear();
            let Some(transmit) = entry.conn.poll_transmit(now, 1, &mut self.tx_buf) else {
                break;
            };
            let len = transmit.size.min(self.tx_buf.len());
            let _ = self.slots[entry.listener_idx]
                .socket
                .send_to(&self.tx_buf[..len], transmit.destination);
        }
    }

    fn flush_pending_write(&mut self, cid: usize, sid: StreamId) {
        let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
            return;
        };
        let Some(mut pw) = entry.pending_writes.remove(&sid) else {
            return;
        };

        let mut blocked = false;
        let mut failed = false;
        {
            let mut send = entry.conn.send_stream(sid);

            while let Some(front) = pw.chunks.front() {
                if pw.offset >= front.len() {
                    pw.chunks.pop_front();
                    pw.offset = 0;
                    continue;
                }
                match send.write(&front[pw.offset..]) {
                    Ok(n) if n > 0 => {
                        pw.offset += n;
                        if let Some(ref ctrl) = pw.ctrl {
                            ctrl.on_bytes_flushed(n);
                        }
                        if pw.offset >= front.len() {
                            pw.chunks.pop_front();
                            pw.offset = 0;
                        }
                    }
                    Ok(_) => break,
                    Err(WriteError::Blocked) => {
                        blocked = true;
                        break;
                    }
                    Err(WriteError::Stopped(_)) | Err(WriteError::ClosedStream) => {
                        failed = true;
                        break;
                    }
                }
            }

            if !blocked && !failed && pw.chunks.is_empty() && pw.fin {
                let _ = send.finish();
            }
        }

        if failed {
            if let Some(ctrl) = pw.ctrl {
                ctrl.mark_closed();
            }
            if entry.in_flight_streams.remove(&sid) {
                self.server
                    .stats
                    .in_flight_requests
                    .fetch_sub(1, Ordering::Relaxed);
            }
            entry.h3.finish_stream(u64::from(sid));
            if let Some(wire) = entry.quic_to_wire.remove(&sid) {
                entry.wire_to_quic.remove(&wire);
            }
            return;
        }

        if pw.chunks.is_empty() && pw.fin {
            if let Some(ctrl) = pw.ctrl {
                ctrl.mark_closed();
            }
            if entry.in_flight_streams.remove(&sid) {
                self.server
                    .stats
                    .in_flight_requests
                    .fetch_sub(1, Ordering::Relaxed);
            }
            entry.h3.finish_stream(u64::from(sid));
            if let Some(wire) = entry.quic_to_wire.remove(&sid) {
                entry.wire_to_quic.remove(&wire);
            }
            return;
        }

        entry.pending_writes.insert(sid, pw);
    }

    fn enqueue_stream_bytes(
        &mut self,
        cid: usize,
        sid: StreamId,
        bytes: Vec<u8>,
        fin: bool,
        new_ctrl: Option<Arc<StreamControl>>,
    ) {
        let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
            if let Some(ctrl) = new_ctrl {
                ctrl.mark_closed();
            }
            return;
        };

        let pw = entry
            .pending_writes
            .entry(sid)
            .or_insert_with(|| PendingQuicWrite {
                chunks: VecDeque::new(),
                offset: 0,
                fin: false,
                ctrl: None,
            });
        if new_ctrl.is_some() {
            pw.ctrl = new_ctrl;
        }
        if !bytes.is_empty() {
            pw.chunks.push_back(bytes);
        }
        if fin {
            pw.fin = true;
        }
        self.flush_pending_write(cid, sid);
    }

    fn send_simple_h3_response(&mut self, cid: usize, sid: StreamId, status: u16, body: &[u8]) {
        let mut wire = Vec::with_capacity(64 + body.len());
        encode_headers_frame(Some(status), &[], &mut wire);
        encode_data_frame(body, &mut wire);
        self.enqueue_stream_bytes(cid, sid, wire, true, None);
    }

    fn read_quic_stream(&mut self, cid: usize, sid: StreamId, now: Instant) {
        let mut chunks_buf: Vec<(Vec<u8>, bool)> = Vec::new();
        let mut stream_reset = false;
        let is_uni = sid.dir() == Dir::Uni;

        {
            let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
                return;
            };
            if entry.closed {
                return;
            }
            if !is_uni && entry.paused_input_streams.contains(&sid) {
                return;
            }

            let mut recv = entry.conn.recv_stream(sid);
            match recv.read(true) {
                Ok(mut chunks) => loop {
                    match chunks.next(MAX_STREAM_READ_BYTES) {
                        Ok(Some(chunk)) => {
                            if !chunk.bytes.is_empty() {
                                chunks_buf.push((chunk.bytes.to_vec(), false));
                            }
                        }
                        Ok(None) => {
                            chunks_buf.push((Vec::new(), true));
                            break;
                        }
                        Err(quinn_proto::ReadError::Blocked) => {
                            let _ = chunks.finalize();
                            break;
                        }
                        Err(quinn_proto::ReadError::Reset(_)) => {
                            stream_reset = true;
                            let _ = chunks.finalize();
                            break;
                        }
                    }
                },
                Err(quinn_proto::ReadableError::ClosedStream) => return,
                Err(quinn_proto::ReadableError::IllegalOrderedRead) => return,
            };
        }

        if stream_reset {
            if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                entry.h3.on_stream_reset(u64::from(sid));
                if let Some(wire) = entry.quic_to_wire.remove(&sid) {
                    entry.wire_to_quic.remove(&wire);
                }
                if entry.in_flight_streams.remove(&sid) {
                    self.server
                        .stats
                        .in_flight_requests
                        .fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(pw) = entry.pending_writes.remove(&sid) {
                    if let Some(ctrl) = pw.ctrl {
                        ctrl.mark_closed();
                    }
                }
            }
            return;
        }

        if chunks_buf.is_empty() {
            return;
        }

        let mut h3_events = Vec::new();
        let mut h3_err: Option<u64> = None;
        let mut paused_now = false;

        if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
            let sid_u64 = u64::from(sid);
            for (chunk, fin) in &chunks_buf {
                let res = if is_uni {
                    entry.h3.feed_uni_stream(sid_u64, chunk, *fin)
                } else {
                    entry
                        .h3
                        .feed_bidi_stream(sid_u64, chunk, *fin, &mut h3_events)
                };
                if let Err(code) = res {
                    h3_err = Some(code);
                    break;
                }
            }
            if !is_uni && entry.h3.is_input_paused(sid_u64) {
                entry.paused_input_streams.insert(sid);
                paused_now = true;
            }
        }

        if let Some(code) = h3_err {
            if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                if !entry.closed {
                    entry.closed = true;
                    entry.conn.close(
                        now,
                        VarInt::try_from(code).unwrap_or_else(|_| VarInt::from_u32(0x101)),
                        Bytes::from_static(b"h3 protocol error"),
                    );
                }
            }
            self.flush_transmits(cid, now);
            return;
        }

        let _ = paused_now;

        for ev in h3_events {
            match ev {
                H3Event::Request(h3_req) => {
                    let quic_sid = VarInt::try_from(h3_req.stream_id)
                        .map(StreamId::from)
                        .unwrap_or(sid);

                    if self.server.cors.has_rules() && h3_req.method == "OPTIONS" {
                        let origin = h3_req
                            .headers
                            .iter()
                            .find(|(k, _)| k == "origin")
                            .map(|(_, v)| v.as_bytes());
                        let acrm = h3_req
                            .headers
                            .iter()
                            .find(|(k, _)| k == "access-control-request-method")
                            .map(|(_, v)| v.as_bytes());
                        if let (Some(origin_bytes), Some(acrm_bytes)) = (origin, acrm) {
                            let acrh = h3_req
                                .headers
                                .iter()
                                .find(|(k, _)| k == "access-control-request-headers")
                                .map(|(_, v)| v.as_bytes());
                            let req_pna = h3_req
                                .headers
                                .iter()
                                .find(|(k, _)| k == "access-control-request-private-network")
                                .is_some_and(|(_, v)| v.trim().eq_ignore_ascii_case("true"));
                            let raw_path = h3_req
                                .path
                                .split_once('?')
                                .map_or(h3_req.path.as_bytes(), |(p, _)| p.as_bytes());
                            let (status, hdrs) = self.server.cors.evaluate_preflight_headers(
                                raw_path,
                                origin_bytes,
                                acrm_bytes,
                                acrh,
                                req_pna,
                            );
                            let mut wire = Vec::with_capacity(256);
                            encode_headers_frame(Some(status), &hdrs, &mut wire);
                            self.enqueue_stream_bytes(cid, quic_sid, wire, true, None);
                            self.server
                                .stats
                                .requests_total
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    let wire_sid = quic_to_wire_sid(quic_sid);
                    let (req_id, is_cert_verified, remote_addr) = {
                        let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
                            continue;
                        };
                        entry.wire_to_quic.insert(wire_sid, quic_sid);
                        entry.quic_to_wire.insert(quic_sid, wire_sid);
                        (
                            pack_req_id(self.shard_id, entry.gen, cid),
                            entry.client_cert_verified,
                            entry.remote_addr.clone(),
                        )
                    };

                    let mut parsed = h3_request_to_parsed(
                        h3_req,
                        req_id,
                        wire_sid,
                        &self.server.cors,
                        Vec::with_capacity(4096),
                    );
                    parsed.enqueued_at_ns = self.server.elapsed_ns();
                    parsed.client_cert_verified = is_cert_verified;
                    parsed.remote_addr = remote_addr;

                    match self.server.dispatcher.try_dispatch(parsed) {
                        Ok(()) => {
                            if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                                entry.in_flight_streams.insert(quic_sid);
                            }
                            self.server
                                .stats
                                .requests_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.server
                                .stats
                                .in_flight_requests
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_rejected) => {
                            self.server
                                .stats
                                .requests_rejected
                                .fetch_add(1, Ordering::Relaxed);
                            self.send_simple_h3_response(cid, quic_sid, 503, b"");
                        }
                    }
                }
                H3Event::Reject { stream_id, status } => {
                    let quic_sid = VarInt::try_from(stream_id)
                        .map(StreamId::from)
                        .unwrap_or(sid);
                    self.send_simple_h3_response(cid, quic_sid, status, b"");
                }
            }
        }
    }

    fn process_conn_events(&mut self, cid: usize, now: Instant) {
        let mut closed_lost = false;
        let mut open_control = false;
        let mut readable_sids = Vec::new();
        let mut writable_sids = Vec::new();
        let mut stopped_sids = Vec::new();

        {
            let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
                return;
            };
            while let Some(ev) = entry.conn.poll_endpoint_events() {
                let slot = &mut self.slots[entry.listener_idx];
                if let Some(ce) = slot.endpoint.handle_event(entry.handle, ev) {
                    entry.conn.handle_event(ce);
                }
            }

            while let Some(ev) = entry.conn.poll() {
                match ev {
                    Event::HandshakeDataReady | Event::Connected => {
                        if let Some(id_any) = entry.conn.crypto_session().peer_identity() {
                            if let Ok(certs) = id_any.downcast::<Vec<CertificateDer<'static>>>() {
                                if !certs.is_empty() {
                                    entry.client_cert_verified = true;
                                }
                            }
                        }
                        if matches!(ev, Event::Connected) && entry.control_stream.is_none() {
                            open_control = true;
                        }
                    }
                    Event::ConnectionLost { .. } => {
                        closed_lost = true;
                        break;
                    }
                    Event::Stream(StreamEvent::Opened { dir }) => {
                        while let Some(sid) = entry.conn.streams().accept(dir) {
                            readable_sids.push(sid);
                        }
                    }
                    Event::Stream(StreamEvent::Readable { id }) => {
                        readable_sids.push(id);
                    }
                    Event::Stream(StreamEvent::Writable { id }) => {
                        writable_sids.push(id);
                    }
                    Event::Stream(StreamEvent::Stopped { id, .. }) => {
                        stopped_sids.push(id);
                    }
                    Event::Stream(StreamEvent::Available { .. })
                    | Event::Stream(StreamEvent::Finished { .. })
                    | Event::DatagramReceived
                    | Event::DatagramsUnblocked => {}
                }
            }
        }

        if closed_lost {
            self.release_conn(cid);
            return;
        }

        if open_control {
            if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                if let Some(ctrl_sid) = entry.conn.streams().open(Dir::Uni) {
                    entry.control_stream = Some(ctrl_sid);
                    let init_bytes = encode_control_stream_init();
                    let _ = entry.conn.send_stream(ctrl_sid).write(&init_bytes);
                }
            }
        }

        for sid in stopped_sids {
            if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                entry.h3.on_stream_reset(u64::from(sid));
                if let Some(pw) = entry.pending_writes.remove(&sid) {
                    if let Some(ctrl) = pw.ctrl {
                        ctrl.mark_closed();
                    }
                }
                if entry.in_flight_streams.remove(&sid) {
                    self.server
                        .stats
                        .in_flight_requests
                        .fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(wire) = entry.quic_to_wire.remove(&sid) {
                    entry.wire_to_quic.remove(&wire);
                }
            }
        }

        for sid in writable_sids {
            self.flush_pending_write(cid, sid);
        }

        for sid in readable_sids {
            self.read_quic_stream(cid, sid, now);
        }

        // Endpoint events can be produced by reading/writing streams; drain once more
        if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
            while let Some(ev) = entry.conn.poll_endpoint_events() {
                let slot = &mut self.slots[entry.listener_idx];
                if let Some(ce) = slot.endpoint.handle_event(entry.handle, ev) {
                    entry.conn.handle_event(ce);
                }
            }
        }

        self.flush_transmits(cid, now);
    }

    fn drain_responses(&mut self, now: Instant) {
        let resps = {
            let mut inbox = self.handle.resp_inbox.lock();
            if inbox.is_empty() {
                return;
            }
            inbox.drain(..).collect::<Vec<_>>()
        };
        self.handle.pending.fetch_sub(resps.len(), Ordering::SeqCst);

        let mut touched = HashSet::new();
        for resp in resps {
            if resp.abort {
                self.server
                    .stats
                    .responses_aborted
                    .fetch_add(1, Ordering::Relaxed);
            }
            let quic_sid_opt = self
                .conns
                .get(resp.conn_id)
                .and_then(|c| c.as_ref())
                .filter(|c| c.gen == resp.gen && !c.closed)
                .and_then(|c| c.wire_to_quic.get(&resp.h2_stream_id).copied());

            let Some(quic_sid) = quic_sid_opt else {
                if let Some(ctrl) = resp.stream_ctrl {
                    ctrl.mark_closed();
                }
                self.server.buffer_pool.put(resp.buf);
                continue;
            };

            touched.insert(resp.conn_id);
            if resp.abort {
                if let Some(ctrl) = resp.stream_ctrl {
                    ctrl.mark_closed();
                }
                if let Some(entry) = self.conns.get_mut(resp.conn_id).and_then(|c| c.as_mut()) {
                    if let Some(pw) = entry.pending_writes.remove(&quic_sid) {
                        if let Some(ctrl) = pw.ctrl {
                            ctrl.mark_closed();
                        }
                    }
                    let _ = entry
                        .conn
                        .send_stream(quic_sid)
                        .reset(VarInt::try_from(H3_INTERNAL_ERROR).unwrap_or_default());
                    if entry.in_flight_streams.remove(&quic_sid) {
                        self.server
                            .stats
                            .in_flight_requests
                            .fetch_sub(1, Ordering::Relaxed);
                    }
                    entry.h3.finish_stream(u64::from(quic_sid));
                    if let Some(wire) = entry.quic_to_wire.remove(&quic_sid) {
                        entry.wire_to_quic.remove(&wire);
                    }
                }
                self.server.buffer_pool.put(resp.buf);
                continue;
            }

            let mut wire_bytes = Vec::with_capacity(256 + resp.buf.len());
            if let Some(ref head) = resp.h2_head {
                encode_headers_frame(Some(head.status), &head.headers, &mut wire_bytes);
            }
            if !resp.buf.is_empty() {
                encode_data_frame(&resp.buf, &mut wire_bytes);
            }
            if resp.is_final {
                if let Some(ref trailers) = resp.h2_trailers {
                    if !trailers.is_empty() {
                        encode_headers_frame(None, trailers, &mut wire_bytes);
                    }
                }
            }
            self.server.buffer_pool.put(resp.buf);
            self.enqueue_stream_bytes(
                resp.conn_id,
                quic_sid,
                wire_bytes,
                resp.is_final,
                resp.stream_ctrl,
            );
        }

        for cid in touched {
            self.process_conn_events(cid, now);
        }
    }

    fn drain_input_resumes(&mut self, now: Instant) {
        let msgs = {
            let mut inbox = self.handle.input_resume_inbox.lock();
            if inbox.is_empty() {
                return;
            }
            inbox.drain(..).collect::<Vec<_>>()
        };
        self.handle.pending.fetch_sub(msgs.len(), Ordering::SeqCst);

        let mut to_read = Vec::new();
        for msg in msgs {
            let Some(entry) = self.conns.get_mut(msg.conn_id).and_then(|c| c.as_mut()) else {
                continue;
            };
            if entry.gen != msg.gen || entry.closed {
                continue;
            }
            if let Some(&quic_sid) = entry.wire_to_quic.get(&msg.h2_stream_id) {
                entry.paused_input_streams.remove(&quic_sid);
                to_read.push((msg.conn_id, quic_sid));
            }
        }

        for (cid, sid) in to_read {
            self.read_quic_stream(cid, sid, now);
            self.process_conn_events(cid, now);
        }
    }

    fn handle_udp_readable(&mut self, listener_idx: usize, now: Instant) {
        let mut pending_conn_events = Vec::new();
        loop {
            let recv_res = self.slots[listener_idx]
                .socket
                .recv_from(&mut self.recv_buf);
            let (n, remote) = match recv_res {
                Ok((n, remote)) => (n, remote),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            };

            let data = BytesMut::from(&self.recv_buf[..n]);
            let ev_opt = {
                let mut tx = Vec::new();
                let res = self.slots[listener_idx]
                    .endpoint
                    .handle(now, remote, None, None, data, &mut tx);
                if !tx.is_empty() {
                    let _ = self.slots[listener_idx].socket.send_to(&tx, remote);
                }
                res
            };

            match ev_opt {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    let max_conns = self.server.limits.max_connections;
                    if max_conns > 0 {
                        let cur: usize = self
                            .server
                            .io_shards
                            .iter()
                            .map(|s| s.active_conns.load(Ordering::Relaxed))
                            .sum();
                        if cur >= max_conns {
                            let mut refuse_buf = Vec::new();
                            let tr = self.slots[listener_idx]
                                .endpoint
                                .refuse(incoming, &mut refuse_buf);
                            let len = tr.size.min(refuse_buf.len());
                            if len > 0 {
                                let _ = self.slots[listener_idx]
                                    .socket
                                    .send_to(&refuse_buf[..len], tr.destination);
                            }
                            continue;
                        }
                    }

                    let mut accept_buf = Vec::new();
                    let accept_res = self.slots[listener_idx].endpoint.accept(
                        incoming,
                        now,
                        &mut accept_buf,
                        None,
                    );
                    if !accept_buf.is_empty() {
                        let _ = self.slots[listener_idx].socket.send_to(&accept_buf, remote);
                    }
                    if let Ok((ch, conn)) = accept_res {
                        let remote_str: Arc<str> = Arc::from(remote.ip().to_string());
                        let cid = self.alloc_conn(ch, conn, listener_idx, Some(remote_str));
                        pending_conn_events.push(cid);
                    }
                }
                Some(DatagramEvent::ConnectionEvent(ch, ce)) => {
                    if let Some(&cid) = self.slots[listener_idx].conns_by_handle.get(&ch) {
                        if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                            entry.conn.handle_event(ce);
                            pending_conn_events.push(cid);
                        }
                    }
                }
                Some(DatagramEvent::Response(transmit)) => {
                    // Handled above via `tx`
                    let _ = transmit;
                }
                None => {}
            }
        }

        for cid in pending_conn_events {
            self.process_conn_events(cid, now);
        }
    }

    fn send_draining_goaways(&mut self, now: Instant) {
        for cid in 0..self.conns.len() {
            let goaway = {
                let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) else {
                    continue;
                };
                if entry.goaway_sent || entry.closed {
                    continue;
                }
                let Some(ctrl_sid) = entry.control_stream else {
                    continue;
                };
                entry.goaway_sent = true;
                let frame = encode_goaway_frame(entry.h3.last_accepted_stream_id());
                let _ = entry.conn.send_stream(ctrl_sid).write(&frame);
                true
            };
            if goaway {
                self.flush_transmits(cid, now);
            }
        }
    }

    fn sweep_timeouts(&mut self, now: Instant) -> Duration {
        let mut next_wait = Duration::from_millis(25);
        for cid in 0..self.conns.len() {
            let timeout_opt = self
                .conns
                .get_mut(cid)
                .and_then(|c| c.as_mut())
                .and_then(|entry| entry.conn.poll_timeout());
            if let Some(deadline) = timeout_opt {
                if deadline <= now {
                    if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                        entry.conn.handle_timeout(now);
                    }
                    self.process_conn_events(cid, now);
                } else {
                    let rem = deadline.saturating_duration_since(now);
                    if rem < next_wait {
                        next_wait = rem;
                    }
                }
            }
        }
        next_wait.max(Duration::from_millis(1))
    }

    fn close_all(&mut self, now: Instant) {
        for cid in 0..self.conns.len() {
            if let Some(entry) = self.conns.get_mut(cid).and_then(|c| c.as_mut()) {
                if !entry.closed {
                    entry.closed = true;
                    entry.conn.close(
                        now,
                        VarInt::try_from(H3_NO_ERROR).unwrap_or_default(),
                        Bytes::from_static(b"server shutdown"),
                    );
                }
            }
            self.flush_transmits(cid, now);
            self.release_conn(cid);
        }
    }
}

pub fn run_h3_shard(
    shard_id: usize,
    mut poll: Poll,
    handle: Arc<IoShardHandle>,
    server: Arc<ServerState>,
    listeners: Vec<H3ListenerSpec>,
) {
    let mut slots = Vec::with_capacity(listeners.len());
    for (idx, mut spec) in listeners.into_iter().enumerate() {
        let _ = poll
            .registry()
            .register(&mut spec.socket, Token(idx), Interest::READABLE);

        let quic_crypto = match QuicServerConfig::try_from(spec.tls_config) {
            Ok(cfg) => Arc::new(cfg),
            Err(_) => continue,
        };
        let mut quic_server_cfg = QuicProtoServerConfig::with_crypto(quic_crypto);
        let mut transport = TransportConfig::default();
        let idle_ms = server.limits.keepalive_timeout_ms.clamp(1_000, 300_000);
        if let Ok(dur) = Duration::from_millis(idle_ms).try_into() {
            transport.max_idle_timeout(Some(dur));
        }
        transport.max_concurrent_bidi_streams(1024u32.into());
        transport.max_concurrent_uni_streams(32u32.into());
        quic_server_cfg.transport_config(Arc::new(transport));

        let endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::new(quic_server_cfg)),
            false,
            None,
        );
        slots.push(H3EndpointSlot {
            socket: spec.socket,
            endpoint,
            conns_by_handle: HashMap::new(),
        });
    }

    let mut state = H3ShardState {
        shard_id,
        handle: Arc::clone(&handle),
        server: Arc::clone(&server),
        slots,
        conns: Vec::with_capacity(64),
        free_list: Vec::new(),
        next_gen: 1,
        recv_buf: vec![0u8; MAX_UDP_RECV_BYTES],
        tx_buf: Vec::with_capacity(2048),
    };

    let mut events = Events::with_capacity(256);
    let mut sent_draining_goaway = false;

    loop {
        if server.shards_shutdown.load(Ordering::Acquire) {
            state.close_all(Instant::now());
            return;
        }

        let now = Instant::now();
        state.drain_input_resumes(now);
        state.drain_responses(now);

        if server.draining.load(Ordering::Acquire) && !sent_draining_goaway {
            sent_draining_goaway = true;
            state.send_draining_goaways(now);
        }

        let wait_dur = state.sweep_timeouts(Instant::now());

        if handle.pending.load(Ordering::SeqCst) > 0 {
            continue;
        }

        handle.sleeping.store(true, Ordering::SeqCst);
        if handle.pending.load(Ordering::SeqCst) > 0
            || server.shards_shutdown.load(Ordering::Acquire)
        {
            handle.sleeping.store(false, Ordering::SeqCst);
            continue;
        }

        let _ = poll.poll(&mut events, Some(wait_dur));
        handle.sleeping.store(false, Ordering::SeqCst);

        let now = Instant::now();
        for ev in events.iter() {
            let tok = ev.token();
            if tok == SHARD_WAKER_TOKEN {
                continue;
            }
            if tok.0 < state.slots.len() && ev.is_readable() {
                state.handle_udp_readable(tok.0, now);
            }
        }
    }
}
