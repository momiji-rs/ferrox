use crate::body::{BodyBuffer, FinishedBody};
use crate::cors::CorsEngine;
use crate::dispatch::{
    BodyStream, HeaderKeyKind, InputStreamError, MethodKind, ParsedHeaders, ParsedRequest, Span,
    StreamControl, INLINE_HEADERS,
};
use crate::http::{
    classify_header, is_forbidden_trailer_name, is_valid_token, MAX_HEADERS, MAX_HEADER_BYTES,
};
use fluke_hpack::{Decoder, Encoder};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

pub const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PUSH_PROMISE: u8 = 0x5;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;

pub const ERR_NO_ERROR: u32 = 0x0;
pub const ERR_PROTOCOL_ERROR: u32 = 0x1;
pub const ERR_INTERNAL_ERROR: u32 = 0x2;
pub const ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
pub const ERR_FRAME_SIZE_ERROR: u32 = 0x6;
pub const ERR_CANCEL: u32 = 0x8;
pub const ERR_COMPRESSION_ERROR: u32 = 0x9;

const DEFAULT_INITIAL_WINDOW: i64 = 65_535;
const LOCAL_INITIAL_WINDOW: u32 = 262_144;
const LOCAL_MAX_FRAME_SIZE: usize = 16_384;
const MAX_CONCURRENT_STREAMS: u32 = 128;
const WINDOW_REPLENISH_THRESHOLD: u32 = 32_768;
const MAX_H2_OUTBOUND_BYTES: usize = 128 * 1024;

#[derive(Debug)]
pub struct H2Request {
    pub stream_id: u32,
    pub method: String,
    pub path: String,
    pub authority: String,
    pub scheme: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_file: Option<(std::fs::File, u64)>,
    pub body_stream: Option<Arc<BodyStream>>,
    pub trailers: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum H2Event {
    Request(H2Request),
    StreamReset(u32),
    GoAway,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct H2TimeoutOutcome {
    pub close_conn: bool,
    pub header_timed_out: bool,
    pub body_timeouts: usize,
    pub request_timeouts: usize,
}

struct ContinuingHeaders {
    stream_id: u32,
    end_stream: bool,
    is_trailer: bool,
    block: Vec<u8>,
    started_at: Instant,
}

struct H2Stream {
    recv_end_stream: bool,
    rejected: bool,
    in_flight: bool,
    response_started: bool,
    timed_out: bool,
    activity_since: Instant,
    pending_req: Option<H2Request>,
    input_stream: Option<Arc<BodyStream>>,
    recv_body: BodyBuffer,
    recv_consumed: u32,
    recv_bytes: u64,
    send_window: i64,
    pending_send: VecDeque<u8>,
    pending_trailers: Option<Vec<(String, String)>>,
    send_end_stream: bool,
    end_stream_sent: bool,
    stream_ctrl: Option<Arc<StreamControl>>,
}

pub struct H2Conn {
    preface_received: bool,
    preface_since: Instant,
    decoder: Decoder<'static>,
    encoder: Encoder<'static>,
    max_body_size: usize,
    stream_input: bool,
    peer_max_frame_size: usize,
    peer_initial_window: u32,
    conn_send_window: i64,
    conn_recv_consumed: u32,
    last_client_stream_id: u32,
    continuing: Option<ContinuingHeaders>,
    streams: BTreeMap<u32, H2Stream>,
    outbound: Vec<u8>,
    outbound_credits: Vec<(Arc<StreamControl>, usize)>,
    closed: bool,
    goaway_sent: bool,
}

impl Default for H2Conn {
    fn default() -> Self {
        Self::new()
    }
}

impl H2Conn {
    pub fn new() -> Self {
        Self::with_limits(0, false)
    }

    pub fn with_max_body_size(max_body_size: usize) -> Self {
        Self::with_limits(max_body_size, false)
    }

    pub fn with_limits(max_body_size: usize, stream_input: bool) -> Self {
        let mut conn = Self {
            preface_received: false,
            preface_since: Instant::now(),
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            max_body_size,
            stream_input,
            peer_max_frame_size: LOCAL_MAX_FRAME_SIZE,
            peer_initial_window: DEFAULT_INITIAL_WINDOW as u32,
            conn_send_window: DEFAULT_INITIAL_WINDOW,
            conn_recv_consumed: 0,
            last_client_stream_id: 0,
            continuing: None,
            streams: BTreeMap::new(),
            outbound: Vec::with_capacity(256),
            outbound_credits: Vec::new(),
            closed: false,
            goaway_sent: false,
        };
        // Initial server SETTINGS: MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=262144, MAX_FRAME_SIZE=16384
        let mut settings = [0u8; 18];
        settings[0..2].copy_from_slice(&3u16.to_be_bytes());
        settings[2..6].copy_from_slice(&MAX_CONCURRENT_STREAMS.to_be_bytes());
        settings[6..8].copy_from_slice(&4u16.to_be_bytes());
        settings[8..12].copy_from_slice(&LOCAL_INITIAL_WINDOW.to_be_bytes());
        settings[12..14].copy_from_slice(&5u16.to_be_bytes());
        settings[14..18].copy_from_slice(&(LOCAL_MAX_FRAME_SIZE as u32).to_be_bytes());
        conn.push_frame(FRAME_SETTINGS, 0, 0, &settings);

        let conn_window_delta = LOCAL_INITIAL_WINDOW - DEFAULT_INITIAL_WINDOW as u32;
        if conn_window_delta > 0 {
            conn.push_frame(FRAME_WINDOW_UPDATE, 0, 0, &conn_window_delta.to_be_bytes());
        }
        conn
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    pub fn has_outbound(&self) -> bool {
        !self.outbound.is_empty()
    }

    #[inline]
    pub fn has_pending_data(&self) -> bool {
        self.streams.values().any(|s| !s.pending_send.is_empty())
    }

    #[inline]
    pub fn pump_outbound(&mut self) {
        self.flush_all_pending_data();
    }

    #[inline]
    pub fn take_outbound_into(&mut self, dst: &mut Vec<u8>) -> bool {
        let prev_len = dst.len();
        let _ = self.take_outbound_with_credits(dst);
        dst.len() > prev_len
    }

    #[inline]
    pub fn take_outbound_with_credits(
        &mut self,
        dst: &mut Vec<u8>,
    ) -> Vec<(Arc<StreamControl>, usize)> {
        if self.outbound.is_empty() {
            return std::mem::take(&mut self.outbound_credits);
        }
        dst.extend_from_slice(&self.outbound);
        self.outbound.clear();
        std::mem::take(&mut self.outbound_credits)
    }

    #[inline]
    pub fn preface_received(&self) -> bool {
        self.preface_received
    }

    #[inline]
    pub fn has_continuing(&self) -> bool {
        self.continuing.is_some()
    }

    #[inline]
    pub fn has_pending_body(&self) -> bool {
        self.streams.values().any(|s| {
            !s.recv_end_stream
                && !s.rejected
                && (s.pending_req.is_some() || s.input_stream.is_some())
        })
    }

    #[inline]
    pub fn has_active_stream(&self, stream_id: u32) -> bool {
        self.streams.get(&stream_id).is_some_and(|s| !s.timed_out)
    }

    #[inline]
    pub fn mark_stream_in_flight(&mut self, stream_id: u32) {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            st.in_flight = true;
            st.activity_since = Instant::now();
        }
    }

    #[inline]
    pub fn mark_stream_done(&mut self, stream_id: u32) -> bool {
        let was_in_flight = if let Some(st) = self.streams.get_mut(&stream_id) {
            let prev = st.in_flight;
            st.in_flight = false;
            prev
        } else {
            false
        };
        self.gc_streams();
        was_in_flight
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.streams.values().filter(|s| s.in_flight).count()
    }

    pub fn signal_all_closed(&mut self) {
        for st in self.streams.values_mut() {
            if let Some(ctrl) = st.stream_ctrl.take() {
                ctrl.mark_closed();
            }
            if let Some(bs) = st.input_stream.take() {
                bs.fail(InputStreamError::Aborted);
            }
            st.in_flight = false;
        }
    }

    pub fn replenish_stream_input(&mut self, stream_id: u32, credit: u32) {
        if credit == 0 {
            return;
        }
        let allow = self.streams.get_mut(&stream_id).is_some_and(|st| {
            if !st.recv_end_stream
                && !st.rejected
                && !st.timed_out
                && st
                    .input_stream
                    .as_ref()
                    .is_some_and(|bs| !bs.is_closed_by_reader())
            {
                st.activity_since = Instant::now();
                true
            } else {
                false
            }
        });
        if allow {
            self.push_frame(FRAME_WINDOW_UPDATE, 0, stream_id, &credit.to_be_bytes());
        }
    }

    #[inline]
    fn push_frame(&mut self, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
        let len = payload.len();
        let header = [
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            ftype,
            flags,
            ((stream_id >> 24) & 0x7f) as u8,
            ((stream_id >> 16) & 0xff) as u8,
            ((stream_id >> 8) & 0xff) as u8,
            (stream_id & 0xff) as u8,
        ];
        self.outbound.extend_from_slice(&header);
        if !payload.is_empty() {
            self.outbound.extend_from_slice(payload);
        }
    }

    pub fn send_goaway(&mut self, error_code: u32) {
        if self.goaway_sent {
            self.closed = true;
            return;
        }
        self.goaway_sent = true;
        self.closed = true;
        let mut payload = [0u8; 8];
        payload[0..4].copy_from_slice(&(self.last_client_stream_id & 0x7fff_ffff).to_be_bytes());
        payload[4..8].copy_from_slice(&error_code.to_be_bytes());
        self.push_frame(FRAME_GOAWAY, 0, 0, &payload);
    }

    pub fn send_rst_stream(&mut self, stream_id: u32, error_code: u32) {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if let Some(ctrl) = st.stream_ctrl.take() {
                ctrl.mark_closed();
            }
            st.pending_send.clear();
            st.send_end_stream = true;
            st.end_stream_sent = true;
            st.recv_end_stream = true;
        }
        self.push_frame(FRAME_RST_STREAM, 0, stream_id, &error_code.to_be_bytes());
        self.gc_streams();
    }

    #[inline]
    fn push_header_block(&mut self, stream_id: u32, encoded: &[u8], end_stream: bool) {
        let max_chunk = self.peer_max_frame_size.max(LOCAL_MAX_FRAME_SIZE);
        if encoded.len() <= max_chunk {
            let mut flags = FLAG_END_HEADERS;
            if end_stream {
                flags |= FLAG_END_STREAM;
            }
            self.push_frame(FRAME_HEADERS, flags, stream_id, encoded);
        } else {
            let mut off = 0usize;
            while off < encoded.len() {
                let end = (off + max_chunk).min(encoded.len());
                let is_first = off == 0;
                let is_last = end == encoded.len();
                let mut flags = if is_last { FLAG_END_HEADERS } else { 0 };
                if is_first && end_stream {
                    flags |= FLAG_END_STREAM;
                }
                let ftype = if is_first {
                    FRAME_HEADERS
                } else {
                    FRAME_CONTINUATION
                };
                self.push_frame(ftype, flags, stream_id, &encoded[off..end]);
                off = end;
            }
        }
    }

    pub fn send_continue(&mut self, stream_id: u32) {
        if !self.streams.contains_key(&stream_id) {
            return;
        }
        let mut encoded = Vec::with_capacity(16);
        let _ = self
            .encoder
            .encode_into([(b":status".as_slice(), b"100".as_slice())], &mut encoded);
        self.push_header_block(stream_id, &encoded, false);
    }

    pub fn send_response(
        &mut self,
        stream_id: u32,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        end_stream: bool,
        stream_ctrl: Option<Arc<StreamControl>>,
    ) {
        self.send_response_with_trailers(
            stream_id,
            status,
            headers,
            body,
            end_stream,
            stream_ctrl,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_response_with_trailers(
        &mut self,
        stream_id: u32,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        end_stream: bool,
        stream_ctrl: Option<Arc<StreamControl>>,
        trailers: Option<Vec<(String, String)>>,
    ) {
        let is_interim = (100..200).contains(&status);
        let filtered_trailers = if is_interim {
            None
        } else {
            trailers.map(filter_h2_trailers).filter(|t| !t.is_empty())
        };
        let has_trailers = filtered_trailers.is_some();

        let Some(st) = self.streams.get_mut(&stream_id) else {
            if let Some(ctrl) = stream_ctrl {
                ctrl.mark_closed();
            }
            return;
        };
        if st.timed_out || (!is_interim && st.response_started) {
            if let Some(ctrl) = stream_ctrl {
                ctrl.mark_closed();
            }
            return;
        }
        st.stream_ctrl = stream_ctrl;
        if !is_interim {
            st.response_started = true;
        }
        st.activity_since = Instant::now();

        let mut status_buf = itoa::Buffer::new();
        let status_str = status_buf.format(status);
        let mut encoded = Vec::with_capacity(256);
        let mut hdr_refs: Vec<(&[u8], &[u8])> = Vec::with_capacity(headers.len() + 1);
        hdr_refs.push((b":status", status_str.as_bytes()));
        for (k, v) in headers {
            if is_hop_by_hop_lower(k.as_bytes()) {
                continue;
            }
            hdr_refs.push((k.as_bytes(), v.as_bytes()));
        }
        let _ = self.encoder.encode_into(hdr_refs, &mut encoded);

        let immediate_end = end_stream && body.is_empty() && !has_trailers;
        self.push_header_block(stream_id, &encoded, immediate_end);

        if let Some(st) = self.streams.get_mut(&stream_id) {
            if immediate_end {
                st.send_end_stream = true;
                st.end_stream_sent = true;
            } else {
                if has_trailers {
                    st.pending_trailers = filtered_trailers;
                }
                if !body.is_empty() {
                    st.pending_send.extend(body);
                }
                if end_stream {
                    st.send_end_stream = true;
                }
            }
        }
        self.flush_all_pending_data();
        self.gc_streams();
    }

    pub fn send_trailers(&mut self, stream_id: u32, trailers: Vec<(String, String)>) {
        let filtered = filter_h2_trailers(trailers);
        if filtered.is_empty() {
            self.send_data(stream_id, &[], true);
            return;
        }
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if st.timed_out || st.end_stream_sent {
                return;
            }
            st.activity_since = Instant::now();
            st.pending_trailers = Some(filtered);
            st.send_end_stream = true;
        } else {
            return;
        }
        self.flush_all_pending_data();
        self.gc_streams();
    }

    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if st.timed_out || st.end_stream_sent {
                return;
            }
            st.activity_since = Instant::now();
            if !data.is_empty() {
                st.pending_send.extend(data);
            }
            if end_stream {
                st.send_end_stream = true;
            }
        } else {
            return;
        }
        self.flush_all_pending_data();
        self.gc_streams();
    }

    pub fn sweep_timeouts(
        &mut self,
        now: Instant,
        header_ms: u64,
        body_ms: u64,
        request_ms: u64,
    ) -> H2TimeoutOutcome {
        let mut outcome = H2TimeoutOutcome::default();

        if !self.preface_received {
            if header_ms > 0
                && now
                    .saturating_duration_since(self.preface_since)
                    .as_millis() as u64
                    >= header_ms
            {
                outcome.close_conn = true;
                outcome.header_timed_out = true;
            }
            return outcome;
        }

        if let Some(ref cont) = self.continuing {
            if header_ms > 0
                && now.saturating_duration_since(cont.started_at).as_millis() as u64 >= header_ms
            {
                self.send_goaway(ERR_PROTOCOL_ERROR);
                outcome.close_conn = true;
                outcome.header_timed_out = true;
                return outcome;
            }
        }

        if body_ms > 0 {
            let expired_body: Vec<(u32, bool)> = self
                .streams
                .iter()
                .filter_map(|(&sid, st)| {
                    let pending_buffered =
                        !st.recv_end_stream && !st.rejected && st.pending_req.is_some();
                    let pending_stream = !st.recv_end_stream
                        && !st.rejected
                        && st
                            .input_stream
                            .as_ref()
                            .is_some_and(|bs| !bs.is_paused() && !bs.is_closed_by_reader());
                    if (pending_buffered || pending_stream)
                        && now.saturating_duration_since(st.activity_since).as_millis() as u64
                            >= body_ms
                    {
                        Some((sid, st.response_started))
                    } else {
                        None
                    }
                })
                .collect();

            for (sid, started) in expired_body {
                if let Some(st) = self.streams.get_mut(&sid) {
                    st.rejected = true;
                    st.pending_req = None;
                    if let Some(bs) = st.input_stream.take() {
                        bs.fail(InputStreamError::Timeout);
                    }
                    st.recv_body = BodyBuffer::new();
                    st.recv_end_stream = true;
                }
                if started {
                    self.send_rst_stream(sid, ERR_CANCEL);
                } else {
                    self.send_response(
                        sid,
                        408,
                        &[("content-type".to_string(), "text/plain".to_string())],
                        b"Request Timeout",
                        true,
                        None,
                    );
                }
                if let Some(st) = self.streams.get_mut(&sid) {
                    st.timed_out = true;
                }
                outcome.body_timeouts += 1;
            }
        }

        if request_ms > 0 {
            let expired_req: Vec<(u32, bool)> = self
                .streams
                .iter()
                .filter_map(|(&sid, st)| {
                    if st.in_flight
                        && now.saturating_duration_since(st.activity_since).as_millis() as u64
                            >= request_ms
                    {
                        Some((sid, st.response_started))
                    } else {
                        None
                    }
                })
                .collect();

            for (sid, started) in expired_req {
                if let Some(st) = self.streams.get_mut(&sid) {
                    st.in_flight = false;
                    if let Some(bs) = st.input_stream.take() {
                        bs.fail(InputStreamError::Timeout);
                    }
                }
                if started {
                    self.send_rst_stream(sid, ERR_CANCEL);
                } else {
                    self.send_response(
                        sid,
                        504,
                        &[("content-type".to_string(), "text/plain".to_string())],
                        b"Gateway Timeout",
                        true,
                        None,
                    );
                }
                if let Some(st) = self.streams.get_mut(&sid) {
                    st.timed_out = true;
                }
                outcome.request_timeouts += 1;
            }
        }

        outcome
    }

    fn flush_all_pending_data(&mut self) {
        let max_frame = self.peer_max_frame_size.max(LOCAL_MAX_FRAME_SIZE) as i64;
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for sid in ids {
            let mut finish_with_trailers: Option<Vec<(String, String)>> = None;
            {
                let Some(st) = self.streams.get_mut(&sid) else {
                    continue;
                };
                let has_trailers = st.pending_trailers.is_some();
                while !st.pending_send.is_empty() && self.outbound.len() < MAX_H2_OUTBOUND_BYTES {
                    let outbound_budget =
                        MAX_H2_OUTBOUND_BYTES.saturating_sub(self.outbound.len()) as i64;
                    let avail = self
                        .conn_send_window
                        .min(st.send_window)
                        .min(max_frame)
                        .min(outbound_budget);
                    if avail <= 0 {
                        break;
                    }
                    let take = (avail as usize).min(st.pending_send.len());
                    let mut chunk = Vec::with_capacity(take);
                    for _ in 0..take {
                        chunk.push(st.pending_send.pop_front().unwrap());
                    }
                    self.conn_send_window -= take as i64;
                    st.send_window -= take as i64;
                    let finish_here =
                        st.send_end_stream && st.pending_send.is_empty() && !has_trailers;
                    let flags = if finish_here { FLAG_END_STREAM } else { 0 };
                    let header = [
                        ((take >> 16) & 0xff) as u8,
                        ((take >> 8) & 0xff) as u8,
                        (take & 0xff) as u8,
                        FRAME_DATA,
                        flags,
                        ((sid >> 24) & 0x7f) as u8,
                        ((sid >> 16) & 0xff) as u8,
                        ((sid >> 8) & 0xff) as u8,
                        (sid & 0xff) as u8,
                    ];
                    self.outbound.extend_from_slice(&header);
                    self.outbound.extend_from_slice(&chunk);
                    if let Some(ref ctrl) = st.stream_ctrl {
                        if let Some(last) = self.outbound_credits.last_mut() {
                            if Arc::ptr_eq(&last.0, ctrl) {
                                last.1 += take;
                            } else {
                                self.outbound_credits.push((Arc::clone(ctrl), take));
                            }
                        } else {
                            self.outbound_credits.push((Arc::clone(ctrl), take));
                        }
                    }
                    if finish_here {
                        st.end_stream_sent = true;
                    }
                }
                if st.send_end_stream && st.pending_send.is_empty() && !st.end_stream_sent {
                    if let Some(trailers) = st.pending_trailers.take() {
                        st.end_stream_sent = true;
                        finish_with_trailers = Some(trailers);
                    } else {
                        let header = [
                            0,
                            0,
                            0,
                            FRAME_DATA,
                            FLAG_END_STREAM,
                            ((sid >> 24) & 0x7f) as u8,
                            ((sid >> 16) & 0xff) as u8,
                            ((sid >> 8) & 0xff) as u8,
                            (sid & 0xff) as u8,
                        ];
                        self.outbound.extend_from_slice(&header);
                        st.end_stream_sent = true;
                    }
                }
            }
            if let Some(trailers) = finish_with_trailers {
                let mut encoded = Vec::with_capacity(128);
                let hdr_refs: Vec<(&[u8], &[u8])> = trailers
                    .iter()
                    .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
                    .collect();
                let _ = self.encoder.encode_into(hdr_refs, &mut encoded);
                self.push_header_block(sid, &encoded, true);
            }
        }
        self.gc_streams();
    }

    #[inline]
    fn gc_streams(&mut self) {
        self.streams
            .retain(|_, st| st.in_flight || !st.recv_end_stream || !st.end_stream_sent);
    }

    pub fn feed(&mut self, buf: &mut Vec<u8>, events: &mut Vec<H2Event>) -> Result<(), u32> {
        let mut pos = 0usize;
        if !self.preface_received {
            if buf.len() < CLIENT_PREFACE.len() {
                if !CLIENT_PREFACE.starts_with(buf) {
                    return Err(ERR_PROTOCOL_ERROR);
                }
                return Ok(());
            }
            if &buf[..CLIENT_PREFACE.len()] != CLIENT_PREFACE {
                return Err(ERR_PROTOCOL_ERROR);
            }
            self.preface_received = true;
            pos = CLIENT_PREFACE.len();
        }

        let res = self.feed_frames(buf, &mut pos, events);
        if pos > 0 {
            buf.drain(..pos);
        }
        res
    }

    fn feed_frames(
        &mut self,
        buf: &[u8],
        pos: &mut usize,
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        while buf.len() - *pos >= 9 {
            let fh = &buf[*pos..*pos + 9];
            let len = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
            if len > LOCAL_MAX_FRAME_SIZE {
                return Err(ERR_FRAME_SIZE_ERROR);
            }
            if buf.len() - *pos < 9 + len {
                break;
            }
            let ftype = fh[3];
            let flags = fh[4];
            let stream_id = u32::from_be_bytes([fh[5], fh[6], fh[7], fh[8]]) & 0x7fff_ffff;
            let payload = &buf[*pos + 9..*pos + 9 + len];
            *pos += 9 + len;

            if self.continuing.is_some() {
                if ftype != FRAME_CONTINUATION {
                    return Err(ERR_PROTOCOL_ERROR);
                }
                self.handle_continuation(stream_id, flags, payload, events)?;
                continue;
            }

            match ftype {
                FRAME_SETTINGS => self.handle_settings(stream_id, flags, payload)?,
                FRAME_PING => self.handle_ping(stream_id, flags, payload)?,
                FRAME_WINDOW_UPDATE => self.handle_window_update(stream_id, payload)?,
                FRAME_HEADERS => self.handle_headers(stream_id, flags, payload, events)?,
                FRAME_DATA => self.handle_data(stream_id, flags, payload, events)?,
                FRAME_RST_STREAM => self.handle_rst_stream(stream_id, payload, events)?,
                FRAME_GOAWAY => {
                    if stream_id != 0 || payload.len() < 8 {
                        return Err(ERR_PROTOCOL_ERROR);
                    }
                    self.closed = true;
                    events.push(H2Event::GoAway);
                }
                FRAME_PRIORITY => {
                    if stream_id == 0 || payload.len() != 5 {
                        return Err(ERR_FRAME_SIZE_ERROR);
                    }
                }
                FRAME_CONTINUATION => return Err(ERR_PROTOCOL_ERROR),
                FRAME_PUSH_PROMISE => return Err(ERR_PROTOCOL_ERROR),
                _ => {}
            }
        }
        Ok(())
    }

    fn handle_settings(&mut self, stream_id: u32, flags: u8, payload: &[u8]) -> Result<(), u32> {
        if stream_id != 0 {
            return Err(ERR_PROTOCOL_ERROR);
        }
        if (flags & FLAG_ACK) != 0 {
            if !payload.is_empty() {
                return Err(ERR_FRAME_SIZE_ERROR);
            }
            return Ok(());
        }
        if !payload.len().is_multiple_of(6) {
            return Err(ERR_FRAME_SIZE_ERROR);
        }
        let mut flushed = false;
        for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                1 => {
                    self.encoder.set_max_table_size((val as usize).min(4096));
                }
                4 => {
                    if val > 0x7fff_ffff {
                        return Err(ERR_FLOW_CONTROL_ERROR);
                    }
                    let delta = (val as i64) - (self.peer_initial_window as i64);
                    self.peer_initial_window = val;
                    for st in self.streams.values_mut() {
                        st.send_window += delta;
                    }
                    if delta > 0 {
                        flushed = true;
                    }
                }
                5 => {
                    if !(16_384..=16_777_215).contains(&val) {
                        return Err(ERR_FRAME_SIZE_ERROR);
                    }
                    self.peer_max_frame_size = val as usize;
                }
                _ => {}
            }
        }
        self.push_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        if flushed {
            self.flush_all_pending_data();
        }
        Ok(())
    }

    fn handle_ping(&mut self, stream_id: u32, flags: u8, payload: &[u8]) -> Result<(), u32> {
        if stream_id != 0 {
            return Err(ERR_PROTOCOL_ERROR);
        }
        if payload.len() != 8 {
            return Err(ERR_FRAME_SIZE_ERROR);
        }
        if (flags & FLAG_ACK) == 0 {
            self.push_frame(FRAME_PING, FLAG_ACK, 0, payload);
        }
        Ok(())
    }

    fn handle_window_update(&mut self, stream_id: u32, payload: &[u8]) -> Result<(), u32> {
        if payload.len() != 4 {
            return Err(ERR_FRAME_SIZE_ERROR);
        }
        let inc =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
        if inc == 0 {
            if stream_id == 0 {
                return Err(ERR_PROTOCOL_ERROR);
            }
            self.send_rst_stream(stream_id, ERR_PROTOCOL_ERROR);
            return Ok(());
        }
        if stream_id == 0 {
            let next = self.conn_send_window + inc as i64;
            if next > 0x7fff_ffff {
                return Err(ERR_FLOW_CONTROL_ERROR);
            }
            self.conn_send_window = next;
        } else if let Some(st) = self.streams.get_mut(&stream_id) {
            let next = st.send_window + inc as i64;
            if next > 0x7fff_ffff {
                self.send_rst_stream(stream_id, ERR_FLOW_CONTROL_ERROR);
                return Ok(());
            }
            st.send_window = next;
        }
        self.flush_all_pending_data();
        Ok(())
    }

    fn handle_headers(
        &mut self,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        if stream_id == 0 || stream_id.is_multiple_of(2) {
            return Err(ERR_PROTOCOL_ERROR);
        }
        let is_trailer = self
            .streams
            .get(&stream_id)
            .is_some_and(|st| !st.recv_end_stream);
        if is_trailer {
            if (flags & FLAG_END_STREAM) == 0 {
                return Err(ERR_PROTOCOL_ERROR);
            }
        } else {
            if stream_id <= self.last_client_stream_id {
                return Err(ERR_PROTOCOL_ERROR);
            }
            self.last_client_stream_id = stream_id;
        }

        let mut slice = payload;
        if (flags & FLAG_PADDED) != 0 {
            if slice.is_empty() {
                return Err(ERR_PROTOCOL_ERROR);
            }
            let pad_len = slice[0] as usize;
            slice = &slice[1..];
            if pad_len > slice.len() {
                return Err(ERR_PROTOCOL_ERROR);
            }
            slice = &slice[..slice.len() - pad_len];
        }
        if (flags & FLAG_PRIORITY) != 0 {
            if slice.len() < 5 {
                return Err(ERR_PROTOCOL_ERROR);
            }
            slice = &slice[5..];
        }

        let end_stream = (flags & FLAG_END_STREAM) != 0;
        if (flags & FLAG_END_HEADERS) != 0 {
            if is_trailer {
                self.finish_trailers(stream_id, slice, events)
            } else {
                self.finish_headers(stream_id, end_stream, slice, events)
            }
        } else {
            self.continuing = Some(ContinuingHeaders {
                stream_id,
                end_stream,
                is_trailer,
                block: slice.to_vec(),
                started_at: Instant::now(),
            });
            Ok(())
        }
    }

    fn handle_continuation(
        &mut self,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        let Some(mut cont) = self.continuing.take() else {
            return Err(ERR_PROTOCOL_ERROR);
        };
        if stream_id != cont.stream_id {
            return Err(ERR_PROTOCOL_ERROR);
        }
        if cont.block.len() + payload.len() > MAX_HEADER_BYTES {
            return Err(ERR_FRAME_SIZE_ERROR);
        }
        cont.block.extend_from_slice(payload);
        if (flags & FLAG_END_HEADERS) != 0 {
            if cont.is_trailer {
                self.finish_trailers(cont.stream_id, &cont.block, events)
            } else {
                self.finish_headers(cont.stream_id, cont.end_stream, &cont.block, events)
            }
        } else {
            self.continuing = Some(cont);
            Ok(())
        }
    }

    fn finish_trailers(
        &mut self,
        stream_id: u32,
        block: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        let decoded = self
            .decoder
            .decode(block)
            .map_err(|_| ERR_COMPRESSION_ERROR)?;
        if decoded.len() > MAX_HEADERS {
            return Err(ERR_PROTOCOL_ERROR);
        }

        let mut trailers: Vec<(String, String)> = Vec::with_capacity(decoded.len());
        for (raw_name, raw_val) in decoded {
            let name = String::from_utf8(raw_name).map_err(|_| ERR_PROTOCOL_ERROR)?;
            let val = String::from_utf8(raw_val).map_err(|_| ERR_PROTOCOL_ERROR)?;
            if name.starts_with(':')
                || name.bytes().any(|b| b.is_ascii_uppercase())
                || !is_valid_token(name.as_bytes())
                || val.contains('\r')
                || val.contains('\n')
            {
                return Err(ERR_PROTOCOL_ERROR);
            }
            if !is_forbidden_trailer_name(&name) {
                trailers.push((name, val));
            }
        }

        let body_finish_err = {
            let Some(st) = self.streams.get_mut(&stream_id) else {
                return Err(ERR_PROTOCOL_ERROR);
            };
            if st.recv_end_stream {
                return Err(ERR_PROTOCOL_ERROR);
            }
            st.recv_end_stream = true;
            if st.rejected {
                let _ = st.input_stream.take();
                None
            } else if let Some(bs) = st.input_stream.take() {
                bs.finish(trailers);
                None
            } else {
                let body_buf = std::mem::take(&mut st.recv_body);
                if let Some(mut req) = st.pending_req.take() {
                    match body_buf.finish() {
                        Ok(FinishedBody::Empty) => {
                            req.trailers = trailers;
                            events.push(H2Event::Request(req));
                            None
                        }
                        Ok(FinishedBody::Memory(v)) => {
                            req.body = v;
                            req.trailers = trailers;
                            events.push(H2Event::Request(req));
                            None
                        }
                        Ok(FinishedBody::File { file, len }) => {
                            req.body_file = Some((file, len));
                            req.trailers = trailers;
                            events.push(H2Event::Request(req));
                            None
                        }
                        Err(_) => Some(()),
                    }
                } else {
                    None
                }
            }
        };
        if let Some(()) = body_finish_err {
            self.send_rst_stream(stream_id, ERR_INTERNAL_ERROR);
            return Ok(());
        }
        self.gc_streams();
        Ok(())
    }

    fn finish_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        let decoded = self
            .decoder
            .decode(block)
            .map_err(|_| ERR_COMPRESSION_ERROR)?;

        let mut method = String::new();
        let mut path = String::new();
        let mut authority = String::new();
        let mut scheme = String::new();
        let mut cookie_parts: Vec<String> = Vec::new();
        let mut headers: Vec<(String, String)> = Vec::with_capacity(decoded.len());
        let mut saw_regular = false;
        let mut saw_host = false;
        let mut declared_content_length: Option<usize> = None;
        let mut expect_header: Option<String> = None;

        for (raw_name, raw_val) in decoded {
            let name = String::from_utf8(raw_name).map_err(|_| ERR_PROTOCOL_ERROR)?;
            let val = String::from_utf8(raw_val).map_err(|_| ERR_PROTOCOL_ERROR)?;
            if name.starts_with(':') {
                if saw_regular {
                    return Err(ERR_PROTOCOL_ERROR);
                }
                match name.as_str() {
                    ":method" => {
                        if !method.is_empty() || val.is_empty() {
                            return Err(ERR_PROTOCOL_ERROR);
                        }
                        method = val;
                    }
                    ":path" => {
                        if !path.is_empty() || val.is_empty() {
                            return Err(ERR_PROTOCOL_ERROR);
                        }
                        path = val;
                    }
                    ":authority" => authority = val,
                    ":scheme" => scheme = val,
                    _ => return Err(ERR_PROTOCOL_ERROR),
                }
            } else {
                saw_regular = true;
                if name.bytes().any(|b| b.is_ascii_uppercase()) {
                    return Err(ERR_PROTOCOL_ERROR);
                }
                if name == "cookie" {
                    cookie_parts.push(val);
                } else {
                    if name == "host" {
                        saw_host = true;
                    } else if name == "content-length" {
                        if let Ok(cl) = val.trim().parse::<usize>() {
                            declared_content_length = Some(cl);
                        }
                    } else if name == "expect" {
                        expect_header = Some(val.clone());
                    }
                    headers.push((name, val));
                }
            }
        }

        if method.is_empty() || path.is_empty() {
            return Err(ERR_PROTOCOL_ERROR);
        }
        if !saw_host && !authority.is_empty() {
            headers.push(("host".to_string(), authority.clone()));
        }
        if !cookie_parts.is_empty() {
            headers.push(("cookie".to_string(), cookie_parts.join("; ")));
        }

        let mut req = H2Request {
            stream_id,
            method,
            path,
            authority,
            scheme,
            headers,
            body: Vec::new(),
            body_file: None,
            body_stream: None,
            trailers: Vec::new(),
        };

        let now = Instant::now();
        if end_stream {
            self.streams.insert(
                stream_id,
                H2Stream {
                    recv_end_stream: true,
                    rejected: false,
                    in_flight: false,
                    response_started: false,
                    timed_out: false,
                    activity_since: now,
                    pending_req: None,
                    input_stream: None,
                    recv_body: BodyBuffer::new(),
                    recv_consumed: 0,
                    recv_bytes: 0,
                    send_window: self.peer_initial_window as i64,
                    pending_send: VecDeque::new(),
                    pending_trailers: None,
                    send_end_stream: false,
                    end_stream_sent: false,
                    stream_ctrl: None,
                },
            );
            events.push(H2Event::Request(req));
        } else {
            let oversized = self.max_body_size > 0
                && declared_content_length.is_some_and(|cl| cl > self.max_body_size);
            let trimmed_expect = expect_header.as_deref().map(str::trim).unwrap_or("");
            let bad_expect =
                !trimmed_expect.is_empty() && !trimmed_expect.eq_ignore_ascii_case("100-continue");
            let wants_continue = !oversized && trimmed_expect.eq_ignore_ascii_case("100-continue");
            let rejected = oversized || bad_expect;

            if !rejected && self.stream_input {
                let bs = Arc::new(BodyStream::new());
                req.body_stream = Some(Arc::clone(&bs));
                self.streams.insert(
                    stream_id,
                    H2Stream {
                        recv_end_stream: false,
                        rejected: false,
                        in_flight: false,
                        response_started: false,
                        timed_out: false,
                        activity_since: now,
                        pending_req: None,
                        input_stream: Some(bs),
                        recv_body: BodyBuffer::new(),
                        recv_consumed: 0,
                        recv_bytes: 0,
                        send_window: self.peer_initial_window as i64,
                        pending_send: VecDeque::new(),
                        pending_trailers: None,
                        send_end_stream: false,
                        end_stream_sent: false,
                        stream_ctrl: None,
                    },
                );
                if wants_continue {
                    self.send_continue(stream_id);
                }
                events.push(H2Event::Request(req));
                return Ok(());
            }

            self.streams.insert(
                stream_id,
                H2Stream {
                    recv_end_stream: false,
                    rejected,
                    in_flight: false,
                    response_started: false,
                    timed_out: false,
                    activity_since: now,
                    pending_req: if rejected { None } else { Some(req) },
                    input_stream: None,
                    recv_body: BodyBuffer::new(),
                    recv_consumed: 0,
                    recv_bytes: 0,
                    send_window: self.peer_initial_window as i64,
                    pending_send: VecDeque::new(),
                    pending_trailers: None,
                    send_end_stream: false,
                    end_stream_sent: false,
                    stream_ctrl: None,
                },
            );
            if oversized {
                self.send_response(stream_id, 413, &[], b"", true, None);
            } else if bad_expect {
                self.send_response(stream_id, 417, &[], b"", true, None);
            } else if wants_continue {
                self.send_continue(stream_id);
            }
        }
        Ok(())
    }

    fn replenish_conn_window(&mut self, raw_len: u32) {
        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(raw_len);
        if self.conn_recv_consumed >= WINDOW_REPLENISH_THRESHOLD {
            let inc = self.conn_recv_consumed;
            self.conn_recv_consumed = 0;
            self.push_frame(FRAME_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes());
        }
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        if stream_id == 0 {
            return Err(ERR_PROTOCOL_ERROR);
        }
        let raw_len = payload.len() as u32;
        let mut slice = payload;
        if (flags & FLAG_PADDED) != 0 {
            if slice.is_empty() {
                return Err(ERR_PROTOCOL_ERROR);
            }
            let pad_len = slice[0] as usize;
            slice = &slice[1..];
            if pad_len > slice.len() {
                return Err(ERR_PROTOCOL_ERROR);
            }
            slice = &slice[..slice.len() - pad_len];
        }

        let end_stream = (flags & FLAG_END_STREAM) != 0;
        let Some(st) = self.streams.get_mut(&stream_id) else {
            self.replenish_conn_window(raw_len);
            return Ok(());
        };
        if st.recv_end_stream {
            if st.timed_out {
                self.replenish_conn_window(raw_len);
                self.gc_streams();
                return Ok(());
            }
            self.send_rst_stream(stream_id, ERR_PROTOCOL_ERROR);
            return Ok(());
        }
        if st.rejected {
            if end_stream {
                st.recv_end_stream = true;
            }
            self.replenish_conn_window(raw_len);
            self.gc_streams();
            return Ok(());
        }
        if st.input_stream.is_some() {
            st.recv_bytes = st.recv_bytes.saturating_add(slice.len() as u64);
            let exceeding = self.max_body_size > 0 && st.recv_bytes > self.max_body_size as u64;
            if exceeding {
                st.rejected = true;
                if let Some(bs) = st.input_stream.take() {
                    bs.fail(InputStreamError::TooLarge);
                }
                if end_stream {
                    st.recv_end_stream = true;
                }
                let send_413 = !st.response_started;
                self.replenish_conn_window(raw_len);
                if send_413 {
                    self.send_response(stream_id, 413, &[], b"", true, None);
                } else {
                    self.send_rst_stream(stream_id, ERR_CANCEL);
                }
                return Ok(());
            }
            let mut pad_update = 0u32;
            if !slice.is_empty() {
                st.activity_since = Instant::now();
                if let Some(ref bs) = st.input_stream {
                    if !bs.is_closed_by_reader() {
                        bs.push_chunk(slice);
                    }
                }
            }
            if end_stream {
                st.recv_end_stream = true;
                if let Some(bs) = st.input_stream.take() {
                    bs.finish(Vec::new());
                }
            } else {
                let pad_overhead = raw_len.saturating_sub(slice.len() as u32);
                if pad_overhead > 0 {
                    st.recv_consumed = st.recv_consumed.saturating_add(pad_overhead);
                    if st.recv_consumed >= WINDOW_REPLENISH_THRESHOLD {
                        pad_update = st.recv_consumed;
                        st.recv_consumed = 0;
                    }
                }
            }
            self.replenish_conn_window(raw_len);
            if pad_update > 0 {
                self.push_frame(FRAME_WINDOW_UPDATE, 0, stream_id, &pad_update.to_be_bytes());
            }
            self.gc_streams();
            return Ok(());
        }
        let exceeding = self.max_body_size > 0
            && st.recv_body.len().saturating_add(slice.len() as u64) > self.max_body_size as u64;
        if exceeding {
            st.rejected = true;
            st.recv_body = BodyBuffer::new();
            st.pending_req = None;
            if end_stream {
                st.recv_end_stream = true;
            }
            self.replenish_conn_window(raw_len);
            self.send_response(stream_id, 413, &[], b"", true, None);
            return Ok(());
        }
        if st.recv_body.write_all(slice).is_err() {
            self.send_rst_stream(stream_id, ERR_INTERNAL_ERROR);
            return Ok(());
        }
        if !slice.is_empty() {
            st.activity_since = Instant::now();
        }

        let mut stream_update = 0u32;
        if !end_stream {
            st.recv_consumed = st.recv_consumed.saturating_add(raw_len);
            if st.recv_consumed >= WINDOW_REPLENISH_THRESHOLD {
                stream_update = st.recv_consumed;
                st.recv_consumed = 0;
            }
        } else {
            st.recv_end_stream = true;
            let body_buf = std::mem::take(&mut st.recv_body);
            if let Some(mut req) = st.pending_req.take() {
                match body_buf.finish() {
                    Ok(FinishedBody::Empty) => {}
                    Ok(FinishedBody::Memory(v)) => req.body = v,
                    Ok(FinishedBody::File { file, len }) => req.body_file = Some((file, len)),
                    Err(_) => {
                        self.send_rst_stream(stream_id, ERR_INTERNAL_ERROR);
                        return Ok(());
                    }
                }
                events.push(H2Event::Request(req));
            }
        }

        self.replenish_conn_window(raw_len);

        if stream_update > 0 {
            self.push_frame(
                FRAME_WINDOW_UPDATE,
                0,
                stream_id,
                &stream_update.to_be_bytes(),
            );
        }
        Ok(())
    }

    fn handle_rst_stream(
        &mut self,
        stream_id: u32,
        payload: &[u8],
        events: &mut Vec<H2Event>,
    ) -> Result<(), u32> {
        if stream_id == 0 || payload.len() != 4 {
            return Err(ERR_FRAME_SIZE_ERROR);
        }
        if let Some(mut st) = self.streams.remove(&stream_id) {
            if let Some(ctrl) = st.stream_ctrl.take() {
                ctrl.mark_closed();
            }
            if let Some(bs) = st.input_stream.take() {
                bs.fail(InputStreamError::Aborted);
            }
            if st.in_flight {
                events.push(H2Event::StreamReset(stream_id));
            }
        }
        Ok(())
    }
}

#[inline]
pub fn is_hop_by_hop_lower(name_lower: &[u8]) -> bool {
    matches!(
        name_lower,
        b"connection"
            | b"keep-alive"
            | b"transfer-encoding"
            | b"upgrade"
            | b"proxy-connection"
            | b"rack.hijack"
    )
}

#[inline]
fn push_span(buf: &mut Vec<u8>, bytes: &[u8]) -> Span {
    let off = buf.len() as u32;
    buf.extend_from_slice(bytes);
    Span {
        start: off,
        len: bytes.len() as u32,
    }
}

pub fn h2_request_to_parsed(
    req: H2Request,
    req_id: u64,
    cors: &CorsEngine,
    mut buf: Vec<u8>,
) -> ParsedRequest {
    buf.clear();
    let (raw_path, raw_query) = match req.path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.path.as_str(), ""),
    };

    let method = match req.method.as_str() {
        "GET" => MethodKind::Get,
        "POST" => MethodKind::Post,
        "PUT" => MethodKind::Put,
        "PATCH" => MethodKind::Patch,
        "DELETE" => MethodKind::Delete,
        "OPTIONS" => MethodKind::Options,
        "HEAD" => MethodKind::Head,
        "QUERY" => MethodKind::Query,
        _ => MethodKind::Other(push_span(&mut buf, req.method.as_bytes())),
    };
    let is_head = matches!(method, MethodKind::Head);
    let path_info = push_span(&mut buf, raw_path.as_bytes());
    let query_string = push_span(&mut buf, raw_query.as_bytes());

    let mut headers = ParsedHeaders::Inline {
        buf: [(HeaderKeyKind::Host, Span::empty()); INLINE_HEADERS],
        len: 0,
    };
    let mut origin_val: Option<String> = None;
    for (k, v) in req.headers {
        if k == "origin" && origin_val.is_none() {
            origin_val = Some(v.clone());
        }
        let k_span = push_span(&mut buf, k.as_bytes());
        let v_span = push_span(&mut buf, v.as_bytes());
        let entry = (classify_header(&k, k_span), v_span);
        match &mut headers {
            ParsedHeaders::Inline { buf: arr, len } if *len < INLINE_HEADERS => {
                arr[*len] = entry;
                *len += 1;
            }
            ParsedHeaders::Inline { buf: arr, len } => {
                let mut vec = Vec::with_capacity(*len + 8);
                vec.extend_from_slice(&arr[..*len]);
                vec.push(entry);
                headers = ParsedHeaders::Heap(vec);
            }
            ParsedHeaders::Heap(vec) => vec.push(entry),
        }
    }

    let pending_cors = if cors.has_rules() {
        origin_val.and_then(|orig| cors.evaluate_actual(raw_path.as_bytes(), orig.as_bytes()))
    } else {
        None
    };

    let decoded_body = if req.body.is_empty() {
        None
    } else {
        Some(req.body)
    };

    ParsedRequest {
        req_id,
        h2_stream_id: req.stream_id,
        enqueued_at_ns: 0,
        raw_buf: buf,
        method,
        path_info,
        query_string,
        headers,
        body: Span::empty(),
        decoded_body,
        body_file: req.body_file,
        body_stream: req.body_stream,
        http11: true,
        keep_alive: true,
        is_head,
        is_tls: false,
        is_h3: false,
        h3_alt_svc_port: 0,
        client_cert_verified: false,
        remote_addr: None,
        pending_cors,
        trailers: req.trailers,
    }
}

#[inline]
fn filter_h2_trailers(trailers: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(trailers.len());
    for (k, v) in trailers {
        let trimmed_k = k.trim();
        if !is_valid_token(trimmed_k.as_bytes()) {
            continue;
        }
        let k_lower = trimmed_k.to_ascii_lowercase();
        if is_forbidden_trailer_name(&k_lower) || v.contains('\r') || v.contains('\n') {
            continue;
        }
        let val_trimmed = v.trim_matches(|c| c == ' ' || c == '\t').to_string();
        out.push((k_lower, val_trimmed));
    }
    out
}
