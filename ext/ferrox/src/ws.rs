use ferrox_core::ws::{
    build_handshake_response, compute_accept_key, encode_binary, encode_close, encode_ping,
    encode_pong, encode_text, WsDecoder, WsEvent,
};
use magnus::r_hash::ForEach;
use magnus::{
    prelude::*, DataTypeFunctions, Error, RArray, RHash, RString, Ruby, TypedData, Value,
};
use parking_lot::Mutex;

#[derive(TypedData)]
#[magnus(class = "Ferrox::Native::WebSocket", free_immediately, size)]
pub struct NativeWebSocket {
    inner: Mutex<WsDecoder>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativeWebSocket>();
};

impl DataTypeFunctions for NativeWebSocket {
    fn size(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        if let Some(dec) = self.inner.try_lock() {
            base + dec.buffer_capacity()
        } else {
            base
        }
    }
}

impl NativeWebSocket {
    pub fn new(max_message_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(WsDecoder::new(max_message_bytes)),
        }
    }

    pub fn compute_accept_key(key: String) -> String {
        compute_accept_key(&key)
    }

    pub fn build_handshake(
        ruby: &Ruby,
        key: String,
        protocol: Option<String>,
        extra_headers: Value,
    ) -> Result<RString, Error> {
        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(h) = RHash::from_value(extra_headers) {
            h.foreach(|k: Value, v: Value| -> Result<ForEach, Error> {
                if !v.is_nil() {
                    let ks = k.to_r_string()?.to_string()?;
                    let vs = v.to_r_string()?.to_string()?;
                    pairs.push((ks, vs));
                }
                Ok(ForEach::Continue)
            })?;
        }
        let bytes = build_handshake_response(&key, protocol.as_deref(), &pairs);
        Ok(ruby.str_from_slice(&bytes))
    }

    pub fn encode_text(ruby: &Ruby, msg: RString) -> Result<RString, Error> {
        let slice = unsafe { msg.as_slice() };
        let s = std::str::from_utf8(slice).map_err(|_| {
            Error::new(
                ruby.exception_encoding_error(),
                "WebSocket text payload must be valid UTF-8",
            )
        })?;
        Ok(ruby.str_from_slice(&encode_text(s)))
    }

    pub fn encode_binary(ruby: &Ruby, msg: RString) -> RString {
        let slice = unsafe { msg.as_slice() };
        ruby.str_from_slice(&encode_binary(slice))
    }

    pub fn encode_ping(ruby: &Ruby, msg: RString) -> RString {
        let slice = unsafe { msg.as_slice() };
        ruby.str_from_slice(&encode_ping(slice))
    }

    pub fn encode_pong(ruby: &Ruby, msg: RString) -> RString {
        let slice = unsafe { msg.as_slice() };
        ruby.str_from_slice(&encode_pong(slice))
    }

    pub fn encode_close(ruby: &Ruby, code: u16, reason: String) -> RString {
        ruby.str_from_slice(&encode_close(code, &reason))
    }

    pub fn feed(ruby: &Ruby, rb_self: &Self, chunk: RString) -> Result<RArray, Error> {
        let slice = unsafe { chunk.as_slice() };
        let res = rb_self.inner.lock().feed(slice);
        let out = ruby.ary_new();

        match res {
            Ok(events) => {
                for ev in events {
                    match ev {
                        WsEvent::Text(txt) => {
                            let rtxt = ruby.str_new(&txt);
                            let entry = ruby.ary_new_from_values(&[
                                ruby.to_symbol("text").as_value(),
                                rtxt.as_value(),
                            ]);
                            out.push(entry)?;
                        }
                        WsEvent::Binary(bytes) => {
                            let rbytes = ruby.str_from_slice(&bytes);
                            let entry = ruby.ary_new_from_values(&[
                                ruby.to_symbol("binary").as_value(),
                                rbytes.as_value(),
                            ]);
                            out.push(entry)?;
                        }
                        WsEvent::Ping(bytes) => {
                            let rbytes = ruby.str_from_slice(&bytes);
                            let entry = ruby.ary_new_from_values(&[
                                ruby.to_symbol("ping").as_value(),
                                rbytes.as_value(),
                            ]);
                            out.push(entry)?;
                        }
                        WsEvent::Pong(bytes) => {
                            let rbytes = ruby.str_from_slice(&bytes);
                            let entry = ruby.ary_new_from_values(&[
                                ruby.to_symbol("pong").as_value(),
                                rbytes.as_value(),
                            ]);
                            out.push(entry)?;
                        }
                        WsEvent::Close { code, reason } => {
                            let entry = ruby.ary_new_from_values(&[
                                ruby.to_symbol("close").as_value(),
                                ruby.integer_from_u64(u64::from(code)).as_value(),
                                ruby.str_new(&reason).as_value(),
                            ]);
                            out.push(entry)?;
                        }
                    }
                }
            }
            Err(err) => {
                let entry = ruby.ary_new_from_values(&[
                    ruby.to_symbol("error").as_value(),
                    ruby.integer_from_u64(u64::from(err.code)).as_value(),
                    ruby.str_new(err.reason).as_value(),
                ]);
                out.push(entry)?;
            }
        }

        Ok(out)
    }
}
