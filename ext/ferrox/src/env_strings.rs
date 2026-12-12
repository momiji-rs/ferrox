use magnus::{prelude::*, value::Opaque, Error, RModule, RString, Ruby, Value};
use std::sync::OnceLock;

pub struct EnvStrings {
    pub k_request_method: Opaque<RString>,
    pub k_path_info: Opaque<RString>,
    pub k_query_string: Opaque<RString>,
    pub k_script_name: Opaque<RString>,
    pub k_server_name: Opaque<RString>,
    pub k_server_port: Opaque<RString>,
    pub k_server_protocol: Opaque<RString>,
    pub k_rack_url_scheme: Opaque<RString>,
    pub k_rack_input: Opaque<RString>,
    pub k_rack_errors: Opaque<RString>,
    pub k_rack_hijack_q: Opaque<RString>,
    pub k_rack_upgrade_q: Opaque<RString>,
    pub k_remote_addr: Opaque<RString>,
    pub k_ssl_client_verify: Opaque<RString>,
    pub v_ssl_verify_success: Opaque<RString>,

    pub k_content_type: Opaque<RString>,
    pub k_content_length: Opaque<RString>,
    pub k_http_host: Opaque<RString>,
    pub k_http_user_agent: Opaque<RString>,
    pub k_http_accept: Opaque<RString>,
    pub k_http_accept_encoding: Opaque<RString>,
    pub k_http_accept_language: Opaque<RString>,
    pub k_http_connection: Opaque<RString>,
    pub k_http_origin: Opaque<RString>,
    pub k_http_cookie: Opaque<RString>,
    pub k_http_authorization: Opaque<RString>,
    pub k_http_cache_control: Opaque<RString>,
    pub k_http_acrm: Opaque<RString>,
    pub k_http_acrh: Opaque<RString>,
    pub k_http_x_forwarded_for: Opaque<RString>,
    pub k_http_x_forwarded_proto: Opaque<RString>,
    pub k_http_x_request_id: Opaque<RString>,

    pub v_get: Opaque<RString>,
    pub v_post: Opaque<RString>,
    pub v_put: Opaque<RString>,
    pub v_patch: Opaque<RString>,
    pub v_delete: Opaque<RString>,
    pub v_options: Opaque<RString>,
    pub v_head: Opaque<RString>,
    pub v_query: Opaque<RString>,
    pub v_empty: Opaque<RString>,
    pub v_http11: Opaque<RString>,
    pub v_http10: Opaque<RString>,
    pub v_http2: Opaque<RString>,
    pub v_http3: Opaque<RString>,
    pub v_http: Opaque<RString>,
    pub v_https: Opaque<RString>,
    pub v_server_name: Opaque<RString>,
    pub v_server_port: Opaque<RString>,
    pub v_remote_addr: Opaque<RString>,
    pub v_host_header: Opaque<RString>,
    pub host_header_bytes: String,
    pub v_keep_alive: Opaque<RString>,
    pub v_close: Opaque<RString>,
    pub v_any_accept: Opaque<RString>,
    pub v_app_json: Opaque<RString>,
    pub v_text_plain: Opaque<RString>,
    pub v_form_urlencoded: Opaque<RString>,
    pub v_zero: Opaque<RString>,
    pub v_one: Opaque<RString>,

    pub v_empty_input: Opaque<Value>,
    pub v_errors_stream: Opaque<Value>,
    pub c_stringio: Opaque<Value>,
    pub c_file_input: Opaque<Value>,
    pub c_stream_input: Opaque<Value>,
}

static ENV_STRINGS: OnceLock<EnvStrings> = OnceLock::new();

fn pin_frozen(ruby: &Ruby, s: &str) -> Opaque<RString> {
    let rstr = ruby.str_new(s);
    rstr.freeze();
    ruby.gc_register_mark_object(rstr);
    Opaque::from(rstr)
}

pub fn init_env_cache(
    ruby: &Ruby,
    server_name: String,
    server_port: String,
    empty_input: Value,
    errors_stream: Value,
    stringio_class: Value,
    file_input_class: Value,
) -> Result<(), Error> {
    ruby.gc_register_mark_object(empty_input);
    ruby.gc_register_mark_object(errors_stream);
    ruby.gc_register_mark_object(stringio_class);
    ruby.gc_register_mark_object(file_input_class);
    let stream_input_class: Value = ruby
        .class_object()
        .const_get::<_, RModule>("Ferrox")?
        .const_get("StreamInput")?;
    ruby.gc_register_mark_object(stream_input_class);

    let _ = ENV_STRINGS.get_or_init(|| EnvStrings {
        k_request_method: pin_frozen(ruby, "REQUEST_METHOD"),
        k_path_info: pin_frozen(ruby, "PATH_INFO"),
        k_query_string: pin_frozen(ruby, "QUERY_STRING"),
        k_script_name: pin_frozen(ruby, "SCRIPT_NAME"),
        k_server_name: pin_frozen(ruby, "SERVER_NAME"),
        k_server_port: pin_frozen(ruby, "SERVER_PORT"),
        k_server_protocol: pin_frozen(ruby, "SERVER_PROTOCOL"),
        k_rack_url_scheme: pin_frozen(ruby, "rack.url_scheme"),
        k_rack_input: pin_frozen(ruby, "rack.input"),
        k_rack_errors: pin_frozen(ruby, "rack.errors"),
        k_rack_hijack_q: pin_frozen(ruby, "rack.hijack?"),
        k_rack_upgrade_q: pin_frozen(ruby, "rack.upgrade?"),
        k_remote_addr: pin_frozen(ruby, "REMOTE_ADDR"),
        k_ssl_client_verify: pin_frozen(ruby, "SSL_CLIENT_VERIFY"),
        v_ssl_verify_success: pin_frozen(ruby, "SUCCESS"),

        k_content_type: pin_frozen(ruby, "CONTENT_TYPE"),
        k_content_length: pin_frozen(ruby, "CONTENT_LENGTH"),
        k_http_host: pin_frozen(ruby, "HTTP_HOST"),
        k_http_user_agent: pin_frozen(ruby, "HTTP_USER_AGENT"),
        k_http_accept: pin_frozen(ruby, "HTTP_ACCEPT"),
        k_http_accept_encoding: pin_frozen(ruby, "HTTP_ACCEPT_ENCODING"),
        k_http_accept_language: pin_frozen(ruby, "HTTP_ACCEPT_LANGUAGE"),
        k_http_connection: pin_frozen(ruby, "HTTP_CONNECTION"),
        k_http_origin: pin_frozen(ruby, "HTTP_ORIGIN"),
        k_http_cookie: pin_frozen(ruby, "HTTP_COOKIE"),
        k_http_authorization: pin_frozen(ruby, "HTTP_AUTHORIZATION"),
        k_http_cache_control: pin_frozen(ruby, "HTTP_CACHE_CONTROL"),
        k_http_acrm: pin_frozen(ruby, "HTTP_ACCESS_CONTROL_REQUEST_METHOD"),
        k_http_acrh: pin_frozen(ruby, "HTTP_ACCESS_CONTROL_REQUEST_HEADERS"),
        k_http_x_forwarded_for: pin_frozen(ruby, "HTTP_X_FORWARDED_FOR"),
        k_http_x_forwarded_proto: pin_frozen(ruby, "HTTP_X_FORWARDED_PROTO"),
        k_http_x_request_id: pin_frozen(ruby, "HTTP_X_REQUEST_ID"),

        v_get: pin_frozen(ruby, "GET"),
        v_post: pin_frozen(ruby, "POST"),
        v_put: pin_frozen(ruby, "PUT"),
        v_patch: pin_frozen(ruby, "PATCH"),
        v_delete: pin_frozen(ruby, "DELETE"),
        v_options: pin_frozen(ruby, "OPTIONS"),
        v_head: pin_frozen(ruby, "HEAD"),
        v_query: pin_frozen(ruby, "QUERY"),
        v_empty: pin_frozen(ruby, ""),
        v_http11: pin_frozen(ruby, "HTTP/1.1"),
        v_http10: pin_frozen(ruby, "HTTP/1.0"),
        v_http2: pin_frozen(ruby, "HTTP/2"),
        v_http3: pin_frozen(ruby, "HTTP/3"),
        v_http: pin_frozen(ruby, "http"),
        v_https: pin_frozen(ruby, "https"),
        v_server_name: pin_frozen(ruby, &server_name),
        v_server_port: pin_frozen(ruby, &server_port),
        v_remote_addr: pin_frozen(ruby, "127.0.0.1"),
        v_host_header: pin_frozen(ruby, &format!("{server_name}:{server_port}")),
        host_header_bytes: format!("{server_name}:{server_port}"),
        v_keep_alive: pin_frozen(ruby, "keep-alive"),
        v_close: pin_frozen(ruby, "close"),
        v_any_accept: pin_frozen(ruby, "*/*"),
        v_app_json: pin_frozen(ruby, "application/json"),
        v_text_plain: pin_frozen(ruby, "text/plain"),
        v_form_urlencoded: pin_frozen(ruby, "application/x-www-form-urlencoded"),
        v_zero: pin_frozen(ruby, "0"),
        v_one: pin_frozen(ruby, "1"),

        v_empty_input: Opaque::from(empty_input),
        v_errors_stream: Opaque::from(errors_stream),
        c_stringio: Opaque::from(stringio_class),
        c_file_input: Opaque::from(file_input_class),
        c_stream_input: Opaque::from(stream_input_class),
    });

    Ok(())
}

#[inline]
pub fn get() -> &'static EnvStrings {
    ENV_STRINGS
        .get()
        .expect("Ferrox::Native.init_env_cache must be called before starting workers")
}
