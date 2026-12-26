//! cfdso — Cloudflare Tunnel ("argo") compiled as a Rust cdylib.
//!
//! ABI-compatible with sbx-native's `bot.so`:
//!   int StartCloudflared(const char *payload_json);   // blocks until Stop xxx
//!   int StopCloudflared(void);
//!
//! `payload_json` is `{"args":[...]}` with the cloudflared CLI subset the
//! sbx-native scripts emit: `tunnel --url http://localhost:8001` (quick tunnel),
//! `tunnel run --token <t>` (named tunnel) or `tunnel --config tunnel.yml run`.
//!
//! The tunnel forwards to the local origin as a transparent HTTP/1.1 reverse
//! proxy, including WebSocket upgrades, which is what makes VMess-WS work.

use std::ffi::{c_char, c_int, CStr};
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Logger;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use http_body_util::{BodyStream, StreamBody};
use hyper::body::{Body as HyperBody, Frame, Incoming, SizeHint};
use hyper_util::rt::TokioIo;
use libcfd::{
    create_quick_tunnel, websocket_accept, Body, EdgeConnector, EdgeOptions, HttpOrigin,
    HttpResponder, NamedTunnel, Origin, QuickTunnelOptions, Request as CfdRequest,
    Response as CfdResponse, Stream as CfdStream, StreamOrigin, Transport, Tunnel,
    WebSocketConnection, WebSocketResponder,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::io::{ReaderStream, StreamReader};

// ---------------------------------------------------------------- CLI subset

#[derive(Debug, Default)]
pub struct Options {
    target: Option<String>,
    token: Option<String>,
    config: Option<PathBuf>,
    pub(crate) logfile: Option<PathBuf>,
    protocol: Option<String>,
    edge_ip_version: Option<String>,
    region: Option<String>,
    host_header: Option<String>,
    ha_connections: usize,
}

/// Cloudflared's default: four edge connections to the Cloudflare global
/// network, so the dashboard reports the tunnel Healthy instead of Degraded.
/// The dashboard only calls a tunnel Healthy at four live connections.
const DEFAULT_HA_CONNECTIONS: usize = 4;
const MAX_HA_CONNECTIONS: usize = 16;

pub(crate) fn parse_payload(json: &str) -> Result<Options, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let args: Vec<String> = value
        .get("args")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .ok_or("payload has no args array")?;
    parse_args(&args)
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "tunnel" || arg == "run" {
            i += 1;
            continue;
        }
        if let Some(flag) = arg.strip_prefix("--") {
            let (name, inline) = match flag.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (flag, None),
            };
            let takes_value = matches!(
                name,
                "url"
                    | "token"
                    | "config"
                    | "logfile"
                    | "loglevel"
                    | "protocol"
                    | "edge-ip-version"
                    | "region"
                    | "metrics"
                    | "hostname"
                    | "http-host-header"
                    | "ha-connections"
                    | "origin-cert"
                    | "credentials-file"
                    | "output"
            );
            let value = if takes_value {
                if let Some(v) = inline {
                    Some(v)
                } else {
                    i += 1;
                    args.get(i).cloned()
                }
            } else {
                None
            };
            match name {
                "url" => opts.target = value,
                "token" => opts.token = value,
                "config" => opts.config = value.map(PathBuf::from),
                "logfile" => opts.logfile = value.map(PathBuf::from),
                "protocol" => opts.protocol = value,
                "edge-ip-version" => opts.edge_ip_version = value,
                "region" => opts.region = value,
                "http-host-header" => opts.host_header = value,
                "ha-connections" => {
                    if let Some(v) = value {
                        match v.parse::<usize>() {
                            Ok(n) if n >= 1 && n <= MAX_HA_CONNECTIONS => {
                                opts.ha_connections = n
                            }
                            Ok(n) if n > MAX_HA_CONNECTIONS => {
                                eprintln!("cfdso: ha-connections {n} above {MAX_HA_CONNECTIONS}, clamping");
                                opts.ha_connections = MAX_HA_CONNECTIONS;
                            }
                            Ok(_) => eprintln!("cfdso: ignoring ha-connections 0"),
                            Err(_) => eprintln!("cfdso: bad ha-connections {v:?}"),
                        }
                    }
                }
                // accepted and ignored (no autoupdate, metrics, etc. in-process)
                "no-autoupdate" | "loglevel" | "metrics" | "hostname"
                | "origin-cert" | "credentials-file" | "output" | "autoupdate-freq" => {}
                other => eprintln!("cfdso: ignoring unknown flag --{other}"),
            }
        }
        i += 1;
    }
    Ok(opts)
}

#[derive(Debug, Default)]
struct TunnelConfig {
    credentials: Option<PathBuf>,
    service: Option<String>,
    protocol: Option<String>,
    host_header: Option<String>,
}

/// Minimal YAML reader for the tunnel.yml cloudflared-style config the
/// sbx-native scripts write (flat keys + ingress list of `hostname:`/`service:`).
fn parse_tunnel_config(path: &Path) -> Result<TunnelConfig, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let mut cfg = TunnelConfig::default();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(v) = line.strip_prefix("credentials-file:") {
            let v = make_unquote(v.trim());
            let p = PathBuf::from(&v);
            cfg.credentials = Some(if p.is_absolute() { p } else { base.join(p) });
        } else if let Some(v) = line.strip_prefix("protocol:") {
            cfg.protocol = Some(make_unquote(v.trim()));
        } else if let Some(v) = line.strip_prefix("service:") {
            let v = make_unquote(v.trim());
            if cfg.service.is_none() && (v.starts_with("http://") || v.starts_with("https://")) {
                cfg.service = Some(v);
            }
        } else if let Some(v) = line.strip_prefix("httpHostHeader:") {
            cfg.host_header = Some(make_unquote(v.trim()));
        }
    }
    Ok(cfg)
}

fn make_unquote(s: &str) -> String {
    s.trim_matches(|c| c == '"' || c == '\'').to_string()
}

fn parse_origin(url: &str) -> Result<(String, u16), String> {
    let uri: Uri = url
        .parse()
        .map_err(|e| format!("bad origin url {url:?}: {e}"))?;
    if uri.scheme_str() == Some("https") {
        return Err(format!(
            "origin {url:?} is https; cfdso only proxies to plain-http local origins"
        ));
    }
    let host = uri.host().ok_or_else(|| format!("origin {url:?} has no host"))?;
    Ok((host.to_string(), uri.port_u16().unwrap_or(80)))
}

// ---------------------------------------------------------------- HTTP origin

fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
    )
}

/// Request body written to the local origin: either buffered bytes or the
/// streamed edge body.
enum OutBody {
    Bytes(Option<Bytes>),
    Stream(Pin<Box<dyn Stream<Item = Result<Bytes, io::Error>> + Send>>),
}

impl HyperBody for OutBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            OutBody::Bytes(slot) => Poll::Ready(slot.take().map(|b| Ok(Frame::data(b)))),
            OutBody::Stream(stream) => match stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            OutBody::Bytes(slot) => {
                SizeHint::with_exact(slot.as_ref().map(|b| b.len() as u64).unwrap_or(0))
            }
            OutBody::Stream(_) => SizeHint::default(),
        }
    }
}

/// Remote-ingress map pushed by Cloudflare for token tunnels: hostname -> (host, port).
#[derive(Clone, Default)]
struct IngressTable(Arc<std::sync::RwLock<Vec<(String, (String, u16))>>>);

impl IngressTable {
    fn set(&self, pairs: Vec<(String, (String, u16))>) -> bool {
        if let Ok(mut w) = self.0.write() {
            if *w == pairs {
                return false;
            }
            *w = pairs;
            return true;
        }
        false
    }
    fn is_empty(&self) -> bool {
        self.0.read().map(|r| r.is_empty()).unwrap_or(true)
    }
    fn lookup(&self, host: &str) -> Option<(String, u16)> {
        let r = self.0.read().ok()?;
        if r.is_empty() {
            return None;
        }
        let want = host.trim().to_ascii_lowercase();
        let want = want.split(':').next().unwrap_or(&want).to_string();
        for (h, t) in r.iter() {
            if h.eq_ignore_ascii_case(&want) {
                return Some(t.clone());
            }
        }
        r.first().map(|(_, t)| t.clone())
    }
}

fn parse_http_service(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("http://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse().ok()?;
        Some((h.trim_matches('[').trim_matches(']').to_string(), port))
    } else {
        Some((authority.to_string(), 80))
    }
}

#[derive(Clone)]
struct HttpProxy {
    host: String,
    port: u16,
    host_header: Option<String>,
    table: Option<IngressTable>,
    log: Logger,
}

impl HttpProxy {
    fn resolve(&self, host: Option<&str>) -> (String, u16) {
        if let (Some(t), Some(h)) = (&self.table, host) {
            if let Some(target) = t.lookup(h) {
                return target;
            }
        }
        (self.host.clone(), self.port)
    }
}

impl HttpProxy {
    async fn forward(&self, request: CfdRequest) -> Result<CfdResponse, String> {
        let CfdRequest {
            method,
            uri,
            headers,
            mut body,
        } = request;
        let target = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        let mut out_headers = headers.clone();
        for name in out_headers.keys().cloned().collect::<Vec<_>>() {
            if hop_by_hop(&name) {
                out_headers.remove(&name);
            }
        }

        let content_length = out_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let out_body = match content_length {
            // Small known bodies: buffer so hyper keeps Content-Length framing.
            Some(len) if len <= 8 * 1024 * 1024 => {
                let mut buf = Vec::with_capacity(len as usize);
                let mut reader = body.compat();
                reader
                    .read_to_end(&mut buf)
                    .await
                    .map_err(|e| format!("reading request body: {e}"))?;
                OutBody::Bytes(Some(Bytes::from(buf)))
            }
            _ => {
                out_headers.remove(http::header::CONTENT_LENGTH);
                let stream = ReaderStream::new(body.compat());
                OutBody::Stream(Box::pin(stream))
            }
        };

        let host_hint = uri
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).map(str::to_owned));
        let (o_host, o_port) = self.resolve(host_hint.as_deref());
        out_headers.remove(http::header::HOST);
        let host_value = self
            .host_header
            .clone()
            .unwrap_or_else(|| format!("{o_host}:{o_port}"));
        out_headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&host_value).map_err(|e| e.to_string())?,
        );

        let mut request = hyper::Request::new(out_body);
        *request.method_mut() = method;
        *request.uri_mut() = target
            .parse()
            .map_err(|e| format!("bad request target {target:?}: {e}"))?;
        *request.headers_mut() = out_headers;

        let tcp = TcpStream::connect((o_host.as_str(), o_port))
            .await
            .map_err(|e| format!("connect {o_host}:{o_port}: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| format!("http handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let response: hyper::Response<Incoming> = sender
            .send_request(request)
            .await
            .map_err(|e| format!("origin request: {e}"))?;

        let (parts, incoming) = response.into_parts();
        let mut resp_headers = parts.headers;
        for name in resp_headers.keys().cloned().collect::<Vec<_>>() {
            if hop_by_hop(&name) {
                resp_headers.remove(&name);
            }
        }
        let stream = BodyStream::new(incoming).filter_map(|item| async move {
            match item {
                Ok(frame) => frame.into_data().ok().map(Ok::<Bytes, io::Error>),
                Err(e) => Some(Err(io::Error::other(e.to_string()))),
            }
        });
        let body = Body::from_reader(StreamReader::new(stream).compat());
        Ok(CfdResponse::new(parts.status, resp_headers, body))
    }
}

impl HttpOrigin for HttpProxy {
    fn handle(&self, request: CfdRequest, respond: HttpResponder) {
        let me = self.clone();
        tokio::spawn(async move {
            match me.forward(request).await {
                Ok(response) => respond.send(response),
                Err(error) => {
                    me.log.err(&format!("cfdso http origin error: {error}"));
                    respond.send(CfdResponse::new(
                        StatusCode::BAD_GATEWAY,
                        HeaderMap::new(),
                        Body::from_bytes(format!("cfdso origin error: {error}\n").into_bytes()),
                    ));
                }
            }
        });
    }
}

// ---------------------------------------------------------------- WebSocket origin

#[derive(Clone)]
struct WsProxy {
    host: String,
    port: u16,
    host_header: Option<String>,
    table: Option<IngressTable>,
    log: Logger,
}

impl WsProxy {
    fn resolve(&self, host: Option<&str>) -> (String, u16) {
        if let (Some(t), Some(h)) = (&self.table, host) {
            if let Some(target) = t.lookup(h) {
                return target;
            }
        }
        (self.host.clone(), self.port)
    }

    /// Speaks the HTTP/1.1 upgrade to the local origin itself, then hands the
    /// raw post-101 byte stream (already websocket-framed) to libcfd.
    async fn bridge(&self, request: CfdRequest) -> Result<WebSocketConnection, String> {
        let key = request
            .headers
            .get(http::header::SEC_WEBSOCKET_KEY)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let target = request
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        let host_hint = request
            .uri
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| request.headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).map(str::to_owned));
        let (o_host, o_port) = self.resolve(host_hint.as_deref());
        let mut tcp = TcpStream::connect((o_host.as_str(), o_port))
            .await
            .map_err(|e| format!("connect {o_host}:{o_port}: {e}"))?;

        let mut head = format!("GET {target} HTTP/1.1\r\n");
        let mut has_host = false;
        for (name, value) in request.headers.iter() {
            if name == http::header::HOST {
                has_host = true;
            }
            if let Ok(v) = value.to_str() {
                head.push_str(&format!("{}: {v}\r\n", name.as_str()));
            }
        }
        if !has_host {
            let host_value = self
                .host_header
                .clone()
                .unwrap_or_else(|| format!("{o_host}:{o_port}"));
            head.push_str(&format!("host: {host_value}\r\n"));
        }
        // The edge consumes the upgrade headers; the local origin still needs them.
        head.push_str("upgrade: websocket\r\nconnection: Upgrade\r\n");
        head.push_str("\r\n");
        tcp.write_all(head.as_bytes())
            .await
            .map_err(|e| format!("writing upgrade request: {e}"))?;
        tcp.flush().await.map_err(|e| e.to_string())?;

        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = tcp
                .read(&mut tmp)
                .await
                .map_err(|e| format!("reading upgrade response: {e}"))?;
            if n == 0 {
                return Err("origin closed connection before answering upgrade".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 64 * 1024 {
                return Err("origin response head too large".to_string());
            }
        };

        let head_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let leftover = buf[header_end..].to_vec();
        let mut lines = head_text.split("\r\n");
        let status_line = lines.next().unwrap_or_default().to_string();
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if code != 101 {
            return Err(format!("origin refused upgrade: {status_line}"));
        }

        let mut response_headers = HeaderMap::new();
        response_headers.insert(http::header::CONNECTION, HeaderValue::from_static("Upgrade"));
        response_headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        if let Some(key) = &key {
            if let Ok(value) = websocket_accept(key).parse() {
                response_headers.insert(http::header::SEC_WEBSOCKET_ACCEPT, value);
            }
        }
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("sec-websocket-protocol") {
                    if let Ok(v) = HeaderValue::from_str(value.trim()) {
                        response_headers.insert(http::header::SEC_WEBSOCKET_PROTOCOL, v);
                    }
                }
            }
        }

        let io = PrefixedStream {
            prefix: leftover,
            pos: 0,
            inner: tcp,
        };
        Ok(WebSocketConnection {
            response: CfdResponse::new(StatusCode::SWITCHING_PROTOCOLS, response_headers, Body::empty()),
            origin: CfdStream::from_io(io.compat()),
        })
    }
}

/// Bytes already read past the 101 response followed by the live socket:
/// reads drain the prefix first, writes go straight to the socket.
struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn debug_enabled() -> bool {
    std::env::var_os("CFDSO_DEBUG").is_some()
}

impl StreamOrigin<WebSocketResponder> for WsProxy {
    fn connect(&self, request: CfdRequest, respond: WebSocketResponder) {
        if debug_enabled() {
            eprintln!("cfdso ws request: {} {} {:?}", request.method, request.uri, request.headers);
        }
        let me = self.clone();
        tokio::spawn(async move {
            match me.bridge(request).await {
                Ok(connection) => respond.upgrade(connection),
                Err(error) => {
                    let msg = format!("cfdso ws bridge failed: {error}");
                    me.log.err(&msg);
                    respond.fail(msg);
                }
            }
        });
    }
}

// ---------------------------------------------------------------- run

pub(crate) async fn run(opts: Options, log: Logger, stop: tokio::sync::oneshot::Receiver<()>) -> Result<(), String> {
    let mut target = opts.target.clone();
    let mut protocol = opts.protocol.clone();
    let mut host_header = opts.host_header.clone();
    let mut config_credentials = None;

    if let Some(path) = &opts.config {
        let cfg = parse_tunnel_config(path)?;
        if target.is_none() {
            target = cfg.service;
        }
        if protocol.is_none() {
            protocol = cfg.protocol;
        }
        if host_header.is_none() {
            host_header = cfg.host_header;
        }
        config_credentials = cfg.credentials;
    }

    let target = target.unwrap_or_else(|| "http://localhost:8001".to_string());
    let (host, port) = parse_origin(&target)?;

    let tunnel = if let Some(token) = &opts.token {
        let named = NamedTunnel::from_token(token).map_err(|e| format!("token credentials: {e}"))?;
        log.info(&format!("named tunnel {}", named.tunnel_identifier));
        Tunnel::named(named)
    } else if let Some(credentials) = &config_credentials {
        let named =
            NamedTunnel::from_credentials_file(credentials).map_err(|e| format!("credentials: {e}"))?;
        log.info(&format!("named tunnel {}", named.tunnel_identifier));
        Tunnel::named(named)
    } else {
        let quick = create_quick_tunnel(&QuickTunnelOptions::default())
            .await
            .map_err(|e| format!("quick tunnel api: {e}"))?;
        let url = quick.url();
        log.write(&format!("INF |  {url}  |"));
        Tunnel::quick(quick)
    };

    let mut edge = EdgeOptions::default();
    edge.transport = match protocol.as_deref() {
        Some("http2") => Transport::H2,
        Some("quic") => Transport::Quic,
        _ => Transport::Auto,
    };
    edge.edge_ip_version = opts.edge_ip_version.clone();
    edge.region = opts.region.clone();
    // Token tunnels get their ingress from the edge (e.g. hostname -> localhost:8888);
    // route to that service instead of the fixed --url default.
    let table = IngressTable::default();
    let table_cb = table.clone();
    let ingress_log = log.clone();
    edge.on_remote_configuration = Some(Arc::new(move |remote| {
        let mut pairs = Vec::new();
        let mut rejected = Vec::new();
        for (host, svc) in remote.hostnames.iter().zip(remote.services.iter()) {
            match parse_http_service(svc) {
                Some(target) => pairs.push((host.clone(), target)),
                None => rejected.push(format!("{host} -> {svc}")),
            }
        }
        if table_cb.set(pairs) || !rejected.is_empty() {
            for (h, (oh, op)) in table_cb.0.read().map(|r| r.clone()).unwrap_or_default() {
                ingress_log.info(&format!("ingress: {h} -> {oh}:{op}"));
            }
            for r in rejected {
                ingress_log.info(&format!("ingress: {r} is not plain http, ignored"));
            }
        }
    }));
    let connected_log = log.clone();
    edge.on_connected = Some(Arc::new(move || {
        connected_log.info("Registered tunnel connection");
    }));

    // Cloudflare reports a tunnel Healthy only while four edge connections are
    // live; a single connection shows up as Degraded in the dashboard. Run four
    // connectors in parallel, the way cloudflared's ha-connections does.
    let ha = if opts.ha_connections == 0 {
        DEFAULT_HA_CONNECTIONS
    } else {
        opts.ha_connections
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut tasks = Vec::with_capacity(ha);
    for index in 0..ha {
        let mut edge = edge.clone();
        edge.connection_index = index.min(255) as u8;
        let tunnel = tunnel.clone();
        let origin = Origin::http(HttpProxy {
            host: host.clone(),
            port,
            host_header: host_header.clone(),
            table: Some(table.clone()),
            log: log.clone(),
        })
        .with_websocket(WsProxy {
            host: host.clone(),
            port,
            host_header: host_header.clone(),
            table: Some(table.clone()),
            log: log.clone(),
        });
        let mut rx = stop_rx.clone();
        let tx = stop_tx.clone();
        tasks.push(tokio::spawn(async move {
            let outcome = EdgeConnector::new(edge)
                .run(tunnel, origin, async move {
                    while rx.changed().await.is_ok() {
                        if *rx.borrow_and_update() {
                            break;
                        }
                    }
                })
                .await;
            // One connector hitting a permanent error ends the whole run.
            if outcome.is_err() {
                let _ = tx.send(true);
            }
            outcome
        }));
    }
    log.info(&format!("tunnel: {ha} edge connections"));
    drop(stop_rx);

    let monitor = async move {
        let mut first_err: Option<String> = None;
        for task in tasks {
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if first_err.is_none() {
                        first_err = Some(error.to_string());
                    }
                }
                Err(error) => {
                    if first_err.is_none() {
                        first_err = Some(format!("connector task: {error}"));
                    }
                }
            }
        }
        first_err
    };
    tokio::pin!(monitor);

    let mut stop = stop;
    let failure = tokio::select! {
        _ = &mut stop => {
            let _ = stop_tx.send(true);
            monitor.await
        }
        error = &mut monitor => error,
    };
    match failure {
        None => {
            log.info("tunnel stopped");
            Ok(())
        }
        Some(error) => {
            log.err(&format!("tunnel error: {error}"));
            Err(error)
        }
    }
}

