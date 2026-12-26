//! sing-box config (JSON) -> shoes config (YAML) translation + process glue.
//!
//! shoes speaks its own YAML schema, so `StartSingBox` keeps the sbx-native
//! payload/ABI but translates the sing-box config before handing it to shoes.
//! Remote rule-sets are fetched here because shoes' FFI path rejects remote
//! sources (it refuses to start when any source has a URL).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::Logger;

const RULE_CACHE: &str = "sbxfusion-rules";

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn listen_addr(inbound: &Value) -> String {
    let listen = inbound.get("listen").and_then(Value::as_str).unwrap_or("::");
    let port = inbound.get("listen_port").and_then(Value::as_u64).unwrap_or(0);
    if listen.contains(':') {
        format!("[{listen}]:{port}")
    } else {
        format!("{listen}:{port}")
    }
}

fn cert_pair(tls: &Value) -> (String, String) {
    (
        s(tls, "certificate_path").to_string(),
        s(tls, "key_path").to_string(),
    )
}

fn quic_transport(tls: &Value) -> Value {
    let (cert, key) = cert_pair(tls);
    let alpn = tls
        .get("alpn")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| vec![json!("h3")]);
    json!({
        "transport": "quic",
        "quic_settings": {"cert": cert, "key": key, "alpn_protocols": alpn},
    })
}

fn translate_inbound(inbound: &Value, rules: &Value, chains: &HashMap<String, String>) -> Result<Option<Value>, String> {
    let ty = s(inbound, "type");
    let addr = listen_addr(inbound);
    let users = inbound.get("users").and_then(Value::as_array);
    let first_user = users.and_then(|u| u.first()).cloned().unwrap_or(Value::Null);
    let tls = inbound.get("tls").cloned().unwrap_or(Value::Null);

    let mut entry = match ty {
        "vmess" => {
            let transport = inbound.get("transport").cloned().unwrap_or(Value::Null);
            if s(&transport, "type") != "ws" {
                return Err(format!("vmess inbound without ws transport is not supported: {addr}"));
            }
            let raw_path = s(&transport, "path");
            let (path, ed) = match raw_path.split_once("?ed=") {
                Some((p, ed)) => (p.to_string(), ed.parse::<u64>().ok()),
                None => (raw_path.to_string(), None),
            };
            let mut target = json!({
                "matching_path": path,
                "protocol": {"type": "vmess", "cipher": "any", "user_id": s(&first_user, "uuid")},
            });
            let header = transport.get("early_data_header_name").and_then(Value::as_str);
            if ed.is_some() || header.is_some() {
                // sing-box clients put `?ed=2560` in the path and carry the prefix in
                // Sec-WebSocket-Protocol; shoes needs the limit spelled out to read it.
                target["max_early_data"] = json!(ed.unwrap_or(2560));
                target["early_data_header_name"] =
                    json!(header.unwrap_or("Sec-WebSocket-Protocol"));
            }
            json!({"address": addr, "protocol": {"type": "ws", "targets": [target]}})
        }
        "vless" => {
            let reality = tls.get("reality").cloned().unwrap_or(Value::Null);
            if reality.get("enabled").and_then(Value::as_bool) != Some(true) {
                // plain VLESS over WebSocket (no reality / no tls): e.g. Argo tunnel inbound
                let transport = inbound.get("transport").cloned().unwrap_or(Value::Null);
                if s(&transport, "type") != "ws" {
                    return Err(format!("vless inbound without reality supports ws transport only: {addr}"));
                }
                let raw_path = s(&transport, "path");
                let (path, ed) = match raw_path.split_once("?ed=") {
                    Some((p, ed)) => (p.to_string(), ed.parse::<u64>().ok()),
                    None => (raw_path.to_string(), None),
                };
                let mut target = json!({
                    "matching_path": path,
                    "protocol": {
                        "type": "vless",
                        "user_id": s(&first_user, "uuid"),
                        "udp_enabled": true,
                    },
                });
                let header = transport.get("early_data_header_name").and_then(Value::as_str);
                if ed.is_some() || header.is_some() {
                    target["max_early_data"] = json!(ed.unwrap_or(2560));
                    target["early_data_header_name"] =
                        json!(header.unwrap_or("Sec-WebSocket-Protocol"));
                }
                json!({"address": addr, "protocol": {"type": "ws", "targets": [target]}})
            } else {
                let sni = s(&tls, "server_name");
                let handshake = reality.get("handshake").cloned().unwrap_or(Value::Null);
                let hs_server = s(&handshake, "server");
                let hs_port = handshake.get("server_port").and_then(Value::as_u64).unwrap_or(443);
                let vision = s(&first_user, "flow") == "xtls-rprx-vision";
                let short_ids = reality
                    .get("short_id")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_else(|| vec![json!("")]);
                let mut target = json!({
                    "private_key": s(&reality, "private_key"),
                    "short_ids": short_ids,
                    "dest": format!("{hs_server}:{hs_port}"),
                    "protocol": {"type": "vless", "user_id": s(&first_user, "uuid"), "udp_enabled": true},
                });
                if vision {
                    target["vision"] = json!(true);
                }
                let mut targets = serde_json::Map::new();
                targets.insert(sni.to_string(), target);
                json!({"address": addr, "protocol": {"type": "tls", "reality_targets": targets}})
            }
        }
        "hysteria2" => {
            let mut v = json!({
                "address": addr,
                "protocol": {"type": "hysteria2", "password": s(&first_user, "password"), "udp_enabled": true},
            });
            let q = quic_transport(&tls);
            for (k, val) in q.as_object().unwrap() {
                v[k] = val.clone();
            }
            v
        }
        "tuic" => {
            let mut v = json!({
                "address": addr,
                "protocol": {
                    "type": "tuic",
                    "uuid": s(&first_user, "uuid"),
                    "password": s(&first_user, "password"),
                },
            });
            let q = quic_transport(&tls);
            for (k, val) in q.as_object().unwrap() {
                v[k] = val.clone();
            }
            v
        }
        "socks" => json!({
            "address": addr,
            "protocol": {
                "type": "socks",
                "username": s(&first_user, "username"),
                "password": s(&first_user, "password"),
            },
        }),
        "anytls" => {
            let (cert, key) = cert_pair(&tls);
            json!({
                "address": addr,
                "protocol": {
                    "type": "tls",
                    "default_target": {
                        "cert": cert,
                        "key": key,
                        "protocol": {
                            "type": "anytls",
                            "users": [{"name": "sbx", "password": s(&first_user, "password")}],
                            "udp_enabled": true,
                        },
                    },
                },
            })
        }
        other => return Err(format!("inbound type {other:?} is not supported by the shoes backend")),
    };

    if let Some(obj) = entry.as_object_mut() {
        if let Some(chain) = chains.get("__default__") {
            if !rules.is_null() {
                obj.insert("rules".to_string(), rules.clone());
            }
            let _ = chain;
        } else if !rules.is_null() {
            obj.insert("rules".to_string(), rules.clone());
        }
    }
    Ok(Some(entry))
}

/// Build the shoes config document from a sing-box config plus downloaded
/// rule-set files (tag -> local path).
pub fn build_config(singbox: &Value, rule_files: &HashMap<String, String>) -> Result<Value, String> {
    let mut doc: Vec<Value> = Vec::new();

    // rule_source_group per sing-box rule-set tag (local files only).
    for (tag, path) in rule_files {
        doc.push(json!({"rule_source_group": format!("rs_{tag}"), "rules": [path]}));
    }

    // sing-box endpoints -> shoes client groups (wireguard outbound / WARP).
    let mut chains: HashMap<String, String> = HashMap::new();
    if let Some(endpoints) = singbox.get("endpoints").and_then(Value::as_array) {
        for ep in endpoints {
            if s(ep, "type") != "wireguard" {
                continue;
            }
            let peer = ep
                .get("peers")
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .cloned()
                .unwrap_or(Value::Null);
            let group = format!("chain_{}", s(ep, "tag"));
            let addresses = ep.get("address").cloned().unwrap_or_else(|| json!([]));
            let allowed = peer
                .get("allowed_ips")
                .cloned()
                .unwrap_or_else(|| json!(["0.0.0.0/0", "::/0"]));
            let mut proto = json!({
                "type": "wireguard",
                "private_key": s(ep, "private_key"),
                "public_key": s(&peer, "public_key"),
                "addresses": addresses,
                "allowed_ips": allowed,
                "persistent_keepalive": 25,
            });
            if let Some(psk) = peer.get("pre_shared_key").and_then(Value::as_str) {
                proto["pre_shared_key"] = json!(psk);
            }
            let peer_addr = format!(
                "{}:{}",
                s(&peer, "address"),
                peer.get("port").and_then(Value::as_u64).unwrap_or(2408)
            );
            doc.push(json!({
                "client_group": group,
                "client_chains": [{"address": peer_addr, "protocol": proto}],
            }));
            chains.insert(s(ep, "tag").to_string(), group);
        }
    }

    // route rules -> per-server shoes rules
    let mut rules: Vec<Value> = Vec::new();
    if let Some(route_rules) = singbox.pointer("/route/rules").and_then(Value::as_array) {
        for rule in route_rules {
            let Some(tags) = rule.get("rule_set").and_then(Value::as_array) else { continue };
            let outbound = s(rule, "outbound");
            let conds: Vec<Value> = tags
                .iter()
                .filter_map(|t| t.as_str())
                .map(|t| json!({"rule_source_group": format!("rs_{t}")}))
                .collect();
            if conds.is_empty() {
                continue;
            }
            let cond = if conds.len() == 1 {
                conds[0].clone()
            } else {
                json!({"any": conds})
            };
            let mut r = json!({"conditions": cond, "action": "allow"});
            if outbound != "direct" && !outbound.is_empty() {
                match chains.get(outbound) {
                    Some(chain) => r["client_chain"] = json!(chain),
                    None => return Err(format!("route rule outbound {outbound:?} has no shoes mapping")),
                }
            }
            rules.push(r);
        }
    }
    let rules_value = if rules.is_empty() { Value::Null } else { Value::Array(rules) };

    if let Some(inbounds) = singbox.get("inbounds").and_then(Value::as_array) {
        for inbound in inbounds {
            if let Some(entry) = translate_inbound(inbound, &rules_value, &chains)? {
                doc.push(entry);
            }
        }
    }

    if doc.is_empty() {
        return Err("no supported inbounds in sing-box config".to_string());
    }
    Ok(Value::Array(doc))
}

// ---------------------------------------------------------------- rule-set download

enum Stream {
    Plain(tokio::net::TcpStream),
    Tls(tokio_rustls::client::TlsStream<tokio::net::TcpStream>),
}

impl tokio::io::AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub(crate) async fn http_get(url: &str) -> Result<Vec<u8>, String> {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    use http_body_util::BodyExt;
    let uri: hyper::Uri = url.parse().map_err(|e| format!("bad url {url}: {e}"))?;
    let host = uri.host().ok_or_else(|| format!("no host in {url}"))?.to_string();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
    let path = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".to_string());

    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;

    let stream = if uri.scheme_str() == Some("https") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| format!("server name {host}: {e}"))?;
        let tls = connector.connect(name, tcp).await.map_err(|e| format!("tls {host}: {e}"))?;
        Stream::Tls(tls)
    } else {
        Stream::Plain(tcp)
    };
    let io = hyper_util::rt::TokioIo::new(stream);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", format!("{host}:{port}"))
        .header("user-agent", "sbxfusion/0.1")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| format!("get {url}: {e}"))?;
    let status = resp.status();
    let body = resp.into_body().collect().await.map_err(|e| e.to_string())?.to_bytes();
    if !status.is_success() {
        return Err(format!("{url}: HTTP {status}"));
    }
    Ok(body.to_vec())
}

/// Download every remote rule-set (if not cached) and return tag -> path.
pub fn prepare_rule_sets(singbox: &Value, cache_dir: &PathBuf, log: &Logger) -> Result<HashMap<String, String>, String> {
    let mut files = HashMap::new();
    let Some(sets) = singbox.pointer("/route/rule_set").and_then(Value::as_array) else {
        return Ok(files);
    };
    let mut pending: Vec<(String, String, PathBuf)> = Vec::new();
    for set in sets {
        let tag = s(set, "tag").to_string();
        if tag.is_empty() {
            continue;
        }
        let kind = s(set, "type");
        if kind == "local" {
            files.insert(tag, s(set, "path").to_string());
            continue;
        }
        if kind != "remote" {
            continue;
        }
        let url = s(set, "url").to_string();
        let ext = if s(set, "format") == "binary" { "srs" } else { "json" };
        let path = cache_dir.join(format!("{tag}.{ext}"));
        if path.exists() && path.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            files.insert(tag, path.to_string_lossy().to_string());
        } else {
            pending.push((tag, url, path));
        }
    }
    if pending.is_empty() {
        return Ok(files);
    }
    std::fs::create_dir_all(cache_dir).map_err(|e| format!("mkdir {}: {e}", cache_dir.display()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    for (tag, url, path) in pending {
        log.info(&format!("rule-set {tag}: fetching {url}"));
        let body = rt.block_on(http_get(&url))?;
        std::fs::write(&path, &body).map_err(|e| format!("write {}: {e}", path.display()))?;
        log.info(&format!("rule-set {tag}: {} bytes cached", body.len()));
        files.insert(tag, path.to_string_lossy().to_string());
    }
    Ok(files)
}

/// Prepare rule-set files and translate, for offline validation tools.
pub fn full_config(singbox: &Value, log: &Logger, cache_dir: &PathBuf) -> Result<Value, String> {
    let rule_files = prepare_rule_sets(singbox, cache_dir, log)?;
    build_config(singbox, &rule_files)
}

// ---------------------------------------------------------------- C ABI glue

extern "C" fn protect_socket(_fd: i32) -> bool {
    true
}

static INIT: std::sync::Once = std::sync::Once::new();

fn init_logging() {
    INIT.call_once(|| {
        unsafe {
            shoes::ffi::shoes_init(std::ptr::null());
            if let Some(path) = std::env::var_os("SBXFUSION_SHOES_LOG") {
                if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
                    shoes::ffi::shoes_set_log_file(c.as_ptr());
                }
            }
        }
    });
}

pub struct ShoesHandle;

/// Translate + start shoes; blocks until `stop_rx` fires or the service dies.
pub fn start(config_path: &str, log: &Logger, stop_rx: std::sync::mpsc::Receiver<()>) -> Result<(), String> {
    let text = std::fs::read_to_string(config_path).map_err(|e| format!("read {config_path}: {e}"))?;
    let singbox: Value = serde_json::from_str(&text).map_err(|e| format!("parse {config_path}: {e}"))?;

    let cache_dir = std::env::var_os("SBXFUSION_RULE_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(RULE_CACHE));
    let rule_files = prepare_rule_sets(&singbox, &cache_dir, log)?;

    let shoes_doc = build_config(&singbox, &rule_files)?;
    let yaml = serde_yaml::to_string(&shoes_doc).map_err(|e| format!("yaml: {e}"))?;
    if std::env::var_os("SBXFUSION_DEBUG").is_some() {
        log.info(&format!("shoes config:\n{yaml}"));
    }

    init_logging();
    crate::install_crypto_provider();
    let c_yaml = std::ffi::CString::new(yaml.as_bytes()).map_err(|e| format!("config contains NUL: {e}"))?;
    let handle = unsafe { shoes::ffi::shoes_start(c_yaml.as_ptr(), protect_socket) };
    if handle <= 0 {
        return Err("shoes_start failed (see SBXFUSION_SHOES_LOG)".to_string());
    }
    log.info("shoes: service started");

    loop {
        if stop_rx.recv_timeout(Duration::from_millis(250)).is_ok() {
            break;
        }
        if !unsafe { shoes::ffi::shoes_is_running() } {
            log.err("shoes: service stopped unexpectedly");
            break;
        }
    }
    unsafe { shoes::ffi::shoes_stop(0) };
    log.info("shoes: service stopped");
    Ok(())
}
