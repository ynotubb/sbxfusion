//! sbxfusion — sbx-native's three native libraries (sing-box core, cloudflared, nezha agent)
//! rebuilt in Rust and merged into ONE cdylib with the same C ABI the Python host expects.
//!
//!   int StartSingBox(const char *payload);      / int StopSingBox(void);
//!   int StartCloudflared(const char *payload);  / int StopCloudflared(void);
//!   int StartNezhaAgent(const char *payload);   / int StopNezhaAgent(void);

mod cfd;
pub mod nezha_proto;
pub mod shoes_core;

use std::ffi::{c_char, c_int, CStr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use std::path::PathBuf;

use nezha_proto::{
    nezha_service_client::NezhaServiceClient, GeoIp, Host, Ip, State,
};
use std::sync::Arc;
use sysinfo::{Disks, Networks, System};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

/// Where the official agent probes its own public address: Cloudflare's
/// `/cdn-cgi/trace` answers `ip=<addr>` for the address it saw.
const GEOIP_PROBE_URLS: &[&str] = &[
    "https://blog.cloudflare.com/cdn-cgi/trace",
    "https://developers.cloudflare.com/cdn-cgi/trace",
    "https://hostinger.com/cdn-cgi/trace",
    "https://ahrefs.com/cdn-cgi/trace",
];
const GEOIP_PERIOD: Duration = Duration::from_secs(600);

// ---------------------------------------------------------------- rustls provider

/// The crate pins rustls through a fork where both aws-lc-rs and ring backends are
/// reachable, so `CryptoProvider::get_default()` cannot pick one on its own and
/// any `ClientConfig::builder()` aborts the process. Install it once, before any
/// TLS code runs (cloudflared, nezha, rule-set downloads).
static CRYPTO_PROVIDER: std::sync::Once = std::sync::Once::new();

pub(crate) fn install_crypto_provider() {
    CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

// ---------------------------------------------------------------- logging

#[derive(Clone)]
pub struct Logger {
    file: Option<PathBuf>,
}

impl Logger {
    pub fn new(explicit: Option<PathBuf>) -> Self {
        let file = explicit.or_else(|| std::env::var_os("CFDSO_LOG").map(PathBuf::from));
        if let Some(path) = &file {
            let _ = std::fs::write(path, b"");
        }
        Self { file }
    }

    fn write(&self, line: &str) {
        let msg = format!("{} {line}\n", now_rfc3339());
        if let Some(path) = &self.file {
            if let Ok(mut fh) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                use std::io::Write;
                let _ = fh.write_all(msg.as_bytes());
                return;
            }
        }
        eprint!("{msg}");
    }

    pub fn info(&self, message: &str) {
        self.write(&format!("INF {message}"));
    }

    pub fn err(&self, message: &str) {
        self.write(&format!("ERR {message}"));
    }
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}



struct Runner {
    running: AtomicBool,
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl Runner {
    const fn new() -> Self {
        Self { running: AtomicBool::new(false), stop: Mutex::new(None) }
    }

    fn begin(&self) -> Result<tokio::sync::oneshot::Receiver<()>, c_int> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(-3);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.stop.lock().unwrap() = Some(tx);
        Ok(rx)
    }

    fn finish(&self) {
        *self.stop.lock().unwrap() = None;
        self.running.store(false, Ordering::SeqCst);
    }

    fn stop(&self) -> c_int {
        match self.stop.lock().unwrap().take() {
            Some(tx) => {
                let _ = tx.send(());
                0
            }
            None => 1,
        }
    }

    fn is_running(&self) -> c_int {
        i32::from(self.running.load(Ordering::SeqCst))
    }
}

static CFD: Runner = Runner::new();
static NZ: Runner = Runner::new();

fn run_blocking<F>(runner: &Runner, log: &Logger, fut: F) -> c_int
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log.err(&format!("runtime: {e}"));
            runner.finish();
            return -4;
        }
    };
    let code = match rt.block_on(fut) {
        Ok(()) => 0,
        Err(e) => {
            log.err(&format!("service error: {e}"));
            1
        }
    };
    runner.finish();
    rt.shutdown_timeout(Duration::from_secs(2));
    code
}

fn payload_str(payload: *const c_char) -> Option<String> {
    if payload.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(payload) }.to_str().ok().map(str::to_owned)
}

fn json_field(payload: &str, key: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(payload).ok()?;
    value.get(key).and_then(|v| v.as_str()).map(str::to_owned)
}

fn json_args(payload: &str) -> Vec<String> {
    serde_json::from_str::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| v.get("args").and_then(|a| a.as_array()).cloned())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- sing-box core (shoes)

struct BlockingRunner {
    running: AtomicBool,
    stop: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl BlockingRunner {
    const fn new() -> Self {
        Self { running: AtomicBool::new(false), stop: Mutex::new(None) }
    }

    fn begin(&self) -> Result<std::sync::mpsc::Receiver<()>, c_int> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(-3);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        *self.stop.lock().unwrap() = Some(tx);
        Ok(rx)
    }

    fn finish(&self) {
        *self.stop.lock().unwrap() = None;
        self.running.store(false, Ordering::SeqCst);
    }

    fn stop(&self) -> c_int {
        match self.stop.lock().unwrap().take() {
            Some(tx) => {
                let _ = tx.send(());
                0
            }
            None => 1,
        }
    }

    fn is_running(&self) -> c_int {
        i32::from(self.running.load(Ordering::SeqCst))
    }
}

static SBX: BlockingRunner = BlockingRunner::new();

pub fn test_logger() -> Logger { Logger::new(None) }

#[no_mangle]
pub extern "C" fn StartSingBox(payload: *const c_char) -> c_int {
    let Some(json) = payload_str(payload) else { return -1 };
    let Some(config) = json_field(&json, "config") else { return -2 };
    let log = Logger::new(None);
    let rx = match SBX.begin() {
        Ok(rx) => rx,
        Err(code) => return code,
    };
    let code = match shoes_core::start(&config, &log, rx) {
        Ok(()) => 0,
        Err(e) => {
            log.err(&format!("sing-box core: {e}"));
            1
        }
    };
    SBX.finish();
    code
}

#[no_mangle]
pub extern "C" fn StopSingBox() -> c_int {
    SBX.stop()
}

#[no_mangle]
pub extern "C" fn IsSingBoxRunning() -> c_int {
    SBX.is_running()
}

// ---------------------------------------------------------------- cloudflared (libcfd)

#[no_mangle]
pub extern "C" fn StartCloudflared(payload: *const c_char) -> c_int {
    install_crypto_provider();
    let Some(json) = payload_str(payload) else { return -1 };
    let opts = match cfd::parse_payload(&json) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("sbxfusion: bad payload: {e}");
            return -2;
        }
    };
    let log = Logger::new(opts.logfile.clone());
    let rx = match CFD.begin() {
        Ok(rx) => rx,
        Err(code) => return code,
    };
    run_blocking(&CFD, &log, cfd::run(opts, log.clone(), rx))
}

#[no_mangle]
pub extern "C" fn StopCloudflared() -> c_int {
    CFD.stop()
}

#[no_mangle]
pub extern "C" fn IsCloudflaredRunning() -> c_int {
    CFD.is_running()
}

// ---------------------------------------------------------------- nezha agent (gRPC, v1 config.yml)

struct NezhaConfig {
    server: String,
    secret: String,
    tls: bool,
    uuid: Option<String>,
}

fn parse_nezha_config(path: &str) -> Result<NezhaConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut server = None;
    let mut secret = None;
    let mut tls = false;
    let mut uuid = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim().trim_matches('"').trim_matches('\'').to_string();
        match key.trim() {
            "server" => server = Some(value),
            "client_secret" => secret = Some(value),
            "tls" => tls = matches!(value.as_str(), "true" | "True" | "TRUE" | "1"),
            "uuid" => uuid = Some(value),
            _ => {}
        }
    }
    Ok(NezhaConfig {
        server: server.ok_or("nezha config: no server")?,
        secret: secret.ok_or("nezha config: no client_secret")?,
        tls,
        uuid,
    })
}

fn parse_nezha_args(args: &[String]) -> Option<NezhaConfig> {
    let mut server = None;
    let mut secret = None;
    let mut tls = false;
    let mut uuid = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-s" | "--server" => {
                i += 1;
                server = args.get(i).cloned();
            }
            "-p" | "--password" => {
                i += 1;
                secret = args.get(i).cloned();
            }
            "--tls" => tls = true,
            "-u" | "--uuid" => {
                i += 1;
                uuid = args.get(i).cloned();
            }
            _ => {}
        }
        i += 1;
    }
    Some(NezhaConfig { server: server?, secret: secret?, tls, uuid })
}

fn with_meta<T>(mut request: tonic::Request<T>, cfg: &NezhaConfig) -> tonic::Request<T> {
    if let Ok(value) = cfg.secret.parse() {
        request.metadata_mut().insert("client_secret", value);
    }
    if let Some(uuid) = &cfg.uuid {
        if let Ok(value) = uuid.parse() {
            request.metadata_mut().insert("client_uuid", value);
        }
    }
    if let Ok(value) = "sbxfusion/0.1".parse() {
        request.metadata_mut().insert("user_agent", value);
    }
    request
}

fn collect_host() -> Host {
    let mut sys = System::new();
    sys.refresh_memory();
    let disks = Disks::new_with_refreshed_list();
    let disk_total: u64 = disks.iter().map(|d| d.total_space()).sum();
    let platform = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "linux".to_string());
    Host {
        platform,
        platform_version: System::kernel_version().unwrap_or_else(|| "Unknown".to_string()),
        cpu: sys.cpus().iter().map(|c| c.brand().to_string()).collect(),
        mem_total: sys.total_memory(),
        disk_total,
        swap_total: sys.total_swap(),
        arch: std::env::consts::ARCH.to_string(),
        virtualization: String::new(),
        boot_time: System::boot_time(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        gpu: Vec::new(),
    }
}

fn load_avg() -> (f64, f64, f64) {
    let mut load = [0f64; 3];
    if unsafe { libc::getloadavg(load.as_mut_ptr(), 3) } == 3 {
        (load[0], load[1], load[2])
    } else {
        (0.0, 0.0, 0.0)
    }
}

fn collect_state(sys: &mut System, nets: &mut Networks, last: &mut (u64, u64), elapsed: f64) -> State {
    sys.refresh_cpu();
    sys.refresh_memory();
    let cpus = sys.cpus();
    let cpu = if cpus.is_empty() {
        0.0
    } else {
        cpus.iter().map(|c| c.cpu_usage() as f64).sum::<f64>() / cpus.len() as f64
    };
    let disks = Disks::new_with_refreshed_list();
    let disk_total: u64 = disks.iter().map(|d| d.total_space()).sum();
    let disk_free: u64 = disks.iter().map(|d| d.available_space()).sum();

    nets.refresh_list();
    let rx: u64 = nets.iter().map(|(_, d)| d.total_received()).sum();
    let tx: u64 = nets.iter().map(|(_, d)| d.total_transmitted()).sum();
    let in_speed = if rx >= last.0 { ((rx - last.0) as f64 / elapsed) as u64 } else { 0 };
    let out_speed = if tx >= last.1 { ((tx - last.1) as f64 / elapsed) as u64 } else { 0 };
    *last = (rx, tx);

    let (l1, l5, l15) = load_avg();
    State {
        cpu,
        mem_used: sys.total_memory().saturating_sub(sys.free_memory()),
        swap_used: sys.total_swap().saturating_sub(sys.free_swap()),
        disk_used: disk_total.saturating_sub(disk_free),
        net_in_transfer: rx,
        net_out_transfer: tx,
        net_in_speed: in_speed,
        net_out_speed: out_speed,
        uptime: System::uptime(),
        load1: l1,
        load5: l5,
        load15: l15,
        tcp_conn_count: 0,
        udp_conn_count: 0,
        process_count: 0,
        temperatures: Vec::new(),
        gpu: Vec::new(),
        gpus: Vec::new(),
    }
}

async fn sleep_or_stop(stop: &mut tokio::sync::oneshot::Receiver<()>, delay: Duration) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(delay) => false,
        _ = &mut *stop => true,
    }
}

async fn nezha_connect(cfg: &NezhaConfig) -> Result<Channel, String> {
    let scheme = if cfg.tls { "https" } else { "http" };
    let mut endpoint = Endpoint::from_shared(format!("{scheme}://{}", cfg.server))
        .map_err(|e| e.to_string())?
        .connect_timeout(Duration::from_secs(5))
        .http2_keep_alive_interval(Duration::from_secs(15))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true);
    if cfg.tls {
        let domain = cfg.server.split(':').next().unwrap_or(&cfg.server).to_string();
        let tls = ClientTlsConfig::new().domain_name(domain).with_enabled_roots();
        endpoint = endpoint.tls_config(tls).map_err(|e| e.to_string())?;
    }
    endpoint.connect().await.map_err(|e| format!("connect {}: {e}", cfg.server))
}

// ---------------------------------------------------------------- geoip

/// Pull the address out of a /cdn-cgi/trace body ("ip=1.2.3.4" plus other
/// `key=value` lines) or a bare plain-text answer.
fn extract_trace_ip(body: &str) -> Option<std::net::IpAddr> {
    let text = body.trim();
    let candidate = if text.contains("ip=") {
        text.lines()
            .find_map(|line| line.strip_prefix("ip="))
            .map(|v| v.trim().to_string())
    } else {
        text.lines().next().map(|l| l.trim().to_string())
    }?;
    candidate.parse().ok()
}

/// Ask the same endpoints the official agent uses for the machine's public
/// addresses. Either family can stay empty on a single-stack host.
async fn probe_public_ip(log: &Logger) -> (String, String) {
    let mut ipv4 = String::new();
    let mut ipv6 = String::new();
    for url in GEOIP_PROBE_URLS {
        if !ipv4.is_empty() && !ipv6.is_empty() {
            break;
        }
        let body = match tokio::time::timeout(Duration::from_secs(6), shoes_core::http_get(url)).await {
            Ok(Ok(body)) => body,
            Ok(Err(e)) => {
                log.err(&format!("nezha: geoip probe {url}: {e}"));
                continue;
            }
            Err(_) => {
                log.err(&format!("nezha: geoip probe {url}: timeout"));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&body);
        let Some(ip) = extract_trace_ip(&text) else { continue };
        match ip {
            std::net::IpAddr::V4(_) if ipv4.is_empty() => ipv4 = ip.to_string(),
            std::net::IpAddr::V6(_) if ipv6.is_empty() => ipv6 = ip.to_string(),
            _ => {}
        }
    }
    (ipv4, ipv6)
}

/// The dashboard has no IP/country fields on Host: it learns them from this
/// separate ReportGeoIP RPC. An empty address pair is valid and makes the
/// dashboard fall back to the agent connection's own address.
async fn report_geo_ip(
    client: &mut NezhaServiceClient<Channel>,
    cfg: &NezhaConfig,
    log: &Logger,
) -> bool {
    let (ipv4, ipv6) = probe_public_ip(log).await;
    let request = GeoIp {
        use6: false,
        ip: Some(Ip { ipv4, ipv6 }),
        country_code: String::new(),
        dashboard_boot_time: 0,
    };
    match client.report_geo_ip(with_meta(tonic::Request::new(request), cfg)).await {
        Ok(response) => {
            let geo = response.into_inner();
            let (has4, has6) = geo
                .ip
                .as_ref()
                .map(|ip| (!ip.ipv4.is_empty(), !ip.ipv6.is_empty()))
                .unwrap_or((false, false));
            log.info(&format!(
                "nezha: geoip reported country={:?} v4={} v6={}",
                geo.country_code, has4, has6
            ));
            true
        }
        Err(e) => {
            log.err(&format!("nezha: geoip: {e}"));
            false
        }
    }
}

async fn nezha_run(cfg: NezhaConfig, log: Logger, mut stop: tokio::sync::oneshot::Receiver<()>) -> Result<(), String> {
    loop {
        if sleep_or_stop(&mut stop, Duration::from_secs(10)).await {
            return Ok(());
        }
        let channel = match nezha_connect(&cfg).await {
            Ok(c) => c,
            Err(e) => {
                log.err(&format!("nezha: {e}"));
                continue;
            }
        };
        log.info(&format!("nezha: connected to {}", cfg.server));
        let mut client = NezhaServiceClient::new(channel);
        match client.report_system_info(with_meta(tonic::Request::new(collect_host()), &cfg)).await {
            Ok(_) => log.info("nezha: host info reported"),
            Err(e) => {
                log.err(&format!("nezha: host info: {e}"));
                continue;
            }
        }
        report_geo_ip(&mut client, &cfg, &log).await;

        // ReportSystemState is a bidi stream on the dashboard: it keeps reading
        // State frames until the client closes and answers each one with a
        // Receipt. One long-lived stream, one State every 5s.
        let (state_tx, state_rx) = tokio::sync::mpsc::channel::<State>(4);
        let state_stream = futures_util::stream::unfold(state_rx, |mut rx| async move {
            rx.recv().await.map(|state| (state, rx))
        });
        // The dashboard only flushes response headers after it has read the
        // first State frame, so queue one before awaiting the response.
        let mut sys = System::new();
        let mut nets = Networks::new_with_refreshed_list();
        let mut last = (0u64, 0u64);
        let first = collect_state(&mut sys, &mut nets, &mut last, 5.0);
        if state_tx.send(first).await.is_err() {
            log.err("nezha: state stream closed by client");
            continue;
        }
        let streaming = with_meta(tonic::Request::new(state_stream), &cfg);
        let mut receipts = match client.report_system_state(streaming).await {
            Ok(resp) => resp.into_inner(),
            Err(e) => {
                log.err(&format!("nezha: state: {e}"));
                continue;
            }
        };

        let mut seen_receipt = false;
        let mut next_send = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut next_geo = tokio::time::Instant::now() + GEOIP_PERIOD;
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => {
                    drop(state_tx);
                    return Ok(());
                }
                _ = tokio::time::sleep_until(next_send) => {
                    let state = collect_state(&mut sys, &mut nets, &mut last, 5.0);
                    if state_tx.send(state).await.is_err() {
                        log.err("nezha: state stream closed by client");
                        break;
                    }
                    next_send = tokio::time::Instant::now() + Duration::from_secs(5);
                }
                _ = tokio::time::sleep_until(next_geo) => {
                    // Same cadence as the official agent's ipReportPeriod.
                    report_geo_ip(&mut client, &cfg, &log).await;
                    next_geo = tokio::time::Instant::now() + GEOIP_PERIOD;
                }
                msg = futures_util::StreamExt::next(&mut receipts) => {
                    match msg {
                        Some(Ok(r)) => {
                            if !seen_receipt {
                                log.info(&format!("nezha: receipt proced={}", r.proced));
                                seen_receipt = true;
                            }
                        }
                        Some(Err(e)) => {
                            log.err(&format!("nezha: state: {e}"));
                            break;
                        }
                        None => {
                            log.err("nezha: state: stream ended");
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn StartNezhaAgent(payload: *const c_char) -> c_int {
    install_crypto_provider();
    let Some(json) = payload_str(payload) else { return -1 };
    let cfg = if let Some(path) = json_field(&json, "config") {
        match parse_nezha_config(&path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("sbxfusion: {e}");
                return -2;
            }
        }
    } else {
        match parse_nezha_args(&json_args(&json)) {
            Some(c) => c,
            None => return -2,
        }
    };
    let log = Logger::new(None);
    let rx = match NZ.begin() {
        Ok(rx) => rx,
        Err(code) => return code,
    };
    run_blocking(&NZ, &log, nezha_run(cfg, log.clone(), rx))
}

#[no_mangle]
pub extern "C" fn StopNezhaAgent() -> c_int {
    NZ.stop()
}

#[no_mangle]
pub extern "C" fn IsNezhaAgentRunning() -> c_int {
    NZ.is_running()
}
