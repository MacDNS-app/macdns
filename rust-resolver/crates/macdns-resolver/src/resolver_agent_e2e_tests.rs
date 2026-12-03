// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! End-to-end tests exercising the real `macdns-resolver` engine + real
//! `macdns_agent::AgentEngine` over loopback UDP/TCP DNS, loopback TLS+HTTP/2
//! DoH, loopback HTTP blocklist servers, LMDB, and SQLite lookup history.

use crate::agent_ffi::{agent_runtime, InMemoryLicenseAdmission, ResolverBackendImpl};
use crate::blocklist::{self, BlockedSampledCallback};
use crate::blocklist_scheduler;
use crate::captive_ffi;
use crate::forward;
use crate::history;
use crate::http_transport_ffi::FfiUpdateHttpTransport;
use crate::providers;
use crate::stats;
use crate::zones;
use bytes::Bytes;
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use macdns_agent::blocklist_ops::{BlocklistCategory, BlocklistSettings, CategoryLevel};
use macdns_agent::engine::{AgentEngine, AgentEngineConfig};
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::traits::{
    AgentPlatformHost, AgentResolverBackend, AllowlistResolverBackend, BlocklistResolverBackend,
    CaptiveDetectorBackend, CaptivePortalStatus, CaptiveRecheckTrigger, DarwinNotificationKind,
    FullConfigSaveRejectionReason, FullConfigSaveStatus, NetworkProfileSnapshot,
    ProxyControlStateReport, ResolverLifecycleState, ResolverOptions, SessionBlocklistApplyResult,
    SessionBlocklistUpdateResult, SystemAgentClock,
};
use macdns_config::abi::{self as config_abi};
use macdns_config::normalization;
use macdns_config::policy_semantic::{OverrideInput, RuntimeSnapshot, ZoneInput};
use macdns_config::policy_structural;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, CStr};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle as StdJoinHandle;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use tokio::net::TcpListener as TokioTcpListener;
use tokio::task::JoinHandle as TokioJoinHandle;
use tokio_rustls::TlsAcceptor;

/// Shared loopback servers, DNS wire helpers, and test platform host reused by
/// both `resolver_agent_e2e_tests` and `captive_ffi` integration tests.
pub(crate) mod helpers {
    use super::*;

    static E2E_LOCK: Mutex<()> = Mutex::new(());
    static SHARED_DOH_TLS: OnceLock<(String, Arc<rustls::ServerConfig>)> = OnceLock::new();

    /// Serializes tests that mutate global resolver state and resets every
    /// global hook + stops the resolver on drop.
    pub(crate) struct ResolverE2eGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl ResolverE2eGuard {
        pub(crate) fn acquire() -> Self {
            let lock = E2E_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            reset_all_global_resolver_state();
            Self { _lock: lock }
        }
    }

    impl Drop for ResolverE2eGuard {
        fn drop(&mut self) {
            reset_all_global_resolver_state();
        }
    }

    pub(crate) fn reset_all_global_resolver_state() {
        let _ = crate::dns_shutdown_with_timeout_in_process(true, 5_000);
        crate::dns_set_cache_path_in_process(None);
        providers::clear_local_doh_upstream();
        blocklist_scheduler::sources::set_base_url_override(None);
        forward::set_test_probe_port(0);
        zones::set_test_zone_port(0);
        crate::set_test_warmup_override_ms(u64::MAX);
        crate::set_init_restore_delay_ms(0);
        crate::set_shutdown_deadline_ms(0);
        history::set_flush_delay_ms(0);
        captive_ffi::set_test_probe_url(None);
        blocklist::set_blocked_sampled_callback(None);
    }

    /// Generates an ephemeral localhost/127.0.0.1 TLS certificate once per test
    /// process and returns `(ca_pem, server_config)` with ALPN `h2`.
    pub(crate) fn shared_doh_tls_identity() -> &'static (String, Arc<rustls::ServerConfig>) {
        SHARED_DOH_TLS.get_or_init(|| {
            let dir = TempDir::new().expect("tempdir for DoH TLS cert");
            let cnf = "\
[req]
prompt=no
distinguished_name=dn
x509_extensions=ext
[dn]
CN=localhost
[ext]
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=critical,CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
";
            std::fs::write(dir.path().join("openssl.cnf"), cnf).unwrap();
            for args in [
                vec![
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-config",
                    "openssl.cnf",
                    "-keyout",
                    "key.pem",
                    "-out",
                    "cert.pem",
                ],
                vec![
                    "x509", "-in", "cert.pem", "-out", "cert.der", "-outform", "DER",
                ],
                vec![
                    "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-out", "key.der", "-outform",
                    "DER",
                ],
            ] {
                let output = Command::new("openssl")
                    .args(args)
                    .current_dir(dir.path())
                    .output()
                    .expect("openssl is required to generate test DoH TLS certificate");
                assert!(
                    output.status.success(),
                    "openssl failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let ca_pem = std::fs::read_to_string(dir.path().join("cert.pem")).unwrap();
            let cert_der =
                CertificateDer::from(std::fs::read(dir.path().join("cert.der")).unwrap());
            let key_der =
                PrivatePkcs8KeyDer::from(std::fs::read(dir.path().join("key.der")).unwrap());
            let crypto = Arc::new(rustls::crypto::ring::default_provider());
            let mut server = rustls::ServerConfig::builder_with_provider(crypto)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der.into())
                .unwrap();
            server.alpn_protocols = vec![b"h2".to_vec()];
            (ca_pem, Arc::new(server))
        })
    }

    /// Loopback TLS + HTTP/2 DoH server answering A queries with `93.184.216.34`
    /// and recording every queried QNAME (lowercased, without trailing dot).
    pub(crate) struct LoopbackDohServer {
        url: String,
        ca_pem: String,
        queried: Arc<Mutex<Vec<String>>>,
        task: TokioJoinHandle<()>,
    }

    impl LoopbackDohServer {
        pub(crate) fn start() -> Self {
            let (ca_pem, server_cfg) = shared_doh_tls_identity();
            let queried = Arc::new(Mutex::new(Vec::new()));
            let queried_bg = Arc::clone(&queried);
            let acceptor = TlsAcceptor::from(Arc::clone(server_cfg));

            let (addr, task) = agent_runtime().block_on(async move {
                let listener = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .expect("bind loopback DoH TCP listener");
                let addr = listener.local_addr().unwrap();
                let task = tokio::spawn(async move {
                    loop {
                        let Ok((socket, _)) = listener.accept().await else {
                            break;
                        };
                        let acceptor = acceptor.clone();
                        let queried = Arc::clone(&queried_bg);
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(socket).await else {
                                return;
                            };
                            let Ok(mut conn) = h2::server::handshake(tls).await else {
                                return;
                            };
                            while let Some(req_res) = conn.accept().await {
                                let Ok((request, mut respond)) = req_res else {
                                    break;
                                };
                                let queried = Arc::clone(&queried);
                                tokio::spawn(async move {
                                    let wire_query = if request.method() == http::Method::GET {
                                        let pq = request
                                            .uri()
                                            .query()
                                            .and_then(|q| {
                                                q.split('&').find_map(|kv| kv.strip_prefix("dns="))
                                            })
                                            .unwrap_or("");
                                        decode_base64url(pq).unwrap_or_default()
                                    } else {
                                        let mut body = request.into_body();
                                        let mut buf = Vec::new();
                                        while let Some(Ok(chunk)) = body.data().await {
                                            buf.extend_from_slice(&chunk);
                                            let _ =
                                                body.flow_control().release_capacity(chunk.len());
                                        }
                                        buf
                                    };
                                    let reply_wire = build_doh_reply(&wire_query, &queried);
                                    let response = http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/dns-message")
                                        .header("content-length", reply_wire.len())
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut stream) = respond.send_response(response, false) {
                                        let _ = stream.send_data(Bytes::from(reply_wire), true);
                                    }
                                });
                            }
                        });
                    }
                });
                (addr, task)
            });

            Self {
                url: format!("https://127.0.0.1:{}/dns-query", addr.port()),
                ca_pem: ca_pem.clone(),
                queried,
                task,
            }
        }

        pub(crate) fn url(&self) -> &str {
            &self.url
        }

        pub(crate) fn ca_pem(&self) -> &str {
            &self.ca_pem
        }

        pub(crate) fn queried_names(&self) -> Vec<String> {
            self.queried
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }
    }

    impl Drop for LoopbackDohServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn build_doh_reply(wire: &[u8], queried: &Mutex<Vec<String>>) -> Vec<u8> {
        let Ok(query) = Message::from_vec(wire) else {
            return Vec::new();
        };
        let mut resp = Message::response(query.metadata.id, OpCode::Query);
        resp.metadata.recursion_desired = query.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        if let Some(q) = query.queries.first() {
            let name_str = q
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            queried
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(name_str);
            resp.add_query(q.clone());
            if q.query_type() == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A::new(93, 184, 216, 34)),
                ));
            }
        }
        resp.to_vec().unwrap_or_default()
    }

    fn decode_base64url(input: &str) -> Option<Vec<u8>> {
        let mut standard: String = input
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                other => other,
            })
            .collect();
        while !standard.len().is_multiple_of(4) {
            standard.push('=');
        }
        macdns_config::base64::decode(&standard)
    }

    /// Response returned by [`LoopbackHttpServer`].
    #[derive(Clone)]
    pub(crate) struct HttpReply {
        pub(crate) status: u16,
        pub(crate) headers: Vec<(String, String)>,
        pub(crate) body: Vec<u8>,
    }

    impl HttpReply {
        pub(crate) fn ok(content_type: &str, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status: 200,
                headers: vec![("Content-Type".into(), content_type.into())],
                body: body.into(),
            }
        }
    }

    pub(crate) type HttpHandler = Arc<dyn Fn(&str) -> HttpReply + Send + Sync>;

    /// Minimal HTTP/1.1 loopback test server handling each connection on its
    /// own thread so handlers may suspend on a barrier without blocking other
    /// requests or teardown.
    pub(crate) struct LoopbackHttpServer {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        accept_thread: Option<StdJoinHandle<()>>,
    }

    impl LoopbackHttpServer {
        pub(crate) fn start(handler: HttpHandler) -> Self {
            let listener =
                StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback HTTP server");
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();

            let requests = Arc::new(Mutex::new(Vec::new()));
            let requests_bg = Arc::clone(&requests);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);

            let accept_thread = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let handler = Arc::clone(&handler);
                            let requests = Arc::clone(&requests_bg);
                            std::thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 4096];
                                let Ok(n) = stream.read(&mut buf) else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                let req_text = String::from_utf8_lossy(&buf[..n]);
                                let path = req_text
                                    .lines()
                                    .next()
                                    .and_then(|line| line.split_whitespace().nth(1))
                                    .unwrap_or("/")
                                    .to_owned();
                                requests
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .push(path.clone());
                                let reply = handler(&path);
                                let reason = match reply.status {
                                    200 => "OK",
                                    302 => "Found",
                                    404 => "Not Found",
                                    _ => "Status",
                                };
                                let mut resp = format!(
                                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                    reply.status,
                                    reason,
                                    reply.body.len()
                                );
                                for (k, v) in reply.headers {
                                    resp.push_str(&format!("{k}: {v}\r\n"));
                                }
                                resp.push_str("\r\n");
                                let _ = stream.write_all(resp.as_bytes());
                                let _ = stream.write_all(&reply.body);
                                let _ = stream.flush();
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                port,
                requests,
                stop,
                accept_thread: Some(accept_thread),
            }
        }

        pub(crate) fn base_url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        pub(crate) fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{}", self.port, path)
        }

        pub(crate) fn recorded_paths(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }
    }

    impl Drop for LoopbackHttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
                Duration::from_millis(50),
            );
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
        }
    }

    /// Holdable loopback RPZ blocklist HTTP server serving `blocked-test.example`
    /// and `*.blocked-test.example`.
    pub(crate) struct HoldableBlocklistServer {
        server: LoopbackHttpServer,
        hold_gate: Arc<(Mutex<(bool, usize)>, Condvar)>,
    }

    impl HoldableBlocklistServer {
        pub(crate) fn start() -> Self {
            let hold_gate = Arc::new((Mutex::new((false, 0usize)), Condvar::new()));
            let gate_bg = Arc::clone(&hold_gate);
            let rpz_body = [
                "$TTL 300",
                "@ SOA localhost. root.localhost. 1 43200 3600 86400 300",
                "  NS  localhost.",
                "blocked-test.example CNAME .",
                "*.blocked-test.example CNAME .",
                "",
            ]
            .join("\n")
            .into_bytes();

            let server = LoopbackHttpServer::start(Arc::new(move |_path| {
                let (lock, cv) = &*gate_bg;
                let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
                if state.0 {
                    state.1 += 1;
                    cv.notify_all();
                    let _ = cv.wait_timeout_while(state, Duration::from_secs(15), |s| s.0);
                }
                HttpReply {
                    status: 200,
                    headers: vec![
                        ("Content-Type".into(), "text/plain; charset=utf-8".into()),
                        ("ETag".into(), "\"test-blocklist-v1\"".into()),
                    ],
                    body: rpz_body.clone(),
                }
            }));

            Self { server, hold_gate }
        }

        pub(crate) fn base_url(&self) -> String {
            self.server.base_url()
        }

        pub(crate) fn recorded_paths(&self) -> Vec<String> {
            self.server.recorded_paths()
        }

        pub(crate) fn hold(&self) {
            let (lock, _) = &*self.hold_gate;
            lock.lock().unwrap_or_else(|p| p.into_inner()).0 = true;
        }

        pub(crate) fn release(&self) {
            let (lock, cv) = &*self.hold_gate;
            lock.lock().unwrap_or_else(|p| p.into_inner()).0 = false;
            cv.notify_all();
        }

        pub(crate) fn held_requests(&self) -> usize {
            let (lock, _) = &*self.hold_gate;
            lock.lock().unwrap_or_else(|p| p.into_inner()).1
        }
    }

    impl Drop for HoldableBlocklistServer {
        fn drop(&mut self) {
            self.release();
        }
    }

    /// Loopback UDP DNS responder used both for DHCP compatibility probes
    /// (`static_a`) and authoritative forward-zone tests (`zone_authority`).
    pub(crate) struct LoopbackUdpDnsServer {
        port: u16,
        queries: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<StdJoinHandle<()>>,
    }

    impl LoopbackUdpDnsServer {
        /// Answers every A query with `ip` (NOERROR).
        pub(crate) fn start_static_a(ip: [u8; 4]) -> Self {
            Self::start_with_mode(UdpDnsMode::StaticA(ip))
        }

        /// Answers A queries matching a configured zone apex/subdomain with its
        /// IPv4 address (NOERROR, AA=1), and REFUSED for all other names.
        pub(crate) fn start_zone_authority(answers: HashMap<String, [u8; 4]>) -> Self {
            Self::start_with_mode(UdpDnsMode::ZoneAuthority(answers))
        }

        fn start_with_mode(mode: UdpDnsMode) -> Self {
            let socket =
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback UDP DNS responder");
            let port = socket.local_addr().unwrap().port();
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();

            let queries = Arc::new(Mutex::new(Vec::new()));
            let queries_bg = Arc::clone(&queries);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);

            let thread = std::thread::spawn(move || {
                let mut buf = [0u8; 1500];
                while !stop_bg.load(Ordering::Acquire) {
                    let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                        continue;
                    };
                    let Ok(req) = Message::from_vec(&buf[..n]) else {
                        continue;
                    };
                    let Some(q) = req.queries.first() else {
                        continue;
                    };
                    let name_str = q
                        .name()
                        .to_ascii()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    queries_bg
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(name_str.clone());

                    let mut resp = Message::response(req.metadata.id, OpCode::Query);
                    resp.metadata.recursion_desired = req.metadata.recursion_desired;
                    resp.metadata.recursion_available = true;
                    resp.add_query(q.clone());

                    match &mode {
                        UdpDnsMode::StaticA(ip) => {
                            if q.query_type() == RecordType::A {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A::new(ip[0], ip[1], ip[2], ip[3])),
                                ));
                            }
                        }
                        UdpDnsMode::ZoneAuthority(map) => {
                            resp.metadata.authoritative = true;
                            let matched = map.iter().find_map(|(zone, ip)| {
                                if name_str == *zone || name_str.ends_with(&format!(".{zone}")) {
                                    Some(*ip)
                                } else {
                                    None
                                }
                            });
                            if let Some(ip) = matched {
                                if q.query_type() == RecordType::A {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        60,
                                        RData::A(A::new(ip[0], ip[1], ip[2], ip[3])),
                                    ));
                                }
                            } else {
                                resp.metadata.response_code = ResponseCode::Refused;
                            }
                        }
                    }

                    if let Ok(wire) = resp.to_vec() {
                        let _ = socket.send_to(&wire, peer);
                    }
                }
            });

            Self {
                port,
                queries,
                stop,
                thread: Some(thread),
            }
        }

        pub(crate) fn port(&self) -> u16 {
            self.port
        }

        pub(crate) fn queried_names(&self) -> Vec<String> {
            self.queries
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }

        pub(crate) fn received_count(&self) -> usize {
            self.queries.lock().unwrap_or_else(|p| p.into_inner()).len()
        }
    }

    impl Drop for LoopbackUdpDnsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    enum UdpDnsMode {
        StaticA([u8; 4]),
        ZoneAuthority(HashMap<String, [u8; 4]>),
    }

    /// Allocates an ephemeral loopback port that is free on both UDP and TCP
    /// (and never 5335).
    pub(crate) fn allocate_free_loopback_port() -> u16 {
        for _ in 0..32 {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = udp.local_addr().unwrap().port();
            if port == 5335 {
                continue;
            }
            if StdTcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return port;
            }
        }
        panic!("could not allocate free loopback UDP+TCP port");
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum DnsAnswer {
        A(String),
        Cname(String),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct DnsReply {
        pub(crate) rcode: ResponseCode,
        pub(crate) answers: Vec<DnsAnswer>,
    }

    impl DnsReply {
        pub(crate) fn is_blocked(&self) -> bool {
            self.rcode == ResponseCode::NoError
                && self.answers == vec![DnsAnswer::A("0.0.0.0".into())]
        }
    }

    fn build_a_query_wire(domain: &str) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = 0x1234;
        msg.metadata.recursion_desired = true;
        let fqdn = if domain.ends_with('.') {
            domain.to_owned()
        } else {
            format!("{domain}.")
        };
        msg.add_query(Query::query(Name::from_str(&fqdn).unwrap(), RecordType::A));
        msg.to_vec().unwrap()
    }

    fn parse_dns_reply(wire: &[u8]) -> Option<DnsReply> {
        let msg = Message::from_vec(wire).ok()?;
        let mut answers = Vec::new();
        for rec in &msg.answers {
            match &rec.data {
                RData::A(ip) => answers.push(DnsAnswer::A(ip.0.to_string())),
                RData::CNAME(target) => answers.push(DnsAnswer::Cname(
                    target
                        .0
                        .to_ascii()
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                )),
                _ => {}
            }
        }
        Some(DnsReply {
            rcode: msg.metadata.response_code,
            answers,
        })
    }

    pub(crate) fn send_udp_a_query(domain: &str, port: u16) -> Option<DnsReply> {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        sock.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
        let packet = build_a_query_wire(domain);
        sock.send_to(&packet, (Ipv4Addr::LOCALHOST, port)).ok()?;
        let mut buf = [0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).ok()?;
        parse_dns_reply(&buf[..n])
    }

    pub(crate) fn send_tcp_a_query(domain: &str, port: u16) -> Option<DnsReply> {
        let mut stream = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_secs(4),
        )
        .ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
        stream
            .set_write_timeout(Some(Duration::from_secs(4)))
            .ok()?;
        let packet = build_a_query_wire(domain);
        let len_prefix = (packet.len() as u16).to_be_bytes();
        stream.write_all(&len_prefix).ok()?;
        stream.write_all(&packet).ok()?;
        let mut reply_len_buf = [0u8; 2];
        stream.read_exact(&mut reply_len_buf).ok()?;
        let reply_len = u16::from_be_bytes(reply_len_buf) as usize;
        if reply_len < 12 {
            return None;
        }
        let mut reply = vec![0u8; reply_len];
        stream.read_exact(&mut reply).ok()?;
        parse_dns_reply(&reply)
    }

    pub(crate) fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        condition()
    }

    /// Controllable in-process `AgentPlatformHost` for real `AgentEngine` E2E tests.
    pub(crate) struct TestPlatformHost {
        pub(crate) is_connected: AtomicBool,
        pub(crate) license: Arc<InMemoryLicenseAdmission>,
        pub(crate) network_identity: Mutex<Option<String>>,
        pub(crate) dhcp_servers: Mutex<Vec<String>>,
        pub(crate) dhcp_dns_servers_calls: AtomicUsize,
        pub(crate) proxy_ensure_session_count: AtomicUsize,
        pub(crate) proxy_disconnect_count: AtomicUsize,
        pub(crate) network_start_count: AtomicUsize,
        pub(crate) network_stop_count: AtomicUsize,
        pub(crate) profile_calls: AtomicUsize,
        pub(crate) last_lifecycle_generation: AtomicU64,
        pub(crate) darwin_notifications: Mutex<Vec<DarwinNotificationKind>>,
        pub(crate) on_stop_network_monitor: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        pub(crate) proxy_disconnect_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        pub(crate) proxy_disconnect_hook_fired: AtomicBool,
    }

    impl TestPlatformHost {
        pub(crate) fn new() -> Self {
            Self {
                is_connected: AtomicBool::new(true),
                license: Arc::new(InMemoryLicenseAdmission::new(true)),
                network_identity: Mutex::new(Some("wifi-test".into())),
                dhcp_servers: Mutex::new(vec!["127.0.0.1".into()]),
                dhcp_dns_servers_calls: AtomicUsize::new(0),
                proxy_ensure_session_count: AtomicUsize::new(0),
                proxy_disconnect_count: AtomicUsize::new(0),
                network_start_count: AtomicUsize::new(0),
                network_stop_count: AtomicUsize::new(0),
                profile_calls: AtomicUsize::new(0),
                last_lifecycle_generation: AtomicU64::new(0),
                darwin_notifications: Mutex::new(Vec::new()),
                on_stop_network_monitor: Mutex::new(None),
                proxy_disconnect_hook: Mutex::new(None),
                proxy_disconnect_hook_fired: AtomicBool::new(false),
            }
        }

        /// Runs `hook` once, inside the next stop, right before the resolver
        /// is torn down.
        pub(crate) fn arm_proxy_disconnect_hook(&self, hook: impl FnOnce() + Send + 'static) {
            *self
                .proxy_disconnect_hook
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(Box::new(hook));
        }
    }

    impl AgentPlatformHost for TestPlatformHost {
        fn ensure_directories_exist(&self) -> Result<(), String> {
            Ok(())
        }

        fn start_network_monitor(&self, lifecycle_generation: u64) -> bool {
            self.network_start_count.fetch_add(1, Ordering::SeqCst);
            self.last_lifecycle_generation
                .store(lifecycle_generation, Ordering::SeqCst);
            true
        }

        fn stop_network_monitor(&self) {
            self.network_stop_count.fetch_add(1, Ordering::SeqCst);
            let cb = self
                .on_stop_network_monitor
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(cb) = cb {
                cb();
            }
        }

        fn start_wake_monitor(&self, _lifecycle_generation: u64) {}

        fn stop_wake_monitor(&self) {}

        fn is_network_connected(&self) -> bool {
            self.is_connected.load(Ordering::Acquire)
        }

        fn proxy_control_ensure_session(&self) {
            self.proxy_ensure_session_count
                .fetch_add(1, Ordering::SeqCst);
        }

        fn proxy_control_disconnect(&self) {
            self.proxy_disconnect_count.fetch_add(1, Ordering::SeqCst);
            let pending = self
                .proxy_disconnect_hook
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            if let Some(hook) = pending {
                self.proxy_disconnect_hook_fired
                    .store(true, Ordering::SeqCst);
                hook();
            }
        }

        fn proxy_control_state_report(&self, _timeout_ms: u64) -> ProxyControlStateReport {
            ProxyControlStateReport {
                interception_state: Some("intercepting".into()),
                interception_reason: None,
                provider_version: Some("test".into()),
                unreachable: Some(false),
            }
        }

        fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
            self.darwin_notifications
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(kind);
        }

        fn current_network_profile(&self) -> NetworkProfileSnapshot {
            self.profile_calls.fetch_add(1, Ordering::SeqCst);
            NetworkProfileSnapshot::default()
        }

        fn current_network_identity(&self) -> Option<String> {
            self.network_identity
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }

        fn dhcp_dns_servers(&self) -> Vec<String> {
            self.dhcp_dns_servers_calls.fetch_add(1, Ordering::SeqCst);
            self.dhcp_servers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }
    }

    /// Recording `CaptiveDetectorBackend` for wake / lifecycle acceptance tests.
    pub(crate) struct RecordingCaptiveDetector {
        pub(crate) rechecks: Mutex<Vec<(CaptiveRecheckTrigger, u64)>>,
        pub(crate) invalidations: AtomicUsize,
        pub(crate) status: Mutex<CaptivePortalStatus>,
    }

    impl RecordingCaptiveDetector {
        pub(crate) fn new() -> Self {
            Self {
                rechecks: Mutex::new(Vec::new()),
                invalidations: AtomicUsize::new(0),
                status: Mutex::new(CaptivePortalStatus::Unknown),
            }
        }
    }

    impl CaptiveDetectorBackend for RecordingCaptiveDetector {
        fn invalidate_for_network_transition(&self) {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
            *self.status.lock().unwrap_or_else(|p| p.into_inner()) = CaptivePortalStatus::Unknown;
        }

        fn supersede_pending_callbacks(&self) {}

        fn get_current_status(&self) -> CaptivePortalStatus {
            *self.status.lock().unwrap_or_else(|p| p.into_inner())
        }

        fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64) {
            self.rechecks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((trigger, lifecycle_generation));
        }

        fn schedule_retry_after_resolver_prep_failure(
            &self,
            _lifecycle_generation: u64,
            _failure_count: i32,
            _max_failures: i32,
        ) {
        }
    }

    /// Isolated filesystem paths under one `TempDir` for an `AgentEngine`.
    pub(crate) struct IsolatedPaths {
        pub(crate) _dir: TempDir,
        pub(crate) state_file: PathBuf,
        pub(crate) projection_file: PathBuf,
        pub(crate) blocklists_dir: PathBuf,
        pub(crate) allowlist_db: PathBuf,
        pub(crate) cache_file: PathBuf,
        pub(crate) history_db: PathBuf,
    }

    impl IsolatedPaths {
        pub(crate) fn new() -> Self {
            let dir = TempDir::new().expect("tempdir for isolated agent");
            let root = dir.path();
            let blocklists_dir = root.join("blocklists");
            std::fs::create_dir_all(&blocklists_dir).unwrap();
            Self {
                state_file: root.join("state.json"),
                projection_file: root.join("blocklist_settings.json"),
                allowlist_db: blocklists_dir.join("allowlist.mdb"),
                cache_file: root.join("resolver-cache.bin"),
                history_db: root.join("query-history.sqlite"),
                blocklists_dir,
                _dir: dir,
            }
        }

        pub(crate) fn build_engine(
            &self,
            port: u16,
            host: Arc<TestPlatformHost>,
            detector: Option<Arc<dyn CaptiveDetectorBackend>>,
        ) -> (Arc<AgentEngine>, Arc<ResolverBackendImpl>) {
            let license = Arc::clone(&host.license);
            let resolver = Arc::new(ResolverBackendImpl::new(
                self.state_file.to_string_lossy().into_owned(),
                self.blocklists_dir.to_string_lossy().into_owned(),
                Some(self.cache_file.to_string_lossy().into_owned()),
                Some(self.history_db.to_string_lossy().into_owned()),
            ));
            let mut cfg = AgentEngineConfig::new(
                self.state_file.clone(),
                self.projection_file.clone(),
                self.blocklists_dir.to_string_lossy(),
            );
            cfg.allowlist_db_path = Some(self.allowlist_db.to_string_lossy().into_owned());
            cfg.resolver_port = port;
            cfg.maintenance_enabled = false;
            cfg.update_checker_enabled = false;
            cfg.arm_network_ready_timeout_fallback = false;

            let engine = Arc::new(AgentEngine::new(
                cfg,
                Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
                host as Arc<dyn AgentPlatformHost>,
                Arc::new(SystemAgentClock),
                NetworkReadyGate::new(),
                Arc::new(FfiUpdateHttpTransport::new(|| None)),
                Some(agent_runtime().handle().clone()),
            ));
            engine.set_license_admission(license);
            engine.start_captive_worker();
            if let Some(det) = detector {
                engine.set_captive_detector(det);
            }
            engine.initialize_launch();
            (engine, resolver)
        }
    }
}

use helpers::*;

/// Takes the resolver's UDP port on the first `stop_network_monitor` call after
/// `arm()`, causing the bounce's restart to fail to bind, then frees it on the
/// second `stop_network_monitor` call (the failed start's rollback) so the
/// rollback restart succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SquatOutcome {
    Idle,
    Armed,
    Holding,
    BindFailed,
    Released,
}

struct RestartPortSquat {
    state: Mutex<(u16, Option<UdpSocket>, SquatOutcome)>,
}

impl RestartPortSquat {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((0, None, SquatOutcome::Idle)),
        })
    }

    fn arm(&self, port: u16) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.0 = port;
        st.2 = SquatOutcome::Armed;
    }

    fn outcome(&self) -> SquatOutcome {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).2
    }

    fn on_stop_network_monitor(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let this = Arc::clone(self);
        Arc::new(move || {
            let mut st = this.state.lock().unwrap_or_else(|p| p.into_inner());
            match st.2 {
                SquatOutcome::Armed => {
                    let port = st.0;
                    match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                        Ok(sock) => {
                            st.1 = Some(sock);
                            st.2 = SquatOutcome::Holding;
                        }
                        Err(_) => {
                            st.2 = SquatOutcome::BindFailed;
                        }
                    }
                }
                SquatOutcome::Holding => {
                    st.1 = None;
                    st.2 = SquatOutcome::Released;
                }
                SquatOutcome::Idle | SquatOutcome::BindFailed | SquatOutcome::Released => {}
            }
        })
    }
}

fn read_state_json(path: &Path) -> Value {
    let raw = std::fs::read(path).expect("state.json must exist");
    serde_json::from_slice(&raw).expect("state.json must be valid JSON")
}

fn state_revision(path: &Path) -> i64 {
    read_state_json(path)["configRevision"]
        .as_i64()
        .unwrap_or(0)
}

fn write_initial_state(path: &Path, overrides: Value) {
    let mut base: Value = serde_json::from_str(&default_state_json()).unwrap();
    if let (Some(base_obj), Some(extra_obj)) = (base.as_object_mut(), overrides.as_object()) {
        for (k, v) in extra_obj {
            base_obj.insert(k.clone(), v.clone());
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, serde_json::to_vec_pretty(&base).unwrap()).unwrap();
}

fn default_state_json() -> String {
    let defaults = normalization::defaults();
    macdns_config::json_codec::to_lexeme_json_text(
        &macdns_config::json_codec::RawJsonValue::Object(defaults),
        config_abi::MAX_DOC_BYTES,
        true,
    )
    .expect("serialize default full config")
}

fn host_override_policy(host_ip: &str) -> Value {
    json!({
        "dnsOverrides": [
            {
                "id": "0F1D0000-0000-4000-8000-000000000001",
                "domain": "host.example",
                "qtype": "A",
                "value": host_ip,
                "enabled": true,
            }
        ],
        "customZones": [],
    })
}

fn ads_tracking_blocklist_fragment() -> Value {
    json!({
        "enabled": true,
        "categories": [
            {
                "name": "Ads & Tracking Normal",
                "identifier": "ads_tracking",
                "level": "multi",
                "action": "null",
                "enabled": true,
            }
        ]
    })
}

fn allowed_entry(index: usize, domain: &str, enabled: bool) -> Value {
    json!({
        "id": format!("0F1D0A00-0000-4000-8000-{index:012}"),
        "domain": domain,
        "enabled": enabled,
    })
}

fn save_with_current_revision(
    engine: &AgentEngine,
    state_file: &Path,
    mut payload: Value,
) -> macdns_agent::traits::FullConfigSaveResponse {
    payload
        .as_object_mut()
        .unwrap()
        .insert("configRevision".into(), json!(state_revision(state_file)));
    let bytes = serde_json::to_vec(&payload).unwrap();
    engine.save_full_config(&bytes)
}

fn assert_host_answers(port: u16, expected_ip: &str, phase: &str) {
    let reply = send_udp_a_query("host.example", port)
        .unwrap_or_else(|| panic!("{phase}: no UDP answer for host.example"));
    assert_eq!(reply.rcode, ResponseCode::NoError, "{phase}: RCODE");
    assert_eq!(
        reply.answers,
        vec![DnsAnswer::A(expected_ip.to_owned())],
        "{phase}: A record"
    );
}

fn build_and_wait_blocklist(engine: &AgentEngine, state_file: &Path, port: u16) {
    let _ = engine.network_ready_gate().mark_ready("test-open", None);
    let refreshed = agent_runtime().block_on(engine.blocklist().force_update());
    assert!(refreshed, "loopback forced blocklist refresh must succeed");
    assert!(
        wait_until(Duration::from_secs(5), || {
            send_udp_a_query("warmup.blocked-test.example", port)
                .map(|r| r.is_blocked())
                .unwrap_or(false)
        }),
        "loopback blocklist must become live"
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            read_state_json(state_file)["blocklist"]["last_updated"].is_number()
        }),
        "blocklist refresh must stamp last_updated into state.json"
    );
}

fn history_log_entries(engine: &AgentEngine, result: &str, query: &str) -> Vec<Value> {
    let req = json!({
        "kind": "log",
        "result": result,
        "query": query,
        "limit": 500,
        "beforeId": null,
    })
    .to_string();
    let Ok(raw) = engine.query_history(&req) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    parsed["entries"].as_array().cloned().unwrap_or_default()
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

// =========================================================================
// Gap 3: Fatia0LifecycleAcceptanceTests (3 resolver-level E2E tests)
// =========================================================================

#[test]
fn hermetic_enable_stop_zero_host_leak_and_private_suffix_reaches_controlled_doh() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let host_app_support = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join("Library/Application Support/MacDNS"));
    let host_state_before = host_app_support
        .as_ref()
        .and_then(|d| file_mtime(&d.join("state.json")));
    let host_blocklist_before = host_app_support
        .as_ref()
        .and_then(|d| file_mtime(&d.join("blocklist_settings.json")));
    let host_blocklists_dir_before = host_app_support
        .as_ref()
        .and_then(|d| file_mtime(&d.join("blocklists")));

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    assert_ne!(port, 5335);

    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);

    // Configure ads_tracking: normal (multi) in isolated state.json.
    let mut bl = BlocklistSettings::default_profile(paths.blocklists_dir.to_string_lossy());
    bl.enabled = true;
    bl.categories.clear();
    bl.set_level(CategoryLevel::Normal, BlocklistCategory::AdsTracking);
    assert!(
        agent_runtime().block_on(engine.blocklist().update_settings(bl, false)),
        "configuring blocklist settings before Enable must persist"
    );

    assert!(
        engine.start_services(false, None, None, false),
        "hermetic Enable must succeed"
    );
    assert_eq!(crate::bound_port_in_process(), port);
    assert_eq!(resolver.lifecycle_state(), ResolverLifecycleState::Serving);
    assert_eq!(host.proxy_ensure_session_count.load(Ordering::SeqCst), 1);
    assert!(host.license.services_running());
    assert!(
        !host
            .darwin_notifications
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "readiness hints must be recorded"
    );

    // Real UDP query reaches controlled local DoH upstream.
    let udp_reply = send_udp_a_query("hermetic-check.private.macdns-test.com", port)
        .expect("UDP lookup must succeed against controlled local DoH");
    assert_eq!(udp_reply.rcode, ResponseCode::NoError);
    assert_eq!(
        udp_reply.answers,
        vec![DnsAnswer::A("93.184.216.34".into())]
    );
    assert!(
        doh.queried_names()
            .iter()
            .any(|n| n == "hermetic-check.private.macdns-test.com"),
        "query must reach controlled DoH server: {:?}",
        doh.queried_names()
    );

    // Real TCP query also reaches controlled local DoH upstream.
    let tcp_reply = send_tcp_a_query("hermetic-tcp.private.macdns-test.com", port)
        .expect("TCP lookup must succeed against controlled local DoH");
    assert_eq!(tcp_reply.rcode, ResponseCode::NoError);
    assert_eq!(
        tcp_reply.answers,
        vec![DnsAnswer::A("93.184.216.34".into())]
    );

    // Built-in .internal suffix stays local (NXDOMAIN) and never hits DoH.
    let internal_reply = send_udp_a_query("hermetic-check.corp.internal", port)
        .expect("built-in .internal must answer locally");
    assert_eq!(internal_reply.rcode, ResponseCode::NXDomain);
    assert!(
        !doh.queried_names()
            .iter()
            .any(|n| n == "hermetic-check.corp.internal"),
        ".internal must not leak to DoH"
    );

    // Open gate and run real loopback blocklist download -> LMDB publication.
    let session = resolver.current_session_generation();
    assert!(session > 0);
    assert_eq!(
        resolver.configure_blocklist(
            &paths.state_file.to_string_lossy(),
            Some(&paths.blocklists_dir.to_string_lossy()),
            session,
        ),
        SessionBlocklistApplyResult::Applied
    );
    let _ = engine.network_ready_gate().mark_ready("test-open", None);
    let refresh = resolver.force_blocklist_update(session);
    assert!(
        matches!(
            refresh,
            SessionBlocklistUpdateResult::Changed | SessionBlocklistUpdateResult::Unchanged
        ),
        "forced blocklist refresh must succeed, got {refresh:?}"
    );

    let req_paths = blocklist_srv.recorded_paths();
    assert!(
        req_paths.iter().any(|p| p == "/multi.txt"),
        "ads_tracking normal refresh must request /multi.txt, got: {req_paths:?}"
    );

    let stable_db_dir = paths.blocklists_dir.join("ads_tracking_multi.db");
    let current_ptr = stable_db_dir.join(".current");
    assert!(current_ptr.exists(), "expected .current at {current_ptr:?}");
    let versioned_name = std::fs::read_to_string(&current_ptr)
        .unwrap()
        .trim()
        .to_owned();
    assert!(!versioned_name.is_empty(), ".current must be non-empty");
    let data_mdb = paths.blocklists_dir.join(&versioned_name).join("data.mdb");
    assert!(
        data_mdb.exists(),
        "expected built LMDB data.mdb at {data_mdb:?}"
    );

    // Stop cleanly.
    assert!(
        engine.stop_all_services(false, false, None, false),
        "hermetic Stop must confirm Stopped"
    );
    assert!(resolver.is_stopped());
    assert_eq!(crate::bound_port_in_process(), 0);
    assert!(!host.license.services_running());
    assert_eq!(host.proxy_disconnect_count.load(Ordering::SeqCst), 1);

    // Zero writes outside temp dir and no legacy projection file.
    assert!(paths.state_file.exists());
    assert!(!paths.projection_file.exists());
    if let Some(dir) = host_app_support {
        assert_eq!(file_mtime(&dir.join("state.json")), host_state_before);
        assert_eq!(
            file_mtime(&dir.join("blocklist_settings.json")),
            host_blocklist_before
        );
        assert_eq!(
            file_mtime(&dir.join("blocklists")),
            host_blocklists_dir_before
        );
    }
}

#[test]
fn retired_session_stamp_is_skipped_while_current_session_after_restart_succeeds() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);

    assert!(engine.start_services(false, None, None, false));
    let old_session = resolver.current_session_generation();
    assert!(old_session > 0);

    assert!(engine.stop_all_services(false, false, None, false));

    // With no active session, stamping a retired refresh skips without updating last_updated.
    let stale_cf_time = 1_111.0 - macdns_agent::traits::APPLE_REFERENCE_DATE_EPOCH_OFFSET;
    assert!(
        blocklist_scheduler::stamp_refresh_for_active_session(&paths.state_file, stale_cf_time)
            .is_none(),
        "stamp with no live session must return None"
    );
    assert_ne!(
        engine.blocklist().get_settings().last_updated,
        Some(stale_cf_time)
    );

    // Restart to a newer session; stamping for the current session succeeds.
    assert!(engine.start_services(false, None, None, false));
    let current_session = resolver.current_session_generation();
    assert!(current_session > old_session);
    assert_eq!(
        resolver.configure_blocklist(
            &paths.state_file.to_string_lossy(),
            Some(&paths.blocklists_dir.to_string_lossy()),
            current_session,
        ),
        SessionBlocklistApplyResult::Applied
    );

    let fresh_cf_time = 2_222.0 - macdns_agent::traits::APPLE_REFERENCE_DATE_EPOCH_OFFSET;
    let outcome =
        blocklist_scheduler::stamp_refresh_for_active_session(&paths.state_file, fresh_cf_time);
    assert!(
        matches!(outcome, Some(blocklist_scheduler::StampResult::Written)),
        "stamp on current session must write, got {outcome:?}"
    );
    assert_eq!(
        engine.blocklist().get_settings().last_updated,
        Some(fresh_cf_time)
    );

    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn flush_cache_during_initializing_clears_restored_cache_and_dump_before_replying() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);
    let domain = "flush-check.private.macdns-test.com";

    assert!(engine.start_services(false, None, None, false));
    assert!(send_udp_a_query(domain, port).is_some());
    assert!(
        crate::dns_snapshot_cache() > 0,
        "cache dump must hold the looked-up name"
    );
    assert!(resolver.stop(true, None));
    assert!(paths.cache_file.exists(), "cache dump must exist on disk");

    // Restart with a 600ms restore delay so flush_cache lands during Initializing.
    crate::set_init_restore_delay_ms(600);
    let resolver_bg = Arc::clone(&resolver);
    let init_thread = std::thread::spawn(move || {
        resolver_bg
            .start(port, &ResolverOptions::default())
            .expect("restart during test must succeed");
    });

    assert!(
        wait_until(Duration::from_secs(2), || {
            resolver.lifecycle_state() == ResolverLifecycleState::Serving
        }),
        "restart must enter Initializing (reported as Serving)"
    );
    assert_eq!(
        resolver.current_session_generation(),
        0,
        "flush must start while still Initializing (session generation 0)"
    );

    assert!(engine.flush_cache(), "flush_cache must succeed");
    assert!(
        !paths.cache_file.exists(),
        "cache dump must be removed before flush_cache returns"
    );
    let hits_before = stats::snapshot().cache_hits;
    let reply = send_udp_a_query(domain, port);
    let hits_after = stats::snapshot().cache_hits;
    init_thread.join().unwrap();
    crate::set_init_restore_delay_ms(0);

    assert!(reply.is_some(), "lookup after flush must succeed");
    assert_eq!(
        hits_after, hits_before,
        "lookup after flush must miss the cache (restored entry cleared)"
    );
}

// =========================================================================
// Gap 4: SaveFullConfigBounceE2ETests (4 live-resolver E2E tests)
// =========================================================================

#[test]
fn live_save_updates_overrides_allowlist_and_blocklist_without_restarting() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let mut init_policy = host_override_policy("10.9.0.1");
    init_policy["queryHistoryEnabled"] = json!(true);
    write_initial_state(&paths.state_file, init_policy);

    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(engine.start_services(false, None, None, false));
    assert_host_answers(port, "10.9.0.1", "after start");

    let session = resolver.current_session_generation();
    let revision = state_revision(&paths.state_file);

    // 1. Live save updates overrides and LMDB allowlist without bouncing.
    let mut payload = host_override_policy("10.9.0.2");
    payload["allowlist"] = json!([
        allowed_entry(1, "kept-b.example.com", true),
        allowed_entry(2, "disabled.example.com", false),
        allowed_entry(3, "kept-a.example.com", true),
    ]);
    let resp = save_with_current_revision(&engine, &paths.state_file, payload);
    assert_eq!(resp.status, FullConfigSaveStatus::Committed, "{resp:?}");
    assert_eq!(resp.authoritative_revision, Some(revision + 1));
    assert_eq!(state_revision(&paths.state_file), revision + 1);
    assert_eq!(
        resolver.current_session_generation(),
        session,
        "live save must not bounce the resolver session"
    );
    assert_host_answers(port, "10.9.0.2", "after committed live save");
    let mut allowed = resolver
        .list_allowed_domains()
        .expect("list LMDB allowlist");
    allowed.sort();
    assert_eq!(allowed, vec!["kept-a.example.com", "kept-b.example.com"]);

    // 2. Live LMDB blocklist update also hot-reloads without restarting the session.
    let _ = engine.network_ready_gate().mark_ready("test-open", None);
    let mut bl = BlocklistSettings::default_profile(paths.blocklists_dir.to_string_lossy());
    bl.enabled = true;
    bl.categories.clear();
    bl.set_level(CategoryLevel::Normal, BlocklistCategory::AdsTracking);
    assert!(
        agent_runtime().block_on(engine.blocklist().update_settings(bl, true)),
        "live blocklist update must succeed"
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            send_udp_a_query("s9-live.blocked-test.example", port)
                .map(|r| r.is_blocked())
                .unwrap_or(false)
        }),
        "live LMDB blocklist hot-reload must start blocking without restart"
    );
    assert_eq!(
        resolver.current_session_generation(),
        session,
        "live blocklist update must keep the same resolver session"
    );
    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn dnssec_bounce_restarts_and_serves_new_config() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let mut init_policy = host_override_policy("10.9.1.1");
    init_policy["queryHistoryEnabled"] = json!(true);
    init_policy["blocklist"] = ads_tracking_blocklist_fragment();
    write_initial_state(&paths.state_file, init_policy);

    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(engine.start_services(false, None, None, false));
    assert_host_answers(port, "10.9.1.1", "after start");
    build_and_wait_blocklist(&engine, &paths.state_file, port);

    let session = resolver.current_session_generation();
    let revision = state_revision(&paths.state_file);

    let mut payload = host_override_policy("10.9.1.2");
    payload["dnssecEnabled"] = json!(false);
    let resp = save_with_current_revision(&engine, &paths.state_file, payload);

    assert_eq!(resp.status, FullConfigSaveStatus::Committed, "{resp:?}");
    assert_eq!(resp.authoritative_revision, Some(revision + 1));
    assert_eq!(
        read_state_json(&paths.state_file)["dnssecEnabled"],
        json!(false)
    );
    assert_eq!(resolver.lifecycle_state(), ResolverLifecycleState::Serving);
    assert!(
        resolver.current_session_generation() > session,
        "DNSSEC toggle must bounce to G+1"
    );
    assert_eq!(crate::bound_port_in_process(), port);
    assert_host_answers(port, "10.9.1.2", "after bounce");
    assert!(
        send_udp_a_query("s10.blocked-test.example", port)
            .map(|r| r.is_blocked())
            .unwrap_or(false),
        "next session after bounce must serve reloaded blocklist"
    );
    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn bounce_while_forced_refresh_in_flight_finishes_within_budget() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = Arc::new(HoldableBlocklistServer::start());
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let mut init_policy = host_override_policy("10.9.5.1");
    init_policy["queryHistoryEnabled"] = json!(true);
    init_policy["blocklist"] = ads_tracking_blocklist_fragment();
    write_initial_state(&paths.state_file, init_policy);

    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(engine.start_services(false, None, None, false));
    assert_host_answers(port, "10.9.5.1", "after start");
    build_and_wait_blocklist(&engine, &paths.state_file, port);

    let session = resolver.current_session_generation();
    let revision = state_revision(&paths.state_file);

    blocklist_srv.hold();
    let held_before = blocklist_srv.held_requests();
    let refresh_done = Arc::new((Mutex::new(false), Condvar::new()));
    let refresh_done_bg = Arc::clone(&refresh_done);
    let engine_refresh = Arc::clone(&engine);
    let refresh_thread = std::thread::spawn(move || {
        let _ = agent_runtime().block_on(engine_refresh.blocklist().force_update());
        let (lock, cv) = &*refresh_done_bg;
        *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
        cv.notify_all();
    });

    assert!(
        wait_until(Duration::from_secs(10), || {
            blocklist_srv.held_requests() > held_before
        }),
        "forced refresh must be downloading before save_full_config begins"
    );

    // Runs inside the save's bounce while state.json.lock is held, before the
    // resolver stops, releasing the held HTTP download so the refresh worker
    // contends with state.json.lock during the bounce.
    let srv_for_hook = Arc::clone(&blocklist_srv);
    let done_for_hook = Arc::clone(&refresh_done);
    host.arm_proxy_disconnect_hook(move || {
        srv_for_hook.release();
        let (lock, cv) = &*done_for_hook;
        let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cv.wait_timeout_while(guard, Duration::from_secs(3), |done| !*done);
    });

    let started = Instant::now();
    let mut payload = host_override_policy("10.9.5.2");
    payload["dnssecEnabled"] = json!(false);
    let resp = save_with_current_revision(&engine, &paths.state_file, payload);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "bounce must finish within 20s budget, took {:?}",
        started.elapsed()
    );

    assert!(
        host.proxy_disconnect_hook_fired.load(Ordering::SeqCst),
        "hook must run inside save_full_config under state.json.lock"
    );
    assert_eq!(resp.status, FullConfigSaveStatus::Committed, "{resp:?}");
    assert_eq!(resp.authoritative_revision, Some(revision + 1));

    refresh_thread
        .join()
        .expect("in-flight forced refresh must finish cleanly without deadlock");
    assert_eq!(resolver.lifecycle_state(), ResolverLifecycleState::Serving);
    assert!(resolver.current_session_generation() > session);
    assert_host_answers(port, "10.9.5.2", "after bounce with refresh in flight");
    assert!(
        send_udp_a_query("s14.blocked-test.example", port)
            .map(|r| r.is_blocked())
            .unwrap_or(false),
        "next session must serve blocklist after bounce"
    );
    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn first_blocklist_enable_waits_behind_the_closed_gate_and_rolls_back_when_the_download_fails() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let failing_srv = LoopbackHttpServer::start(Arc::new(|_path| HttpReply {
        status: 500,
        headers: vec![("Content-Type".into(), "text/plain".into())],
        body: b"boom".to_vec(),
    }));
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&failing_srv.base_url()).unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    write_initial_state(
        &paths.state_file,
        json!({ "blocklist": { "enabled": false, "categories": [] } }),
    );
    let host = Arc::new(TestPlatformHost::new());
    let (engine, _resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(engine.start_services(false, None, None, false));
    assert!(!engine.network_ready_gate().is_ready());

    let mut enabled = ads_tracking_blocklist_fragment();
    enabled["db_base_path"] = json!(paths.blocklists_dir.to_string_lossy());
    let enabled: BlocklistSettings = serde_json::from_value(enabled).unwrap();
    let engine_save = Arc::clone(&engine);
    let save = std::thread::spawn(move || {
        agent_runtime().block_on(engine_save.blocklist().update_settings(enabled, true))
    });

    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !save.is_finished(),
        "first enable must wait behind the closed network-ready gate"
    );
    assert!(
        failing_srv.recorded_paths().is_empty(),
        "no download may start while the gate is closed"
    );
    assert_eq!(
        read_state_json(&paths.state_file)["blocklist"]["enabled"],
        json!(true),
        "the enable persists before it waits on the gate"
    );

    assert!(engine.network_ready_gate().mark_ready("test-open", None));
    assert!(
        !save.join().unwrap(),
        "a failed first-enable download must answer false"
    );
    assert!(!failing_srv.recorded_paths().is_empty());
    assert_eq!(
        read_state_json(&paths.state_file)["blocklist"]["enabled"],
        json!(false),
        "a failed first enable rolls blocklist.enabled back on disk"
    );
    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn forced_blocklist_update_waits_behind_the_closed_gate_before_downloading() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    write_initial_state(
        &paths.state_file,
        json!({ "blocklist": ads_tracking_blocklist_fragment() }),
    );
    let host = Arc::new(TestPlatformHost::new());
    let (engine, _resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(engine.start_services(false, None, None, false));

    let engine_refresh = Arc::clone(&engine);
    let refresh = std::thread::spawn(move || {
        agent_runtime().block_on(engine_refresh.blocklist().force_update())
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !refresh.is_finished(),
        "Update Now must park behind the closed network-ready gate"
    );
    assert!(
        blocklist_srv.recorded_paths().is_empty(),
        "Update Now must not download before the gate opens"
    );

    assert!(engine.network_ready_gate().mark_ready("test-open", None));
    assert!(
        refresh.join().unwrap(),
        "Update Now must succeed once the gate opens"
    );
    assert!(!blocklist_srv.recorded_paths().is_empty());
    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn history_database_survives_lifecycle_and_failed_bounce_until_clear_history() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let mut init_policy = host_override_policy("10.9.6.1");
    init_policy["allowlist"] = json!([allowed_entry(1, "keep-allowed.example", true)]);
    init_policy["queryHistoryEnabled"] = json!(true);
    write_initial_state(&paths.state_file, init_policy);

    let squat = RestartPortSquat::new();
    let host = Arc::new(TestPlatformHost::new());
    *host
        .on_stop_network_monitor
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(squat.on_stop_network_monitor());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(
        engine.sync_allowlist_to_lmdb(),
        "boot sync must populate LMDB allowlist from state.json"
    );
    assert!(engine.start_services(false, None, None, false));
    assert_host_answers(port, "10.9.6.1", "after start");
    assert_eq!(
        resolver
            .list_allowed_domains()
            .expect("list LMDB allowlist after start"),
        vec!["keep-allowed.example"]
    );

    let marker = "s15-history-marker.example";
    assert!(send_udp_a_query(marker, port).is_some());
    assert!(
        wait_until(Duration::from_secs(5), || {
            history_log_entries(&engine, "all", marker)
                .iter()
                .any(|e| e["name"].as_str() == Some(marker))
        }),
        "history must record marker lookup"
    );
    let db_inode = std::fs::metadata(&paths.history_db)
        .expect("history DB must exist on disk")
        .ino();

    // Disable keeps the database inode.
    assert!(engine.stop_all_services(false, false, None, false));
    assert_eq!(
        std::fs::metadata(&paths.history_db).unwrap().ino(),
        db_inode,
        "disable must keep the history database"
    );

    // Re-enable keeps the database inode and recorded entries.
    assert!(engine.start_services(false, None, None, false));
    assert_eq!(
        std::fs::metadata(&paths.history_db).unwrap().ino(),
        db_inode,
        "re-enable must keep the history database"
    );
    assert!(history_log_entries(&engine, "all", marker)
        .iter()
        .any(|e| e["name"].as_str() == Some(marker)));
    assert_host_answers(port, "10.9.6.1", "before failed bounce");
    assert_eq!(
        resolver
            .list_allowed_domains()
            .expect("list LMDB allowlist before failed bounce"),
        vec!["keep-allowed.example"]
    );
    let session_before = resolver.current_session_generation();
    assert!(session_before > 0);

    // Failed bounce rolls back overrides, LMDB allowlist, and keeps the history
    // database inode and entries on a strictly newer resolver session.
    squat.arm(port);
    let mut payload = host_override_policy("10.9.6.2");
    payload["allowlist"] = json!([allowed_entry(2, "bad-candidate.example", true)]);
    payload["dnssecEnabled"] = json!(false);
    let resp = save_with_current_revision(&engine, &paths.state_file, payload);
    assert_eq!(squat.outcome(), SquatOutcome::Released);
    assert_eq!(resp.status, FullConfigSaveStatus::Rejected, "{resp:?}");
    assert_eq!(
        resp.rejection_reason,
        Some(FullConfigSaveRejectionReason::RuntimeApplyFailure)
    );
    assert_eq!(resolver.lifecycle_state(), ResolverLifecycleState::Serving);
    let session_after = resolver.current_session_generation();
    assert!(
        session_after > session_before,
        "failed-bounce rollback must restore on a strictly newer session (before={session_before}, after={session_after})"
    );
    assert_host_answers(port, "10.9.6.1", "after failed-bounce rollback");
    let lmdb_allowed = blocklist::get_or_open_allowlist()
        .expect("open LMDB allowlist after failed-bounce rollback")
        .expect("LMDB allowlist handle must be configured")
        .list_domains()
        .expect("read LMDB allowlist entries after failed-bounce rollback");
    assert_eq!(
        lmdb_allowed,
        vec!["keep-allowed.example"],
        "LMDB allowlist after rollback must keep keep-allowed.example and drop bad-candidate.example"
    );
    assert_eq!(
        std::fs::metadata(&paths.history_db).unwrap().ino(),
        db_inode,
        "failed bounce must keep the history database"
    );
    assert!(history_log_entries(&engine, "all", marker)
        .iter()
        .any(|e| e["name"].as_str() == Some(marker)));

    // Only Clear History deletes the database (removing or recreating with a new inode).
    assert!(
        engine.clear_history(),
        "clear_history must confirm deletion"
    );
    let inode_after_clear = std::fs::metadata(&paths.history_db).ok().map(|m| m.ino());
    assert_ne!(
        inode_after_clear,
        Some(db_inode),
        "Clear History must delete the original SQLite file"
    );
    assert!(!history_log_entries(&engine, "all", marker)
        .iter()
        .any(|e| e["name"].as_str() == Some(marker)));

    assert!(engine.stop_all_services(false, false, None, false));
}

// =========================================================================
// Gap 5: BlockedQueryLogTests (120-query UDP flood E2E)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockedEvent {
    domain: String,
    rule: String,
    category: String,
    suppressed_before: u64,
}

static BLOCKED_EVENTS: Mutex<Vec<BlockedEvent>> = Mutex::new(Vec::new());

extern "C" fn record_blocked_sampled(
    domain: *const c_char,
    rule: *const c_char,
    category: *const c_char,
    suppressed_before: u64,
) {
    let domain = unsafe { CStr::from_ptr(domain) }
        .to_string_lossy()
        .into_owned();
    let rule = unsafe { CStr::from_ptr(rule) }
        .to_string_lossy()
        .into_owned();
    let category = unsafe { CStr::from_ptr(category) }
        .to_string_lossy()
        .into_owned();
    BLOCKED_EVENTS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(BlockedEvent {
            domain,
            rule,
            category,
            suppressed_before,
        });
}

#[test]
fn blocked_flood_is_sampled_in_log_and_counted_in_full_by_stats_and_history() {
    let _guard = ResolverE2eGuard::acquire();
    BLOCKED_EVENTS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let mut init_policy = json!({
        "queryHistoryEnabled": true,
        "queryHistoryRetentionDays": 7,
        "popularPrefetchCount": 0,
        "popularPrefetchDays": 7,
        "blocklist": ads_tracking_blocklist_fragment(),
    });
    init_policy["dnsOverrides"] = json!([]);
    write_initial_state(&paths.state_file, init_policy);

    let host = Arc::new(TestPlatformHost::new());
    let (engine, resolver) = paths.build_engine(port, Arc::clone(&host), None);

    let cb: BlockedSampledCallback = record_blocked_sampled;
    assert_eq!(crate::dns_set_blocked_sampled_callback(Some(cb)), 1);

    assert!(engine.start_services(false, None, None, false));
    let session = resolver.current_session_generation();
    assert!(session > 0);
    build_and_wait_blocklist(&engine, &paths.state_file, port);

    // Clear any prior sampler window state so the 120-query flood begins in a
    // fresh 1 s window with zero carried suppression.
    std::thread::sleep(Duration::from_millis(1_100));
    assert!(send_udp_a_query("reset.blocked-test.example", port)
        .map(|r| r.is_blocked())
        .unwrap_or(false));
    assert!(
        wait_until(Duration::from_secs(5), || {
            BLOCKED_EVENTS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|e| e.domain == "reset.blocked-test.example")
        }),
        "reset lookup BLOCKED line must be delivered"
    );
    std::thread::sleep(Duration::from_millis(1_100));

    let budget = 50usize;
    let flood: Vec<String> = (0..120)
        .map(|i| format!("n{i}.flood.blocked-test.example"))
        .collect();
    let events_before = BLOCKED_EVENTS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    let blocked_before = stats::snapshot().blocked;

    let flood_start = Instant::now();
    for name in &flood {
        let reply = send_udp_a_query(name, port)
            .unwrap_or_else(|| panic!("no UDP reply for blocked flood domain {name}"));
        assert!(reply.is_blocked(), "{name} must be answered as blocked");
    }
    assert!(
        flood_start.elapsed() < Duration::from_millis(500),
        "120-query flood must fit inside one 1 s window, took {:?}",
        flood_start.elapsed()
    );

    assert!(
        wait_until(Duration::from_secs(5), || {
            BLOCKED_EVENTS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .len()
                - events_before
                >= budget
        }),
        "flood window must deliver its 50-line budget"
    );
    let blocked_after = stats::snapshot().blocked;
    assert_eq!(
        blocked_after - blocked_before,
        flood.len() as u64,
        "stats must count all 120 blocked lookups"
    );

    // Restart resolver and verify carried suppression (70) survives restart into the next window.
    assert!(engine.stop_all_services(false, false, None, false));
    assert!(engine.start_services(false, None, None, false));
    let restarted_session = resolver.current_session_generation();
    assert_ne!(restarted_session, session);
    std::thread::sleep(Duration::from_millis(1_100));

    let mut probe_label = String::new();
    let mut attempt = 0usize;
    let probe_blocked = wait_until(Duration::from_secs(5), || {
        attempt += 1;
        let label = format!("probe{attempt}");
        let name = format!("{label}.blocked-test.example");
        if send_udp_a_query(&name, port)
            .map(|r| r.is_blocked())
            .unwrap_or(false)
        {
            probe_label = label;
            true
        } else {
            false
        }
    });
    assert!(probe_blocked, "restarted session must block probe");
    let probe_domain = format!("{probe_label}.blocked-test.example");
    assert!(
        wait_until(Duration::from_secs(5), || {
            BLOCKED_EVENTS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|e| e.domain == probe_domain)
        }),
        "restarted session must deliver probe's BLOCKED line"
    );

    let delivered: Vec<BlockedEvent> = BLOCKED_EVENTS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .skip(events_before)
        .cloned()
        .collect();
    let mut expected: Vec<BlockedEvent> = flood
        .iter()
        .take(budget)
        .map(|domain| BlockedEvent {
            domain: domain.clone(),
            rule: "blocked-test.example".into(),
            category: "ads_tracking".into(),
            suppressed_before: 0,
        })
        .collect();
    expected.push(BlockedEvent {
        domain: probe_domain.clone(),
        rule: "blocked-test.example".into(),
        category: "ads_tracking".into(),
        suppressed_before: (flood.len() - budget) as u64,
    });
    assert_eq!(
        delivered, expected,
        "window 1 delivers 50 lines and post-restart window carries suppressed=70"
    );

    // Verify SQLite lookup history recorded all 120 flood queries plus the probe.
    let mut flood_entries = Vec::new();
    let mut probe_entries = Vec::new();
    assert!(
        wait_until(Duration::from_secs(5), || {
            flood_entries = history_log_entries(&engine, "blocked", "flood.blocked-test.example");
            probe_entries = history_log_entries(&engine, "blocked", &probe_domain);
            flood_entries.len() >= flood.len() && !probe_entries.is_empty()
        }),
        "history must record all 120 flood entries (got {}) and probe (got {})",
        flood_entries.len(),
        probe_entries.len()
    );
    let mut recorded_flood_names: Vec<String> = flood_entries
        .iter()
        .filter_map(|e| e["name"].as_str())
        .map(|s| s.trim_end_matches('.').to_owned())
        .collect();
    recorded_flood_names.sort();
    let mut expected_flood_names = flood.clone();
    expected_flood_names.sort();
    assert_eq!(recorded_flood_names, expected_flood_names);
    assert!(flood_entries.iter().all(|e| {
        e["route"].as_str() == Some("blocked")
            && e["blockCategory"].as_str() == Some("ads_tracking")
    }));
    let recorded_probe_names: Vec<String> = probe_entries
        .iter()
        .filter_map(|e| e["name"].as_str())
        .map(|s| s.trim_end_matches('.').to_owned())
        .collect();
    assert_eq!(recorded_probe_names, vec![probe_domain]);

    assert!(engine.stop_all_services(false, false, None, false));
}

// =========================================================================
// Gap 6: PolicyReplayAcceptanceTests (full live UDP policy replay E2E)
// =========================================================================

fn policy_override(index: usize, domain: &str, qtype: &str, value: &str, enabled: bool) -> Value {
    json!({
        "id": format!("0F1B0000-0000-4000-8000-{index:012}"),
        "domain": domain,
        "qtype": qtype,
        "value": value,
        "enabled": enabled,
    })
}

fn policy_zone(index: usize, domain: &str) -> Value {
    json!({
        "id": format!("0F1B0000-0000-4000-9000-{index:012}"),
        "domain": domain,
        "forwardIP": "127.0.0.1",
        "enabled": true,
    })
}

fn assert_udp_replies(port: u16, expected: &[(&str, DnsReply)], phase: &str) {
    for (name, exp) in expected {
        let actual = send_udp_a_query(name, port)
            .unwrap_or_else(|| panic!("{phase}: no UDP answer for {name}"));
        assert_eq!(&actual, exp, "{phase}: {name}");
    }
}

#[test]
fn policy_replay_across_start_save_restart_and_rejected_snapshot() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let authority = LoopbackUdpDnsServer::start_zone_authority(HashMap::from([
        ("fwd.example".into(), [10, 53, 0, 1]),
        ("fwd2.example".into(), [10, 53, 0, 2]),
        ("fwd3.example".into(), [10, 53, 0, 3]),
    ]));
    zones::set_test_zone_port(authority.port());

    let fullwidth_a = "\u{FF21}.example";
    let kelvin_k = "\u{212A}.example";
    let accented_hebrew_tld = "\u{00E9}.xn--4db";

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();

    // 1. Pre-existing state.json replayed on first start.
    let initial_policy = json!({
        "dnsOverrides": [
            policy_override(1, fullwidth_a, "A", "10.1.0.1", true),
            policy_override(2, kelvin_k, "A", "10.1.0.2", true),
            policy_override(3, accented_hebrew_tld, "A", "10.1.0.3", true),
            policy_override(4, "alias.example", "CNAME", kelvin_k, true),
            policy_override(5, "off.example", "A", "10.1.0.9", false),
        ],
        "customZones": [
            policy_zone(1, "Fwd.Example"),
        ],
    });
    write_initial_state(&paths.state_file, initial_policy);

    let host = Arc::new(TestPlatformHost::new());
    let (engine, _resolver) = paths.build_engine(port, Arc::clone(&host), None);
    assert!(engine.start_services(false, None, None, false));

    assert_udp_replies(
        port,
        &[
            (
                "a.example",
                DnsReply {
                    rcode: ResponseCode::NoError,
                    answers: vec![DnsAnswer::A("10.1.0.1".into())],
                },
            ),
            (
                "k.example",
                DnsReply {
                    rcode: ResponseCode::NoError,
                    answers: vec![DnsAnswer::A("10.1.0.2".into())],
                },
            ),
            (
                "xn--9ca.xn--4db",
                DnsReply {
                    rcode: ResponseCode::NoError,
                    answers: vec![DnsAnswer::A("10.1.0.3".into())],
                },
            ),
            (
                "alias.example",
                DnsReply {
                    rcode: ResponseCode::NoError,
                    answers: vec![
                        DnsAnswer::Cname("k.example".into()),
                        DnsAnswer::A("10.1.0.2".into()),
                    ],
                },
            ),
            (
                "off.example",
                DnsReply {
                    rcode: ResponseCode::NXDomain,
                    answers: vec![],
                },
            ),
            (
                "start.fwd.example",
                DnsReply {
                    rcode: ResponseCode::NoError,
                    answers: vec![DnsAnswer::A("10.53.0.1".into())],
                },
            ),
        ],
        "start from state.json",
    );
    assert!(authority
        .queried_names()
        .iter()
        .any(|n| n == "start.fwd.example"));

    // 2. Live save updates overrides & replaces forward zone; restart replays it from state.json.
    let saved_policy = json!({
        "dnsOverrides": [
            policy_override(1, fullwidth_a, "A", "10.1.1.1", true),
            policy_override(2, kelvin_k, "A", "10.1.0.2", true),
            policy_override(3, accented_hebrew_tld, "A", "10.1.1.3", true),
            policy_override(4, "alias.example", "CNAME", fullwidth_a, true),
            policy_override(5, "off.example", "A", "10.1.0.9", false),
        ],
        "customZones": [
            policy_zone(2, "Fwd2.Example"),
        ],
    });
    let saved = save_with_current_revision(&engine, &paths.state_file, saved_policy.clone());
    assert_eq!(saved.status, FullConfigSaveStatus::Committed, "{saved:?}");
    assert_eq!(saved.rejection_reason, None);

    let assert_saved_policy_answers = |label: &str, phase: &str| {
        let fwd2 = format!("{label}.fwd2.example");
        let fwd1 = format!("{label}.fwd.example");
        let fwd3 = format!("{label}.fwd3.example");
        assert_udp_replies(
            port,
            &[
                (
                    "a.example",
                    DnsReply {
                        rcode: ResponseCode::NoError,
                        answers: vec![DnsAnswer::A("10.1.1.1".into())],
                    },
                ),
                (
                    "k.example",
                    DnsReply {
                        rcode: ResponseCode::NoError,
                        answers: vec![DnsAnswer::A("10.1.0.2".into())],
                    },
                ),
                (
                    "xn--9ca.xn--4db",
                    DnsReply {
                        rcode: ResponseCode::NoError,
                        answers: vec![DnsAnswer::A("10.1.1.3".into())],
                    },
                ),
                (
                    "alias.example",
                    DnsReply {
                        rcode: ResponseCode::NoError,
                        answers: vec![
                            DnsAnswer::Cname("a.example".into()),
                            DnsAnswer::A("10.1.1.1".into()),
                        ],
                    },
                ),
                (
                    "off.example",
                    DnsReply {
                        rcode: ResponseCode::NXDomain,
                        answers: vec![],
                    },
                ),
                (
                    &fwd2,
                    DnsReply {
                        rcode: ResponseCode::NoError,
                        answers: vec![DnsAnswer::A("10.53.0.2".into())],
                    },
                ),
                (
                    &fwd1,
                    DnsReply {
                        rcode: ResponseCode::NXDomain,
                        answers: vec![],
                    },
                ),
                (
                    &fwd3,
                    DnsReply {
                        rcode: ResponseCode::NXDomain,
                        answers: vec![],
                    },
                ),
            ],
            phase,
        );
        let seen = authority.queried_names();
        assert!(seen.iter().any(|n| n == &fwd2), "{phase}: {seen:?}");
        assert!(!seen.iter().any(|n| n == &fwd1), "{phase}: {seen:?}");
        assert!(!seen.iter().any(|n| n == &fwd3), "{phase}: {seen:?}");
    };

    assert_saved_policy_answers("saved", "after save");

    assert!(engine.stop_all_services(false, false, None, false));
    assert!(engine.start_services(false, None, None, false));
    assert_saved_policy_answers("restarted", "after restart");

    // 3. Policy that passes offline admission but is rejected by the resolver (unparseable CAA).
    let rejected_policy = json!({
        "dnsOverrides": [
            policy_override(1, fullwidth_a, "A", "10.1.2.1", true),
            policy_override(2, kelvin_k, "A", "10.1.2.2", true),
            policy_override(3, accented_hebrew_tld, "A", "10.1.2.3", true),
            policy_override(4, "alias.example", "CNAME", kelvin_k, true),
            policy_override(5, "off.example", "A", "10.1.2.9", true),
            policy_override(6, "caa.example", "CAA", "bogus", true),
        ],
        "customZones": [
            policy_zone(2, "Fwd2.Example"),
            policy_zone(3, "Fwd3.Example"),
        ],
    });
    let rejected_bytes = serde_json::to_vec(&rejected_policy).unwrap();
    let doc = macdns_agent::config_tx::full_config_admission_failure(&rejected_bytes)
        .expect("CAA value must pass offline admission and fail only at resolver apply");

    // Direct snapshot apply without rollback proves atomic rejection leaves live answers intact.
    let parsed_policy = policy_structural::validate(&doc).unwrap();
    let ov_inputs: Vec<OverrideInput<'_>> = parsed_policy
        .dns_overrides
        .iter()
        .map(|e| OverrideInput {
            domain: &e.domain,
            qtype: &e.qtype,
            value: &e.value,
            enabled: e.enabled,
        })
        .collect();
    let zn_inputs: Vec<ZoneInput<'_>> = parsed_policy
        .custom_zones
        .iter()
        .map(|e| ZoneInput {
            domain: &e.domain,
            forward_ip: &e.forward_ip,
            enabled: e.enabled,
        })
        .collect();
    let snapshot_bytes =
        serde_json::to_vec(&RuntimeSnapshot::from_entries(&ov_inputs, &zn_inputs)).unwrap();
    let apply_err = crate::dns_apply_policy_snapshot_in_process(&snapshot_bytes)
        .expect_err("resolver must reject unparseable CAA snapshot");
    assert!(
        apply_err.contains("caa.example"),
        "rejection must identify caa.example, got: {apply_err}"
    );
    assert_saved_policy_answers("replayed", "after rejected replay");

    // Full save_full_config rejects with RuntimeApplyFailure and rolls state.json back.
    let rejected_resp = save_with_current_revision(&engine, &paths.state_file, rejected_policy);
    assert_eq!(
        rejected_resp.status,
        FullConfigSaveStatus::Rejected,
        "{rejected_resp:?}"
    );
    assert_eq!(
        rejected_resp.rejection_reason,
        Some(FullConfigSaveRejectionReason::RuntimeApplyFailure)
    );
    let persisted = read_state_json(&paths.state_file);
    assert_eq!(
        rejected_resp.authoritative_revision,
        persisted["configRevision"].as_i64()
    );
    assert_eq!(persisted["dnsOverrides"], saved_policy["dnsOverrides"]);
    assert_eq!(persisted["customZones"], saved_policy["customZones"]);
    assert_saved_policy_answers("rejected", "after rejected save");

    assert!(engine.stop_all_services(false, false, None, false));
    assert!(engine.start_services(false, None, None, false));
    assert_saved_policy_answers("rejected-restarted", "restart after rejected save");

    assert!(engine.stop_all_services(false, false, None, false));
}

// =========================================================================
// Gap 7: Fatia20CaptiveAcceptanceTests (wake preserves cache hit E2E)
// =========================================================================

#[test]
fn system_did_wake_requests_wake_recheck_without_flushing_cache_or_tearing_down_network() {
    let _guard = ResolverE2eGuard::acquire();
    let doh = LoopbackDohServer::start();
    let blocklist_srv = HoldableBlocklistServer::start();
    providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();

    let paths = IsolatedPaths::new();
    let port = allocate_free_loopback_port();
    let host = Arc::new(TestPlatformHost::new());
    let detector = Arc::new(RecordingCaptiveDetector::new());
    let (engine, resolver) = paths.build_engine(
        port,
        Arc::clone(&host),
        Some(Arc::clone(&detector) as Arc<dyn CaptiveDetectorBackend>),
    );

    assert!(engine.start_services(false, None, None, false));
    assert!(
        wait_until(Duration::from_secs(5), || {
            detector
                .rechecks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|(t, _)| *t == CaptiveRecheckTrigger::ServiceStart)
        }),
        "starting on a connected network must request a ServiceStart recheck"
    );

    let generation = host.last_lifecycle_generation.load(Ordering::SeqCst);
    assert!(generation > 0);
    let session_before = resolver.current_session_generation();

    // Populate the cache with a real UDP lookup through the controlled DoH upstream.
    let probe_domain = "wake-cache-check.private.macdns-test.com";
    let first_reply = send_udp_a_query(probe_domain, port).expect("first UDP lookup must answer");
    assert_eq!(first_reply.rcode, ResponseCode::NoError);
    assert_eq!(
        first_reply.answers,
        vec![DnsAnswer::A("93.184.216.34".into())]
    );
    assert!(
        doh.queried_names().iter().any(|n| n == probe_domain),
        "initial lookup must reach local DoH upstream"
    );

    let invalidations_before = detector.invalidations.load(Ordering::SeqCst);
    let profile_calls_before = host.profile_calls.load(Ordering::SeqCst);
    let network_stops_before = host.network_stop_count.load(Ordering::SeqCst);
    let stats_before_wake = stats::snapshot();

    // Trigger wake.
    engine.system_did_wake(generation);

    assert!(
        wait_until(Duration::from_secs(5), || {
            let has_wake = detector
                .rechecks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|(t, g)| *t == CaptiveRecheckTrigger::Wake && *g == generation);
            has_wake && host.profile_calls.load(Ordering::SeqCst) > profile_calls_before
        }),
        "system_did_wake must republish network profile and request a Wake captive recheck"
    );

    // Network monitor, detector, and resolver session must remain intact.
    assert_eq!(
        detector.invalidations.load(Ordering::SeqCst),
        invalidations_before
    );
    assert_eq!(
        host.network_stop_count.load(Ordering::SeqCst),
        network_stops_before
    );
    assert!(resolver.is_running());
    assert_eq!(resolver.current_session_generation(), session_before);

    // Second UDP query must be served directly from cache (cache_hits + 1, cache_misses unchanged).
    let second_reply =
        send_udp_a_query(probe_domain, port).expect("post-wake UDP lookup must answer");
    assert_eq!(second_reply.rcode, ResponseCode::NoError);
    assert_eq!(
        second_reply.answers,
        vec![DnsAnswer::A("93.184.216.34".into())]
    );
    let stats_after_wake = stats::snapshot();
    assert_eq!(
        stats_after_wake.cache_hits,
        stats_before_wake.cache_hits + 1,
        "post-wake lookup must hit cache"
    );
    assert_eq!(
        stats_after_wake.cache_misses, stats_before_wake.cache_misses,
        "system_did_wake must not flush the DNS cache"
    );

    assert!(engine.stop_all_services(false, false, None, false));
}

#[test]
fn production_live_captive_detector_probes_fresh_dhcp_enables_scoped_forwarding_and_keeps_network_ready_closed(
) {
    use macdns_captive::detector::CaptivePortalConfig;

    const APPLE_SUCCESS_HTML: &str =
        "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";

    let _guard = ResolverE2eGuard::acquire();

    // Closed loopback TCP port so direct DoH fails deterministically and
    // triggers the network-DNS compatibility probe path.
    let closed_port = {
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let (ca_pem, _) = shared_doh_tls_identity();
    let unreachable_doh_url = format!("https://127.0.0.1:{closed_port}/dns-query");

    let udp_dns = LoopbackUdpDnsServer::start_static_a([198, 51, 100, 1]);
    let http_server = LoopbackHttpServer::start(Arc::new(|_| {
        HttpReply::ok("text/html", APPLE_SUCCESS_HTML.as_bytes())
    }));
    let blocklist_srv = HoldableBlocklistServer::start();

    providers::set_local_doh_upstream(&unreachable_doh_url, ca_pem).unwrap();
    blocklist_scheduler::sources::set_validated_base_url_override(&blocklist_srv.base_url())
        .unwrap();
    forward::set_test_probe_port(udp_dns.port());
    crate::set_test_warmup_override_ms(0);
    captive_ffi::set_test_probe_url(Some(http_server.url("/hotspot-detect.html")));

    let paths = IsolatedPaths::new();
    let resolver_port = allocate_free_loopback_port();
    let host = Arc::new(TestPlatformHost::new());
    *host
        .network_identity
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some("wifi-prod-captive-compat".into());
    // Start with empty DHCP servers so nothing can be captured at construction
    // or service start; fresh servers are supplied only before the recheck.
    host.dhcp_servers
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let (engine, _resolver) = paths.build_engine(resolver_port, Arc::clone(&host), None);
    let captive_cfg = CaptivePortalConfig {
        determination_interval: Duration::from_millis(50),
        error_retry_interval: Duration::from_millis(50),
        captive_polling_interval: Duration::from_millis(250),
        ..CaptivePortalConfig::default()
    };
    let live_detector = crate::agent_ffi::build_live_captive_detector(
        &engine,
        Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
        captive_cfg,
    );
    engine.set_captive_detector(Arc::clone(&live_detector) as Arc<dyn CaptiveDetectorBackend>);

    assert!(
        engine.start_services(false, None, None, false),
        "AgentEngine must start resolver with production LiveCaptiveDetector"
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            host.dhcp_dns_servers_calls.load(Ordering::SeqCst) >= 1
        }),
        "initial start probe must query host.dhcp_dns_servers()"
    );
    assert!(
        !engine.get_runtime_state().forwarding,
        "forwarding must stay off while DHCP server list is empty"
    );
    assert!(
        !engine.network_ready_gate().is_ready(),
        "network_ready gate must stay closed before compatibility confirmation"
    );

    // Supply the fresh loopback DHCP server and trigger a recheck through the
    // production LiveCaptiveDetector wired to AgentEngine.
    let dhcp_calls_before = host.dhcp_dns_servers_calls.load(Ordering::SeqCst);
    let udp_before = udp_dns.received_count();
    *host.dhcp_servers.lock().unwrap_or_else(|p| p.into_inner()) = vec!["127.0.0.1".into()];
    let lifecycle_gen = engine.snapshot_lifecycle_state().lifecycle_generation;
    engine.network_config_changed(true, lifecycle_gen);

    assert!(
        wait_until(Duration::from_secs(10), || {
            engine.get_runtime_state().forwarding
        }),
        "production LiveCaptiveDetector + AgentCaptiveProbeRuntime + AgentCaptiveEventSink must enable compatibility forwarding"
    );
    assert_eq!(
        live_detector.get_current_status(),
        CaptivePortalStatus::DnsIntercepted,
        "production LiveCaptiveDetector status must be DnsIntercepted"
    );

    let dhcp_calls_after = host.dhcp_dns_servers_calls.load(Ordering::SeqCst);
    assert!(
        dhcp_calls_after >= dhcp_calls_before + 3,
        "production detector must call host.dhcp_dns_servers() freshly on each confirmation probe plus forwarding activation (before={dhcp_calls_before}, after={dhcp_calls_after})"
    );
    let udp_after = udp_dns.received_count();
    assert!(
        udp_after >= udp_before + 2,
        "loopback UDP DNS responder must receive real confirmation DNS queries (before={udp_before}, after={udp_after})"
    );

    let active_forward_servers = crate::state::get_state().and_then(|st| {
        st.forward
            .load()
            .as_ref()
            .as_ref()
            .map(|fwd| fwd.servers.clone())
    });
    assert_eq!(
        active_forward_servers,
        Some(vec!["127.0.0.1".to_owned()]),
        "live resolver must install scoped forwarding with the fresh DHCP server"
    );

    assert!(
        !engine.network_ready_gate().is_ready(),
        "network_ready gate must remain closed on CompatibilityRequired"
    );

    assert!(engine.stop_all_services(true, false, None, false));
}
