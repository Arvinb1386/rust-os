//! Non-blocking pure-Rust TLS 1.3 / 1.2 client using `rustls` (unbuffered sans-I/O),
//! `rustls-rustcrypto`, `webpki-roots`, and the CMOS RTC clock.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;

use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::{ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, RootCertStore};

use crate::rtc;

const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
/// Buffered ciphertext waiting for the next step(). Large enough to absorb a
/// full TCP burst for multi-hundred-KiB HTML pages (Google, news sites) without overflow.
const MAX_INCOMING_TLS: usize = 1024 * 1024;

#[derive(Debug)]
struct RtcTimeProvider;

impl TimeProvider for RtcTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            rtc::unix_timestamp(),
        )))
    }
}

struct ConfigCell {
    locked: AtomicBool,
    cfg: core::cell::UnsafeCell<Option<Arc<ClientConfig>>>,
}

unsafe impl Sync for ConfigCell {}

static CLIENT_CONFIG: ConfigCell = ConfigCell {
    locked: AtomicBool::new(false),
    cfg: core::cell::UnsafeCell::new(None),
};

fn build_client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[cfg(feature = "sandbox-test-ca")]
    {
        let ca = rustls::pki_types::CertificateDer::from(
            include_bytes!("../sandbox_test_ca.der").as_slice(),
        );
        let _ = roots.add(ca);
    }

    let provider = Arc::new(rustls_rustcrypto::provider());
    let time_provider = Arc::new(RtcTimeProvider);
    let config = ClientConfig::builder_with_details(provider, time_provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

fn client_config() -> Arc<ClientConfig> {
    while CLIENT_CONFIG
        .locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let cfg = unsafe {
        let slot = &mut *CLIENT_CONFIG.cfg.get();
        if slot.is_none() {
            *slot = Some(build_client_config());
        }
        slot.as_ref().unwrap().clone()
    };
    CLIENT_CONFIG.locked.store(false, Ordering::Release);
    cfg
}

pub enum TlsStep {
    Pending(&'static str),
    Done,
}

pub struct TlsSession {
    conn: UnbufferedClientConnection,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    plaintext_out: Vec<u8>,
    request: Vec<u8>,
    request_sent: bool,
    handshake_done: bool,
    peer_closed: bool,
    closed: bool,
    close_queued: bool,
    overflowed: bool,
    stage: &'static str,
}

impl TlsSession {
    pub fn new(host: &str, request: Vec<u8>) -> Result<Self, String> {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("Invalid TLS host: {}", host))?;
        let conn = UnbufferedClientConnection::new(client_config(), server_name)
            .map_err(|e| format!("TLS init error: {:?}", e))?;
        Ok(Self {
            conn,
            incoming: Vec::with_capacity(16 * 1024),
            outgoing: Vec::with_capacity(4 * 1024),
            plaintext_out: Vec::with_capacity(8 * 1024),
            request,
            request_sent: false,
            handshake_done: false,
            peer_closed: false,
            closed: false,
            close_queued: false,
            overflowed: false,
            stage: "TLS handshake...",
        })
    }

    pub fn feed_tcp(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // Never silently drop TLS bytes: exceeding the buffer makes the session
        // unrecoverable, so record an error that `step` reports to the caller.
        if self.incoming.len() + data.len() > MAX_INCOMING_TLS {
            self.overflowed = true;
            return;
        }
        self.incoming.extend_from_slice(data);
    }

    pub fn take_outgoing(&mut self) -> Vec<u8> {
        if self.outgoing.is_empty() {
            Vec::new()
        } else {
            core::mem::take(&mut self.outgoing)
        }
    }

    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext_out
    }

    pub fn is_done(&self) -> bool {
        self.peer_closed || self.closed
    }

    pub fn step(&mut self) -> Result<TlsStep, String> {
        if self.is_done() {
            return Ok(TlsStep::Done);
        }
        if self.overflowed {
            return Err(String::from("TLS: receive buffer overflow (network data too fast)"));
        }

        // Bounded state advances per GUI frame so rendering stays silky smooth.
        for _ in 0..16 {
            let UnbufferedStatus { discard, state } =
                self.conn.process_tls_records(&mut self.incoming);

            let mut need_more = false;
            let mut finished = false;
            let mut err_msg: Option<String> = None;

            match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let mut buf = vec![0u8; 4096];
                    match enc.encode(&mut buf) {
                        Ok(n) => self.outgoing.extend_from_slice(&buf[..n]),
                        Err(EncodeError::InsufficientSize(req)) => {
                            let mut big = vec![0u8; req.required_size.max(4096)];
                            match enc.encode(&mut big) {
                                Ok(n) => self.outgoing.extend_from_slice(&big[..n]),
                                Err(e) => err_msg = Some(format!("TLS encode error: {:?}", e)),
                            }
                        }
                        Err(e) => err_msg = Some(format!("TLS encode error: {:?}", e)),
                    }
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    self.stage = if self.handshake_done {
                        "Receiving HTTPS..."
                    } else {
                        "TLS handshake..."
                    };
                    need_more = true;
                }
                Ok(ConnectionState::BlockedHandshake) => {
                    self.stage = "TLS handshake...";
                    need_more = true;
                }
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    self.handshake_done = true;
                    if !self.request_sent {
                        let req_len = self.request.len();
                        let mut buf = vec![0u8; req_len + 256];
                        match wt.encrypt(&self.request, &mut buf) {
                            Ok(n) => {
                                self.outgoing.extend_from_slice(&buf[..n]);
                                self.request_sent = true;
                                self.stage = "Waiting for HTTPS...";
                            }
                            Err(EncryptError::InsufficientSize(req)) => {
                                let mut big = vec![0u8; req.required_size.max(req_len + 512)];
                                match wt.encrypt(&self.request, &mut big) {
                                    Ok(n) => {
                                        self.outgoing.extend_from_slice(&big[..n]);
                                        self.request_sent = true;
                                        self.stage = "Waiting for HTTPS...";
                                    }
                                    Err(e) => {
                                        err_msg = Some(format!("TLS encrypt error: {:?}", e));
                                    }
                                }
                            }
                            Err(e) => err_msg = Some(format!("TLS encrypt error: {:?}", e)),
                        }
                    } else if self.peer_closed && !self.close_queued {
                        let mut buf = [0u8; 128];
                        if let Ok(n) = wt.queue_close_notify(&mut buf) {
                            self.outgoing.extend_from_slice(&buf[..n]);
                        }
                        self.close_queued = true;
                    } else {
                        need_more = true;
                    }
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    self.handshake_done = true;
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(app) => {
                                if self.plaintext_out.len() + app.payload.len() > MAX_PLAINTEXT {
                                    err_msg = Some(String::from("HTTPS response exceeds 16 MiB"));
                                    break;
                                }
                                self.plaintext_out.extend_from_slice(app.payload);
                            }
                            Err(e) => {
                                err_msg = Some(short_tls_error(&e));
                                break;
                            }
                        }
                    }
                    self.stage = "Receiving HTTPS...";
                }
                Ok(ConnectionState::ReadEarlyData(_)) => {
                    need_more = true;
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                    finished = true;
                }
                Ok(ConnectionState::Closed) => {
                    self.closed = true;
                    finished = true;
                }
                Ok(_) => {
                    need_more = true;
                }
                Err(e) => {
                    err_msg = Some(short_tls_error(&e));
                }
            }

            if discard > 0 {
                let d = discard.min(self.incoming.len());
                self.incoming.drain(..d);
            }

            if let Some(msg) = err_msg {
                return Err(msg);
            }
            if finished {
                return Ok(TlsStep::Done);
            }
            if need_more {
                break;
            }
        }

        Ok(TlsStep::Pending(self.stage))
    }
}

/// A bidirectional non-blocking TLS client stream (no fixed request) used by the
/// userland WinHTTP shim: the caller pumps TCP bytes in with `feed`, drains
/// `take_outgoing` ciphertext back to the socket, queues application bytes with
/// `queue_plaintext`, and collects decrypted bytes with `take_plaintext`.
pub struct TlsChannel {
    conn: UnbufferedClientConnection,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    plaintext: Vec<u8>,
    to_send: Vec<u8>,
    handshake_done: bool,
    peer_closed: bool,
    closed: bool,
    close_queued: bool,
    overflowed: bool,
}

impl TlsChannel {
    pub fn new(host: &str) -> Result<Self, String> {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("Invalid TLS host: {}", host))?;
        let conn = UnbufferedClientConnection::new(client_config(), server_name)
            .map_err(|e| format!("TLS init error: {:?}", e))?;
        Ok(Self {
            conn,
            incoming: Vec::with_capacity(16 * 1024),
            outgoing: Vec::with_capacity(4 * 1024),
            plaintext: Vec::with_capacity(8 * 1024),
            to_send: Vec::new(),
            handshake_done: false,
            peer_closed: false,
            closed: false,
            close_queued: false,
            overflowed: false,
        })
    }

    pub fn feed(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.incoming.len() + data.len() > MAX_INCOMING_TLS {
            self.overflowed = true;
            return;
        }
        self.incoming.extend_from_slice(data);
    }

    pub fn take_outgoing(&mut self) -> Vec<u8> {
        if self.outgoing.is_empty() {
            Vec::new()
        } else {
            core::mem::take(&mut self.outgoing)
        }
    }

    pub fn queue_plaintext(&mut self, data: &[u8]) {
        self.to_send.extend_from_slice(data);
    }

    pub fn take_plaintext(&mut self) -> Vec<u8> {
        if self.plaintext.is_empty() {
            Vec::new()
        } else {
            core::mem::take(&mut self.plaintext)
        }
    }

    pub fn has_plaintext(&self) -> bool {
        !self.plaintext.is_empty()
    }

    pub fn handshake_done(&self) -> bool {
        self.handshake_done
    }

    pub fn is_closed(&self) -> bool {
        self.peer_closed || self.closed
    }

    /// True once the control bytes produced by `queue_plaintext` have all been
    /// handed to the record layer (the encrypted records are in `outgoing`).
    pub fn pending_plaintext(&self) -> bool {
        !self.to_send.is_empty()
    }

    /// Advances the TLS state machine. Encrypted bytes accumulate in `outgoing`
    /// and decrypted bytes in `plaintext`; call `take_outgoing`/`take_plaintext`.
    pub fn step(&mut self) -> Result<TlsStep, String> {
        if self.overflowed {
            return Err(String::from("TLS: receive buffer overflow (network data too fast)"));
        }
        if self.plaintext.len() > MAX_PLAINTEXT {
            return Err(String::from("TLS response exceeds 16 MiB"));
        }
        for _ in 0..16 {
            let UnbufferedStatus { discard, state } =
                self.conn.process_tls_records(&mut self.incoming);
            let mut need_more = false;
            let mut finished = false;
            let mut err_msg: Option<String> = None;
            match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let mut buf = vec![0u8; 4096];
                    match enc.encode(&mut buf) {
                        Ok(n) => self.outgoing.extend_from_slice(&buf[..n]),
                        Err(EncodeError::InsufficientSize(req)) => {
                            let mut big = vec![0u8; req.required_size.max(4096)];
                            match enc.encode(&mut big) {
                                Ok(n) => self.outgoing.extend_from_slice(&big[..n]),
                                Err(e) => err_msg = Some(format!("TLS encode error: {:?}", e)),
                            }
                        }
                        Err(e) => err_msg = Some(format!("TLS encode error: {:?}", e)),
                    }
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                }
                Ok(ConnectionState::BlockedHandshake) => {
                    need_more = true;
                }
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    self.handshake_done = true;
                    if !self.to_send.is_empty() {
                        let chunk_len = self.to_send.len().min(16384);
                        let chunk: Vec<u8> = self.to_send[..chunk_len].to_vec();
                        let mut buf = vec![0u8; chunk_len + 256];
                        match wt.encrypt(&chunk, &mut buf) {
                            Ok(n) => {
                                self.outgoing.extend_from_slice(&buf[..n]);
                                self.to_send.drain(..chunk_len);
                            }
                            Err(EncryptError::InsufficientSize(req)) => {
                                let mut big = vec![0u8; req.required_size.max(chunk_len + 512)];
                                match wt.encrypt(&chunk, &mut big) {
                                    Ok(n) => {
                                        self.outgoing.extend_from_slice(&big[..n]);
                                        self.to_send.drain(..chunk_len);
                                    }
                                    Err(e) => err_msg = Some(format!("TLS encrypt error: {:?}", e)),
                                }
                            }
                            Err(e) => err_msg = Some(format!("TLS encrypt error: {:?}", e)),
                        }
                    } else if self.peer_closed && !self.close_queued {
                        let mut buf = [0u8; 128];
                        if let Ok(n) = wt.queue_close_notify(&mut buf) {
                            self.outgoing.extend_from_slice(&buf[..n]);
                        }
                        self.close_queued = true;
                        need_more = true;
                    } else {
                        need_more = true;
                    }
                }
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    self.handshake_done = true;
                    let mut got = false;
                    while let Some(rec) = rt.next_record() {
                        match rec {
                            Ok(app) => {
                                if self.plaintext.len() + app.payload.len() > MAX_PLAINTEXT {
                                    err_msg = Some(String::from("HTTPS response exceeds 16 MiB"));
                                    break;
                                }
                                self.plaintext.extend_from_slice(app.payload);
                                got = true;
                            }
                            Err(e) => {
                                err_msg = Some(short_tls_error(&e));
                                break;
                            }
                        }
                    }
                    if !got {
                        need_more = true;
                    }
                }
                Ok(ConnectionState::ReadEarlyData(_)) => {
                    need_more = true;
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                    finished = true;
                }
                Ok(ConnectionState::Closed) => {
                    self.closed = true;
                    finished = true;
                }
                Ok(_) => {
                    need_more = true;
                }
                Err(e) => {
                    err_msg = Some(short_tls_error(&e));
                }
            }

            if discard > 0 {
                let d = discard.min(self.incoming.len());
                self.incoming.drain(..d);
            }
            if let Some(msg) = err_msg {
                return Err(msg);
            }
            if finished {
                return Ok(TlsStep::Done);
            }
            if need_more {
                break;
            }
        }
        Ok(TlsStep::Pending("tls"))
    }
}

fn short_tls_error(err: &rustls::Error) -> String {
    let s = format!("{}", err);
    // Truncate on a character boundary so multi-byte UTF-8 text can never panic.
    if s.chars().count() > 48 {
        let cut: String = s.chars().take(45).collect();
        format!("TLS: {}...", cut)
    } else {
        format!("TLS: {}", s)
    }
}
