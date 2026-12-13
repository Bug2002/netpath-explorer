//! Authenticated Windows Named Pipe IPC protocol and length-prefixed JSON framing
//! between the unprivileged desktop host and elevated `netpath-capture` worker.
//!
//! ## Handshake & Streaming Protocol
//! 1. Client connects to the host Named Pipe (`\\.\pipe\netpath-capture-<pid>-<nonce>`)
//!    and sends [`PipeAuth`] containing the shared 32-byte secret token.
//! 2. Server validates the token in constant time via [`verify_handshake_token`].
//!    On mismatch, the server emits [`PipeEvent::Error`] (`fatal: true`) and returns
//!    [`CoreError::AuthFailed`]. On success, the server sends [`PipeHandshake`] carrying
//!    the echoed token, selected adapters, `in_ram_snaplen`, and `enable_sysmon`.
//! 3. Client verifies the echoed token, opens Npcap adapters and optional Sysmon subscription,
//!    and sends [`PipeEvent::Ready`].
//! 4. Client streams [`PipeEvent::RawFrame`], [`PipeEvent::AdapterStats`], [`PipeEvent::Sysmon`],
//!    and [`PipeEvent::Error`] until the server sends [`PipeControl::Stop`] or closes the pipe.

use std::io::{self, ErrorKind};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::correlator::SysmonConnectInfo;
use crate::model::{
    AdapterCaptureConfig, AdapterCaptureStats, AdapterInfo, CoreError, LinkType,
};

/// Maximum permitted length-prefixed IPC frame payload (16 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Initial authentication message sent by the capture worker client upon connecting to the pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeAuth {
    /// Shared secret token read by the capture worker from `--token-file` or `--token-env`.
    pub token: String,
}

/// Handshake payload sent by the pipe server after authenticating the worker client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeHandshake {
    /// Shared authentication token echoed for mutual verification.
    pub token: String,
    /// Selected adapters and per-adapter capture/BPF settings.
    pub adapters: Vec<AdapterCaptureConfig>,
    /// In-RAM capture snaplen so full TLS 1.3 PQ `ClientHello`s are dissected before disk sanitization.
    pub in_ram_snaplen: u32,
    /// Whether to subscribe to `Microsoft-Windows-Sysmon/Operational`.
    pub enable_sysmon: bool,
}

/// Control messages sent from the pipe server (desktop host) to the capture worker (client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PipeControl {
    /// Gracefully stop capture threads, flush final stats, and exit.
    Stop,
}

/// Supported Windows Sysmon event categories ingested for Stage 1 attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysmonEventKind {
    /// Sysmon Event ID 1 (`ProcessCreate`).
    ProcessCreate,
    /// Sysmon Event ID 3 (`NetworkConnect`).
    NetworkConnect,
    /// Sysmon Event ID 22 (`DnsQuery`).
    DnsQuery,
}

/// Typed Sysmon telemetry record parsed from `Microsoft-Windows-Sysmon/Operational` XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonEvent {
    /// Numeric Sysmon Event ID (`1`, `3`, or `22`).
    pub event_id: u16,
    /// Categorized Sysmon event kind.
    pub kind: SysmonEventKind,
    /// Event timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// Windows Process ID (`ProcessId`), if present.
    pub pid: Option<u32>,
    /// Parent Windows Process ID (`ParentProcessId`, Event ID 1), if present.
    pub parent_pid: Option<u32>,
    /// Executable image path (`Image`), if present.
    pub image: Option<String>,
    /// Parent executable image path (`ParentImage`, Event ID 1), if present.
    pub parent_image: Option<String>,
    /// Windows account name (`User`), if present.
    pub user: Option<String>,
    /// Transport protocol (`Protocol`, Event ID 3), normalized uppercase if present.
    pub protocol: Option<String>,
    /// Source IP address (`SourceIp`, Event ID 3), if present.
    pub src_ip: Option<String>,
    /// Source port (`SourcePort`, Event ID 3), if present.
    pub src_port: Option<u16>,
    /// Destination IP address (`DestinationIp`, Event ID 3), if present.
    pub dst_ip: Option<String>,
    /// Destination port (`DestinationPort`, Event ID 3), if present.
    pub dst_port: Option<u16>,
    /// Queried domain name (`QueryName`, Event ID 22), if present.
    pub query_name: Option<String>,
    /// DNS query Win32 status code (`QueryStatus`, Event ID 22), if present.
    pub query_status: Option<u32>,
    /// Parsed DNS query result entries (`QueryResults`, Event ID 22).
    pub query_results: Vec<String>,
}

impl SysmonEvent {
    /// Converts a Sysmon Event ID 3 (`NetworkConnect`) record into a [`SysmonConnectInfo`]
    /// suitable for [`crate::correlator::FlowCorrelator::ingest_sysmon_connect`].
    pub fn to_connect_info(&self) -> Option<SysmonConnectInfo> {
        if self.kind != SysmonEventKind::NetworkConnect {
            return None;
        }
        Some(SysmonConnectInfo {
            pid: self.pid?,
            image: self.image.clone(),
            timestamp_ns: self.timestamp_ns,
            protocol: self.protocol.clone()?,
            src_ip: self.src_ip.clone()?,
            src_port: self.src_port?,
            dst_ip: self.dst_ip.clone()?,
            dst_port: self.dst_port?,
        })
    }
}

/// Telemetry and lifecycle events streamed from the capture worker to the desktop host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PipeEvent {
    /// Emitted once after handshake verification and Npcap/Sysmon initialization complete.
    Ready {
        /// Honest Sysmon status (e.g., `"Active"`, `"Disabled"`, or `"Unavailable — requires Administrator"`).
        sysmon_status: String,
        /// Metadata for all adapters opened for live capture.
        started_adapters: Vec<AdapterInfo>,
    },
    /// Raw packet frame captured in RAM from a single Npcap adapter.
    RawFrame {
        /// Capture timestamp in nanoseconds since Unix epoch.
        timestamp_ns: i64,
        /// Npcap adapter device identifier.
        adapter_id: String,
        /// Human-friendly adapter label preserved on flows and packets.
        adapter_name: String,
        /// Mapped link-layer encapsulation type.
        link_type: LinkType,
        /// Original wire frame length reported by Npcap.
        orig_len: u32,
        /// Captured frame bytes (up to `in_ram_snaplen`).
        raw_bytes: Vec<u8>,
    },
    /// Periodic (500 ms) or final per-adapter capture/drop counter snapshot.
    AdapterStats {
        /// Per-adapter Npcap packet/drop statistics.
        stats: Vec<AdapterCaptureStats>,
        /// Cumulative Sysmon events dropped due to bounded IPC queue backpressure.
        #[serde(default)]
        sysmon_dropped: u64,
    },
    /// Real-time Windows Sysmon Event ID 1, 3, or 22 telemetry event.
    Sysmon(SysmonEvent),
    /// Explicit non-fatal or fatal error diagnostic (including bounded channel backpressure drops).
    Error {
        /// Human-readable error message.
        message: String,
        /// `true` if the capture worker cannot proceed and is terminating.
        fatal: bool,
    },
}

/// Overwrites a secret `String`'s UTF-8 buffer with zeros using volatile writes before clearing.
pub fn zeroize_string(secret: &mut String) {
    // SAFETY: Writing ASCII `0x00` bytes across the string's initialized length preserves valid UTF-8.
    unsafe {
        let bytes = secret.as_bytes_mut();
        for b in bytes {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    secret.clear();
}

/// Performs constant-time comparison of an expected non-empty handshake token and a received token.
pub fn verify_handshake_token(expected: &str, received: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let exp = expected.as_bytes();
    let rec = received.as_bytes();
    let mut diff: u8 = if exp.len() == rec.len() { 0 } else { 1 };
    for (idx, &exp_byte) in exp.iter().enumerate() {
        let rec_byte = if idx < rec.len() { rec[idx] } else { 0 };
        diff |= exp_byte ^ rec_byte;
    }
    std::hint::black_box(diff) == 0
}

/// Serializes `msg` as JSON and writes a single contiguous `u32` LE length-prefixed frame (max 16 MiB).
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), CoreError>
where
    W: AsyncWrite + Unpin,
    T: Serialize + ?Sized,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::InvalidConfig(format!(
            "IPC frame size {} bytes exceeds maximum {} bytes",
            payload.len(),
            MAX_IPC_FRAME_BYTES
        )));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a `u32` little-endian length-prefixed JSON frame (max 16 MiB), returning `Ok(None)` on clean EOF.
///
/// # Cancel safety
///
/// This function is **not cancel-safe**. It awaits partial reads across both the 4-byte length
/// header and the payload body; cancelling its future mid-frame (for example inside `tokio::select!`)
/// discards already-consumed bytes and corrupts subsequent framing on the stream. Always drive
/// `read_frame` from a dedicated reader task and forward decoded messages over an async channel.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, CoreError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < len_buf.len() {
        let read = reader.read(&mut len_buf[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(CoreError::Io(io::Error::new(
                ErrorKind::UnexpectedEof,
                "Truncated IPC frame length header",
            )));
        }
        filled += read;
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(CoreError::Parse("Empty IPC frame payload".to_string()));
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::Parse(format!(
            "IPC frame length {len} bytes exceeds maximum {MAX_IPC_FRAME_BYTES} bytes"
        )));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let decoded = serde_json::from_slice(&payload)?;
    Ok(Some(decoded))
}

/// Server-side Named Pipe handshake: reads [`PipeAuth`], verifies token in constant time,
/// and either rejects with [`PipeEvent::Error`] + [`CoreError::AuthFailed`] or sends [`PipeHandshake`].
pub async fn server_perform_handshake<S>(
    pipe: &mut S,
    expected_token: &str,
    adapters: Vec<AdapterCaptureConfig>,
    in_ram_snaplen: u32,
    enable_sysmon: bool,
) -> Result<(), CoreError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(mut auth) = read_frame::<_, PipeAuth>(pipe).await? else {
        return Err(CoreError::AuthFailed(
            "Capture worker disconnected before authenticating".to_string(),
        ));
    };

    let matched = verify_handshake_token(expected_token, &auth.token);
    zeroize_string(&mut auth.token);
    if !matched {
        let _ = write_frame(
            pipe,
            &PipeEvent::Error {
                message: "IPC authentication failed: invalid handshake token".to_string(),
                fatal: true,
            },
        )
        .await;
        return Err(CoreError::AuthFailed(
            "Invalid capture pipe authentication token".to_string(),
        ));
    }

    let mut handshake = PipeHandshake {
        token: expected_token.to_string(),
        adapters,
        in_ram_snaplen,
        enable_sysmon,
    };
    let res = write_frame(pipe, &handshake).await;
    zeroize_string(&mut handshake.token);
    res
}

/// Client-side Named Pipe handshake: sends [`PipeAuth`], reads server [`PipeHandshake`] (or rejection error),
/// verifies the echoed token, and clears the in-memory token from the returned [`PipeHandshake`].
pub async fn client_perform_handshake<S>(
    pipe: &mut S,
    token: &str,
) -> Result<PipeHandshake, CoreError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if token.trim().is_empty() {
        return Err(CoreError::AuthFailed(
            "Empty capture pipe authentication token".to_string(),
        ));
    }

    let mut auth = PipeAuth {
        token: token.to_string(),
    };
    let send_res = write_frame(pipe, &auth).await;
    zeroize_string(&mut auth.token);
    send_res?;

    let Some(raw_val) = read_frame::<_, serde_json::Value>(pipe).await? else {
        return Err(CoreError::AuthFailed(
            "Host closed capture pipe during handshake".to_string(),
        ));
    };

    if raw_val.get("type").and_then(|v| v.as_str()) == Some("error") {
        let err_event: PipeEvent = serde_json::from_value(raw_val)?;
        return match err_event {
            PipeEvent::Error { message, .. } => Err(CoreError::AuthFailed(message)),
            other => Err(CoreError::Parse(format!(
                "Unexpected frame during handshake: {other:?}"
            ))),
        };
    }

    let mut handshake: PipeHandshake = serde_json::from_value(raw_val)?;
    let matched = verify_handshake_token(token, &handshake.token);
    zeroize_string(&mut handshake.token);
    if !matched {
        let _ = write_frame(
            pipe,
            &PipeEvent::Error {
                message: "IPC mutual authentication failed: host token mismatch".to_string(),
                fatal: true,
            },
        )
        .await;
        return Err(CoreError::AuthFailed(
            "Host failed mutual handshake token verification".to_string(),
        ));
    }

    Ok(handshake)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_handshake_token_checks_empty_length_and_contents() {
        assert!(!verify_handshake_token("", ""));
        assert!(!verify_handshake_token("abc", ""));
        assert!(!verify_handshake_token("abc", "ab"));
        assert!(!verify_handshake_token("abc", "abcd"));
        assert!(!verify_handshake_token("abc", "abd"));
        assert!(verify_handshake_token("deadbeef1234", "deadbeef1234"));
    }

    #[tokio::test]
    async fn frame_codec_enforces_16_mib_bound_and_handles_clean_eof() {
        let mut empty_stream = io::Cursor::new(Vec::<u8>::new());
        let eof: Option<PipeControl> = read_frame(&mut empty_stream).await.expect("clean EOF");
        assert_eq!(eof, None);

        let mut truncated_header = io::Cursor::new(vec![0x01u8, 0x00u8]);
        assert!(matches!(
            read_frame::<_, PipeControl>(&mut truncated_header).await,
            Err(CoreError::Io(_))
        ));

        let mut zero_len_header = io::Cursor::new(vec![0u8, 0, 0, 0]);
        assert!(matches!(
            read_frame::<_, PipeControl>(&mut zero_len_header).await,
            Err(CoreError::Parse(_))
        ));

        let mut mid_body_eof = vec![10u8, 0, 0, 0];
        mid_body_eof.extend_from_slice(b"abc");
        let mut mid_body_cursor = io::Cursor::new(mid_body_eof);
        assert!(matches!(
            read_frame::<_, PipeControl>(&mut mid_body_cursor).await,
            Err(CoreError::Io(ref e)) if e.kind() == ErrorKind::UnexpectedEof
        ));

        let oversized_len = ((MAX_IPC_FRAME_BYTES as u32) + 1).to_le_bytes().to_vec();
        let mut oversized_cursor = io::Cursor::new(oversized_len);
        assert!(matches!(
            read_frame::<_, PipeControl>(&mut oversized_cursor).await,
            Err(CoreError::Parse(_))
        ));

        let mut secret = "super-secret-32-byte-token-value".to_string();
        zeroize_string(&mut secret);
        assert!(secret.is_empty());

        let legacy_stats_event: PipeEvent = serde_json::from_str(
            r#"{"type":"adapter_stats","stats":[]}"#,
        )
        .expect("AdapterStats without sysmon_dropped must default to 0");
        assert!(matches!(
            legacy_stats_event,
            PipeEvent::AdapterStats { stats, sysmon_dropped: 0 } if stats.is_empty()
        ));

        let mut out = Vec::new();
        let huge_frame = PipeEvent::RawFrame {
            timestamp_ns: 1,
            adapter_id: "id".to_string(),
            adapter_name: "name".to_string(),
            link_type: LinkType::Ethernet,
            orig_len: 1,
            raw_bytes: vec![0u8; MAX_IPC_FRAME_BYTES + 1],
        };
        assert!(matches!(
            write_frame(&mut out, &huge_frame).await,
            Err(CoreError::InvalidConfig(_))
        ));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn pipe_handshake_rejects_wrong_token_and_accepts_valid_token() {
        use tokio::net::windows::named_pipe::{ClientOptions, PipeMode, ServerOptions};
        use uuid::Uuid;

        let expected_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sample_adapters = vec![AdapterCaptureConfig {
            id: r"\Device\NPF_Loopback".to_string(),
            name: "Loopback".to_string(),
            link_type: LinkType::Null,
            bpf_filter: Some("tcp port 443".to_string()),
            promiscuous: false,
        }];

        // 1. Wrong token must be rejected cleanly by server and surface AuthFailed on both sides.
        let bad_pipe_name = format!(
            r"\\.\pipe\netpath-ipc-test-bad-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        );
        let mut bad_server = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .pipe_mode(PipeMode::Byte)
            .create(&bad_pipe_name)
            .expect("create bad-token test pipe server");

        let bad_adapters = sample_adapters.clone();
        let bad_server_task = tokio::spawn(async move {
            bad_server.connect().await.expect("connect bad client");
            server_perform_handshake(&mut bad_server, expected_token, bad_adapters, 16_384, true)
                .await
        });

        let mut bad_client = ClientOptions::new()
            .open(&bad_pipe_name)
            .expect("open bad-token client pipe");
        let bad_client_res = client_perform_handshake(&mut bad_client, "wrong-token").await;
        assert!(
            matches!(bad_client_res, Err(CoreError::AuthFailed(_))),
            "expected AuthFailed on client for wrong token, got {bad_client_res:?}"
        );

        let bad_server_res = bad_server_task.await.expect("bad server task join");
        assert!(
            matches!(bad_server_res, Err(CoreError::AuthFailed(_))),
            "expected AuthFailed on server for wrong token, got {bad_server_res:?}"
        );

        // 2. Valid token must exchange PipeHandshake -> PipeEvent::Ready -> PipeControl::Stop.
        let good_pipe_name = format!(
            r"\\.\pipe\netpath-ipc-test-ok-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        );
        let mut good_server = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .pipe_mode(PipeMode::Byte)
            .create(&good_pipe_name)
            .expect("create valid-token test pipe server");

        let server_adapters = sample_adapters.clone();
        let good_server_task = tokio::spawn(async move {
            good_server.connect().await.expect("connect valid client");
            server_perform_handshake(
                &mut good_server,
                expected_token,
                server_adapters,
                16_384,
                true,
            )
            .await
            .expect("server handshake succeeds");

            let ready: Option<PipeEvent> = read_frame(&mut good_server)
                .await
                .expect("read Ready frame");
            match ready {
                Some(PipeEvent::Ready {
                    sysmon_status,
                    started_adapters,
                }) => {
                    assert_eq!(sysmon_status, "Unavailable — requires Administrator");
                    assert_eq!(started_adapters.len(), 1);
                    assert_eq!(started_adapters[0].id, r"\Device\NPF_Loopback");
                }
                other => panic!("expected PipeEvent::Ready, got {other:?}"),
            }

            write_frame(&mut good_server, &PipeControl::Stop)
                .await
                .expect("write Stop control");
        });

        let mut good_client = ClientOptions::new()
            .open(&good_pipe_name)
            .expect("open valid-token client pipe");
        let handshake = client_perform_handshake(&mut good_client, expected_token)
            .await
            .expect("client handshake succeeds");
        assert!(handshake.token.is_empty(), "handshake token must be zeroized after verification");
        assert_eq!(handshake.adapters, sample_adapters);
        assert_eq!(handshake.in_ram_snaplen, 16_384);
        assert!(handshake.enable_sysmon);

        let ready_msg = PipeEvent::Ready {
            sysmon_status: "Unavailable — requires Administrator".to_string(),
            started_adapters: vec![AdapterInfo {
                id: r"\Device\NPF_Loopback".to_string(),
                name: "Loopback".to_string(),
                description: Some("Npcap Loopback Adapter".to_string()),
                link_type: LinkType::Null,
                raw_link_type: 0,
                supported: true,
                is_loopback: true,
                is_up: true,
                mac_address: None,
                ip_addresses: vec!["127.0.0.1".to_string()],
            }],
        };
        write_frame(&mut good_client, &ready_msg)
            .await
            .expect("client sends Ready");

        let ctrl: Option<PipeControl> = read_frame(&mut good_client)
            .await
            .expect("client reads Stop");
        assert_eq!(ctrl, Some(PipeControl::Stop));

        good_server_task.await.expect("valid server task join");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn concurrent_duplex_pipe_with_dedicated_reader_task_receives_stop_cleanly() {
        use tokio::net::windows::named_pipe::{ClientOptions, PipeMode, ServerOptions};
        use uuid::Uuid;

        let pipe_name = format!(
            r"\\.\pipe\netpath-ipc-duplex-test-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        );
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .pipe_mode(PipeMode::Byte)
            .create(&pipe_name)
            .expect("create duplex test pipe");

        let server_task = tokio::spawn(async move {
            server.connect().await.expect("connect");
            let (mut s_read, mut s_write) = tokio::io::split(server);
            let mut frames_seen = 0u32;
            while let Some(ev) = read_frame::<_, PipeEvent>(&mut s_read)
                .await
                .expect("read PipeEvent")
            {
                if matches!(ev, PipeEvent::RawFrame { .. }) {
                    frames_seen += 1;
                    if frames_seen == 5 {
                        write_frame(&mut s_write, &PipeControl::Stop)
                            .await
                            .expect("send Stop concurrently");
                    }
                }
            }
            frames_seen
        });

        let client = ClientOptions::new().open(&pipe_name).expect("open client");
        let (mut c_read, mut c_write) = tokio::io::split(client);
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel(4);
        let reader = tokio::spawn(async move {
            while let Ok(Some(ctrl)) = read_frame::<_, PipeControl>(&mut c_read).await {
                let _ = ctrl_tx.send(ctrl).await;
            }
        });

        let mut seq = 0u32;
        loop {
            let frame = PipeEvent::RawFrame {
                timestamp_ns: i64::from(seq),
                adapter_id: "npf-1".to_string(),
                adapter_name: "Loopback".to_string(),
                link_type: LinkType::Null,
                orig_len: 64,
                raw_bytes: vec![0xAAu8; 64],
            };
            seq += 1;
            tokio::select! {
                biased;
                Some(ctrl) = ctrl_rx.recv() => {
                    assert_eq!(ctrl, PipeControl::Stop);
                    break;
                }
                res = write_frame(&mut c_write, &frame) => {
                    res.expect("write frame");
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        drop(c_write);
        reader.abort();
        let _ = reader.await;
        let frames_seen = tokio::time::timeout(std::time::Duration::from_secs(3), server_task)
            .await
            .expect("server task should observe EOF promptly")
            .expect("join server");
        assert!(frames_seen >= 5);
    }
}
