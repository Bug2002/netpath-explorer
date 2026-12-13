//! Elevated multi-adapter Npcap and Sysmon capture worker binary (`netpath-capture`).
//!
//! Supported CLI modes:
//! - `--list-adapters` — enumerates local Npcap interfaces as JSON to stdout (unprivileged-safe).
//! - `--pipe <pipe_name> (--token-file <path> | --token-env <var>)` — connects to the host's
//!   Named Pipe (`\\.\pipe\...`), authenticates via the 32-byte token, streams `RawFrame`,
//!   500 ms `AdapterStats`, and optional Sysmon events until `PipeControl::Stop` or pipe disconnect.

mod npcap_worker;
mod sysmon;

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use netpath_core::{
    client_perform_handshake, read_frame, write_frame, zeroize_string, CoreError, PipeControl,
    PipeEvent, SysmonEvent,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";
const FRAME_CHANNEL_CAPACITY: usize = 4096;
const CONTROL_CHANNEL_CAPACITY: usize = 256;
const SYSMON_CHANNEL_CAPACITY: usize = 1024;
const STATS_EMIT_INTERVAL: Duration = Duration::from_millis(500);
const FINAL_FLUSH_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    ListAdapters,
    RunWorker {
        pipe_name: String,
        token_source: TokenSource,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenSource {
    File(PathBuf),
    EnvVar(String),
}

fn parse_cli_args<I>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut list_adapters = false;
    let mut pipe_name: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut token_env: Option<String> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--list-adapters" => list_adapters = true,
            "--pipe" => {
                if pipe_name.is_some() {
                    return Err("Duplicate --pipe argument".to_string());
                }
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --pipe".to_string())?;
                pipe_name = Some(val);
            }
            "--token-file" => {
                if token_file.is_some() {
                    return Err("Duplicate --token-file argument".to_string());
                }
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --token-file".to_string())?;
                token_file = Some(PathBuf::from(val));
            }
            "--token-env" => {
                if token_env.is_some() {
                    return Err("Duplicate --token-env argument".to_string());
                }
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --token-env".to_string())?;
                token_env = Some(val);
            }
            "--help" | "-h" => {
                return Err(usage_string());
            }
            other => {
                return Err(format!("Unknown argument: {other}\n{}", usage_string()));
            }
        }
    }

    if list_adapters {
        if pipe_name.is_some() || token_file.is_some() || token_env.is_some() {
            return Err(
                "--list-adapters cannot be combined with --pipe, --token-file, or --token-env"
                    .to_string(),
            );
        }
        return Ok(CliCommand::ListAdapters);
    }

    let pipe_name = pipe_name.ok_or_else(|| format!("--pipe is required\n{}", usage_string()))?;
    if !pipe_name.starts_with(WINDOWS_PIPE_PREFIX) || pipe_name.len() <= WINDOWS_PIPE_PREFIX.len() {
        return Err(format!(
            "Invalid --pipe '{pipe_name}': pipe name must start with '{WINDOWS_PIPE_PREFIX}' followed by a non-empty name"
        ));
    }

    let token_source = match (token_file, token_env) {
        (Some(path), None) => TokenSource::File(path),
        (None, Some(var)) => TokenSource::EnvVar(var),
        (Some(_), Some(_)) => {
            return Err("Specify either --token-file or --token-env, not both".to_string())
        }
        (None, None) => {
            return Err(format!(
                "One of --token-file or --token-env is required\n{}",
                usage_string()
            ))
        }
    };

    Ok(CliCommand::RunWorker {
        pipe_name,
        token_source,
    })
}

fn usage_string() -> String {
    "Usage:\n  netpath-capture --list-adapters\n  netpath-capture --pipe <\\\\.\\pipe\\name> (--token-file <path> | --token-env <var>)"
        .to_string()
}

struct TokenFileCleanup<'a> {
    path: Option<&'a Path>,
}

impl<'a> TokenFileCleanup<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path: Some(path) }
    }

    fn consume(mut self) -> Result<(), CoreError> {
        if let Some(p) = self.path.take() {
            wipe_and_delete_token_file(p)?;
        }
        Ok(())
    }
}

impl Drop for TokenFileCleanup<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = wipe_and_delete_token_file(p);
        }
    }
}

fn load_and_consume_token(source: &TokenSource) -> Result<String, CoreError> {
    match source {
        TokenSource::File(path) => {
            let cleanup = TokenFileCleanup::new(path);
            let mut raw = fs::read_to_string(path)?;
            cleanup.consume()?;
            let token = raw.trim().to_string();
            zeroize_string(&mut raw);
            if token.is_empty() {
                return Err(CoreError::AuthFailed(
                    "One-time handshake token file was empty".to_string(),
                ));
            }
            Ok(token)
        }
        TokenSource::EnvVar(var) => {
            let mut raw = std::env::var(var).map_err(|_| {
                CoreError::AuthFailed(format!(
                    "Handshake token environment variable '{var}' is not set"
                ))
            })?;
            let token = raw.trim().to_string();
            zeroize_string(&mut raw);
            if token.is_empty() {
                return Err(CoreError::AuthFailed(format!(
                    "Handshake token environment variable '{var}' was empty"
                )));
            }
            Ok(token)
        }
    }
}

fn wipe_and_delete_token_file(path: &Path) -> Result<(), CoreError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(CoreError::Io(err)),
    };

    let len = meta.len() as usize;
    if len > 0 {
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; len.min(4096)];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = file.flush();
        }
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "Failed to delete one-time handshake token file '{}': {err}",
                path.display()
            ),
        ))),
    }
}

#[cfg(windows)]
async fn connect_named_pipe(
    pipe_name: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, CoreError> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    let mut last_err = None;
    for _ in 0..120 {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(ERROR_PIPE_BUSY) | Some(ERROR_FILE_NOT_FOUND)
                ) =>
            {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }

    Err(CoreError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("Timed out connecting to named pipe '{pipe_name}'"),
        )
    })))
}

#[cfg(not(windows))]
async fn run_pipe_worker(_pipe_name: &str, mut token: String) -> Result<(), CoreError> {
    zeroize_string(&mut token);
    Err(CoreError::Platform(
        "Windows Named Pipe capture worker is only supported on Windows".to_string(),
    ))
}

#[cfg(windows)]
async fn run_pipe_worker(pipe_name: &str, mut token: String) -> Result<(), CoreError> {
    match connect_named_pipe(pipe_name).await {
        Ok(pipe) => run_worker_on_stream(pipe, token).await,
        Err(err) => {
            zeroize_string(&mut token);
            Err(err)
        }
    }
}

#[derive(Debug)]
enum ReaderSignal {
    Stop,
    Disconnected,
}

enum WriteStepOutcome {
    Sent,
    StopRequested,
    OversizedFrame(String),
    PipeClosed,
}

async fn write_event_or_stop<W>(
    pipe_write: &mut W,
    event: &PipeEvent,
    stop_rx: &mut mpsc::Receiver<ReaderSignal>,
) -> WriteStepOutcome
where
    W: AsyncWrite + Unpin,
{
    tokio::select! {
        biased;
        _ = stop_rx.recv() => WriteStepOutcome::StopRequested,
        res = write_frame(pipe_write, event) => match res {
            Ok(()) => WriteStepOutcome::Sent,
            Err(CoreError::InvalidConfig(msg)) => WriteStepOutcome::OversizedFrame(msg),
            Err(_) => WriteStepOutcome::PipeClosed,
        }
    }
}

async fn run_worker_on_stream<S>(mut pipe: S, mut token: String) -> Result<(), CoreError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake_res = client_perform_handshake(&mut pipe, &token).await;
    zeroize_string(&mut token);
    let mut handshake = handshake_res?;
    zeroize_string(&mut handshake.token);

    let (frame_tx, mut frame_rx) = mpsc::channel::<PipeEvent>(FRAME_CHANNEL_CAPACITY);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<PipeEvent>(CONTROL_CHANNEL_CAPACITY);
    let (sysmon_tx, mut sysmon_rx) = mpsc::channel::<SysmonEvent>(SYSMON_CHANNEL_CAPACITY);
    let sysmon_dropped = Arc::new(AtomicU64::new(0));

    let worker = match npcap_worker::start_capture_workers(
        &handshake.adapters,
        handshake.in_ram_snaplen,
        frame_tx,
        ctrl_tx.clone(),
    ) {
        Ok(w) => w,
        Err(err) => {
            let _ = write_frame(
                &mut pipe,
                &PipeEvent::Error {
                    message: err.to_string(),
                    fatal: true,
                },
            )
            .await;
            return Err(err);
        }
    };

    let sysmon_sub = if handshake.enable_sysmon {
        Some(sysmon::start_sysmon_subscription(
            sysmon_tx,
            ctrl_tx,
            Arc::clone(&sysmon_dropped),
        ))
    } else {
        None
    };

    let sysmon_status = sysmon_sub
        .as_ref()
        .map_or_else(|| "Disabled".to_string(), |s| s.status().to_string());
    let started_adapters = worker.started_adapters().to_vec();

    write_frame(
        &mut pipe,
        &PipeEvent::Ready {
            sysmon_status,
            started_adapters,
        },
    )
    .await?;

    let (mut pipe_read, mut pipe_write) = tokio::io::split(pipe);
    let (stop_tx, mut stop_rx) = mpsc::channel::<ReaderSignal>(4);
    let reader_handle = tokio::spawn(async move {
        match read_frame::<_, PipeControl>(&mut pipe_read).await {
            Ok(Some(PipeControl::Stop)) => {
                let _ = stop_tx.send(ReaderSignal::Stop).await;
            }
            Ok(None) | Err(_) => {
                let _ = stop_tx.send(ReaderSignal::Disconnected).await;
            }
        }
    });

    let mut stats_interval = tokio::time::interval(STATS_EMIT_INTERVAL);
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume immediate first tick so first AdapterStats fires at 500 ms.
    stats_interval.tick().await;

    let mut last_reported_sysmon_drops = 0u64;
    let mut stop_requested = false;
    let mut pipe_write_broken = false;

    while !stop_requested {
        tokio::select! {
            biased;
            sig = stop_rx.recv() => {
                match sig {
                    Some(ReaderSignal::Stop) | Some(ReaderSignal::Disconnected) | None => {
                        stop_requested = true;
                    }
                }
            }
            Some(ctrl_ev) = ctrl_rx.recv() => {
                match write_event_or_stop(&mut pipe_write, &ctrl_ev, &mut stop_rx).await {
                    WriteStepOutcome::Sent | WriteStepOutcome::OversizedFrame(_) => {}
                    WriteStepOutcome::StopRequested => stop_requested = true,
                    WriteStepOutcome::PipeClosed => {
                        pipe_write_broken = true;
                        stop_requested = true;
                    }
                }
            }
            Some(sys_ev) = sysmon_rx.recv() => {
                match write_event_or_stop(&mut pipe_write, &PipeEvent::Sysmon(sys_ev), &mut stop_rx).await {
                    WriteStepOutcome::Sent => {}
                    WriteStepOutcome::OversizedFrame(msg) => {
                        let _ = write_event_or_stop(
                            &mut pipe_write,
                            &PipeEvent::Error {
                                message: format!("Dropped oversized Sysmon IPC event: {msg}"),
                                fatal: false,
                            },
                            &mut stop_rx,
                        ).await;
                    }
                    WriteStepOutcome::StopRequested => stop_requested = true,
                    WriteStepOutcome::PipeClosed => {
                        pipe_write_broken = true;
                        stop_requested = true;
                    }
                }
            }
            _ = stats_interval.tick() => {
                let (stats, drop_notices) = worker.snapshot_stats();
                for msg in drop_notices {
                    match write_event_or_stop(&mut pipe_write, &PipeEvent::Error { message: msg, fatal: false }, &mut stop_rx).await {
                        WriteStepOutcome::Sent | WriteStepOutcome::OversizedFrame(_) => {}
                        WriteStepOutcome::StopRequested => {
                            stop_requested = true;
                            break;
                        }
                        WriteStepOutcome::PipeClosed => {
                            pipe_write_broken = true;
                            stop_requested = true;
                            break;
                        }
                    }
                }
                let total_sys_drops = sysmon_dropped.load(Ordering::Relaxed);
                let sys_delta = total_sys_drops.saturating_sub(last_reported_sysmon_drops);
                if sys_delta > 0 && !stop_requested {
                    last_reported_sysmon_drops = total_sys_drops;
                    match write_event_or_stop(
                        &mut pipe_write,
                        &PipeEvent::Error {
                            message: format!(
                                "Sysmon bounded channel dropped {sys_delta} events (total: {total_sys_drops})"
                            ),
                            fatal: false,
                        },
                        &mut stop_rx,
                    ).await {
                        WriteStepOutcome::Sent | WriteStepOutcome::OversizedFrame(_) => {}
                        WriteStepOutcome::StopRequested => stop_requested = true,
                        WriteStepOutcome::PipeClosed => {
                            pipe_write_broken = true;
                            stop_requested = true;
                        }
                    }
                }
                if !stop_requested {
                    match write_event_or_stop(
                        &mut pipe_write,
                        &PipeEvent::AdapterStats {
                            stats,
                            sysmon_dropped: total_sys_drops,
                        },
                        &mut stop_rx,
                    ).await {
                        WriteStepOutcome::Sent | WriteStepOutcome::OversizedFrame(_) => {}
                        WriteStepOutcome::StopRequested => stop_requested = true,
                        WriteStepOutcome::PipeClosed => {
                            pipe_write_broken = true;
                            stop_requested = true;
                        }
                    }
                }
            }
            Some(frame_ev) = frame_rx.recv() => {
                match write_event_or_stop(&mut pipe_write, &frame_ev, &mut stop_rx).await {
                    WriteStepOutcome::Sent => {}
                    WriteStepOutcome::OversizedFrame(msg) => {
                        let _ = write_event_or_stop(
                            &mut pipe_write,
                            &PipeEvent::Error {
                                message: format!("Dropped oversized RawFrame (>16 MiB): {msg}"),
                                fatal: false,
                            },
                            &mut stop_rx,
                        ).await;
                    }
                    WriteStepOutcome::StopRequested => stop_requested = true,
                    WriteStepOutcome::PipeClosed => {
                        pipe_write_broken = true;
                        stop_requested = true;
                    }
                }
            }
        }
    }

    reader_handle.abort();
    let _ = reader_handle.await;

    // Stop Sysmon and Npcap threads cleanly before emitting final stats.
    drop(sysmon_sub);
    let (final_stats, final_notices) = worker.stop_and_join();
    let total_sys_drops = sysmon_dropped.load(Ordering::Relaxed);

    if !pipe_write_broken {
        let _ = tokio::time::timeout(FINAL_FLUSH_TIMEOUT, async {
            while let Ok(ctrl_ev) = ctrl_rx.try_recv() {
                if write_frame(&mut pipe_write, &ctrl_ev).await.is_err() {
                    return;
                }
            }
            for msg in final_notices {
                if write_frame(
                    &mut pipe_write,
                    &PipeEvent::Error {
                        message: msg,
                        fatal: false,
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
            }
            let _ = write_frame(
                &mut pipe_write,
                &PipeEvent::AdapterStats {
                    stats: final_stats,
                    sysmon_dropped: total_sys_drops,
                },
            )
            .await;
        })
        .await;
    }

    Ok(())
}

fn main() -> ExitCode {
    let cmd = match parse_cli_args(std::env::args()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::ListAdapters => match npcap_worker::list_npcap_adapters() {
            Ok(adapters) => match serde_json::to_string_pretty(&adapters) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Failed to serialize adapters JSON: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::RunWorker {
            pipe_name,
            token_source,
        } => {
            let token = match load_and_consume_token(&token_source) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };

            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("Failed to initialize Tokio runtime: {err}");
                    return ExitCode::FAILURE;
                }
            };

            match rt.block_on(run_pipe_worker(&pipe_name, token)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpath_core::{AdapterCaptureConfig, LinkType};
    use uuid::Uuid;

    #[test]
    fn parse_cli_args_handles_list_and_pipe_modes() {
        assert_eq!(
            parse_cli_args(vec![
                "netpath-capture".into(),
                "--list-adapters".into()
            ]),
            Ok(CliCommand::ListAdapters)
        );

        assert_eq!(
            parse_cli_args(vec![
                "netpath-capture".into(),
                "--pipe".into(),
                r"\\.\pipe\test".into(),
                "--token-file".into(),
                r"C:\temp\tok.txt".into(),
            ]),
            Ok(CliCommand::RunWorker {
                pipe_name: r"\\.\pipe\test".into(),
                token_source: TokenSource::File(PathBuf::from(r"C:\temp\tok.txt")),
            })
        );

        assert!(parse_cli_args(vec!["netpath-capture".into()]).is_err());
        assert!(parse_cli_args(vec![
            "netpath-capture".into(),
            "--pipe".into(),
            r"\\.\pipe\test".into(),
        ])
        .is_err());

        // Reject --pipe without \\.\pipe\ prefix or empty suffix
        assert!(parse_cli_args(vec![
            "netpath-capture".into(),
            "--pipe".into(),
            r"C:\not\a\pipe".into(),
            "--token-env".into(),
            "TOK".into(),
        ])
        .is_err());
        assert!(parse_cli_args(vec![
            "netpath-capture".into(),
            "--pipe".into(),
            r"\\.\pipe\".into(),
            "--token-env".into(),
            "TOK".into(),
        ])
        .is_err());

        // Reject conflicting --list-adapters + --pipe
        assert!(parse_cli_args(vec![
            "netpath-capture".into(),
            "--list-adapters".into(),
            "--pipe".into(),
            r"\\.\pipe\test".into(),
        ])
        .is_err());
    }

    #[test]
    fn load_and_consume_token_deletes_one_time_token_file() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("netpath-token-test-{}.txt", Uuid::new_v4()));
        fs::write(&path, "  secret-token-32bytes  \r\n").expect("write token file");
        let token = load_and_consume_token(&TokenSource::File(path.clone()))
            .expect("read one-time token file");
        assert_eq!(token, "secret-token-32bytes");
        assert!(!path.exists(), "one-time token file must be deleted");

        // Invalid UTF-8 token file must still be wiped & deleted on failure.
        let bad_utf8_path = dir.join(format!("netpath-badutf8-token-{}.txt", Uuid::new_v4()));
        fs::write(&bad_utf8_path, [0xff, 0xfe, 0xfd]).expect("write invalid utf8");
        assert!(load_and_consume_token(&TokenSource::File(bad_utf8_path.clone())).is_err());
        assert!(
            !bad_utf8_path.exists(),
            "invalid UTF-8 token file must still be deleted"
        );

        // Token file locked without FILE_SHARE_DELETE cannot be deleted and must surface an explicit error.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let locked_path = dir.join(format!("netpath-locked-token-{}.txt", Uuid::new_v4()));
            fs::write(&locked_path, "secret-locked-token").expect("write locked token");
            let lock_handle = OpenOptions::new()
                .read(true)
                .share_mode(1) // FILE_SHARE_READ only (omit FILE_SHARE_DELETE)
                .open(&locked_path)
                .expect("open shared-read lock handle");
            let locked_res = load_and_consume_token(&TokenSource::File(locked_path.clone()));
            drop(lock_handle);
            let _ = fs::remove_file(&locked_path);
            assert!(
                locked_res.is_err(),
                "locked token file that fails deletion must return explicit error, got {locked_res:?}"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn worker_stream_reports_fatal_error_when_adapters_empty() {
        use netpath_core::server_perform_handshake;
        use tokio::net::windows::named_pipe::{ClientOptions, PipeMode, ServerOptions};

        let expected_token = "feedfacecafebeef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pipe_name = format!(
            r"\\.\pipe\netpath-worker-empty-test-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        );
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .pipe_mode(PipeMode::Byte)
            .create(&pipe_name)
            .expect("create worker test pipe");

        let server_task = tokio::spawn(async move {
            server.connect().await.expect("connect client");
            server_perform_handshake(
                &mut server,
                expected_token,
                Vec::<AdapterCaptureConfig>::new(),
                16_384,
                false,
            )
            .await
            .expect("handshake ok");
            let ev: Option<PipeEvent> = read_frame(&mut server).await.expect("read error event");
            ev
        });

        let client = ClientOptions::new().open(&pipe_name).expect("open client");
        let res = run_worker_on_stream(client, expected_token.to_string()).await;
        assert!(matches!(res, Err(CoreError::InvalidConfig(_))));

        let ev = server_task.await.expect("join server");
        match ev {
            Some(PipeEvent::Error { fatal, message }) => {
                assert!(fatal);
                assert!(message.contains("adapter"));
            }
            other => panic!("expected fatal PipeEvent::Error, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn worker_stream_loopback_round_trip_emits_ready_stats_and_stops_cleanly() {
        use netpath_core::server_perform_handshake;
        use std::net::UdpSocket;
        use tokio::net::windows::named_pipe::{ClientOptions, PipeMode, ServerOptions};

        let adapters = npcap_worker::list_npcap_adapters().expect("list adapters");
        let Some(loopback) = adapters.into_iter().find(|a| a.is_loopback) else {
            return;
        };

        let recv_sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral loopback receiver");
        let recv_port = recv_sock.local_addr().expect("recv addr").port();

        let expected_token = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let pipe_name = format!(
            r"\\.\pipe\netpath-worker-loopback-test-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        );
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .pipe_mode(PipeMode::Byte)
            .create(&pipe_name)
            .expect("create loopback test pipe");

        let cfg = AdapterCaptureConfig {
            id: loopback.id.clone(),
            name: loopback.name.clone(),
            link_type: loopback.link_type,
            bpf_filter: Some(format!("udp port {recv_port}")),
            promiscuous: false,
        };

        let server_task = tokio::spawn(async move {
            server.connect().await.expect("connect client");
            server_perform_handshake(&mut server, expected_token, vec![cfg], 16_384, true)
                .await
                .expect("handshake ok");

            let first: PipeEvent = read_frame(&mut server)
                .await
                .expect("read first worker frame")
                .expect("non-empty first event");

            match first {
                PipeEvent::Ready {
                    sysmon_status,
                    started_adapters,
                } => {
                    assert_eq!(started_adapters.len(), 1);
                    assert_eq!(started_adapters[0].link_type, LinkType::Null);
                    assert!(
                        sysmon_status == "Active"
                            || sysmon_status == "Unavailable — requires Administrator"
                            || sysmon_status == "Unavailable — Sysmon channel not found"
                            || sysmon_status.starts_with("Unavailable"),
                        "unexpected sysmon_status: {sysmon_status}"
                    );
                }
                PipeEvent::Error { fatal: true, .. } => {
                    // Acceptable only when host Npcap driver is configured Admin-only.
                    return;
                }
                other => panic!("expected Ready or fatal access Error, got {other:?}"),
            }

            if let Ok(send_sock) = UdpSocket::bind("127.0.0.1:0") {
                for _ in 0..3 {
                    let _ = send_sock.send_to(b"netpath-loopback-probe", ("127.0.0.1", recv_port));
                }
            }

            let mut saw_stats = false;
            let mut saw_raw_frame = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(
                    Duration::from_millis(800),
                    read_frame::<_, PipeEvent>(&mut server),
                )
                .await
                {
                    Ok(Ok(Some(PipeEvent::RawFrame {
                        link_type,
                        raw_bytes,
                        ..
                    }))) => {
                        assert_eq!(link_type, LinkType::Null);
                        assert!(!raw_bytes.is_empty());
                        saw_raw_frame = true;
                        if saw_stats {
                            break;
                        }
                    }
                    Ok(Ok(Some(PipeEvent::AdapterStats {
                        stats,
                        sysmon_dropped,
                    }))) => {
                        assert_eq!(stats.len(), 1);
                        assert_eq!(sysmon_dropped, 0);
                        saw_stats = true;
                        break;
                    }
                    Ok(Ok(Some(_))) => continue,
                    _ => break,
                }
            }
            assert!(
                saw_stats,
                "expected periodic 500 ms AdapterStats event (saw_raw_frame={saw_raw_frame})"
            );

            write_frame(&mut server, &PipeControl::Stop)
                .await
                .expect("send PipeControl::Stop");

            let mut saw_final_stats = false;
            while let Ok(Some(ev)) = read_frame::<_, PipeEvent>(&mut server).await {
                if matches!(ev, PipeEvent::AdapterStats { .. }) {
                    saw_final_stats = true;
                }
            }
            assert!(saw_final_stats, "expected final AdapterStats before EOF");
            drop(recv_sock);
        });

        let client = ClientOptions::new().open(&pipe_name).expect("open client");
        let _ = run_worker_on_stream(client, expected_token.to_string()).await;
        server_task.await.expect("join loopback server task");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn worker_stream_stops_promptly_when_pipe_write_stalled_by_backpressure() {
        use netpath_core::server_perform_handshake;
        use std::net::UdpSocket;

        let adapters = npcap_worker::list_npcap_adapters().expect("list adapters");
        let Some(loopback) = adapters.into_iter().find(|a| a.is_loopback) else {
            return;
        };

        let recv_sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback sock");
        let recv_port = recv_sock.local_addr().expect("addr").port();
        let expected_token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

        // Tiny 64-byte duplex buffer guarantees worker write_frame stalls on first RawFrame/Stats
        // until the server sends PipeControl::Stop.
        let (mut server, client) = tokio::io::duplex(64);
        let cfg = AdapterCaptureConfig {
            id: loopback.id,
            name: loopback.name,
            link_type: loopback.link_type,
            bpf_filter: Some(format!("udp port {recv_port}")),
            promiscuous: false,
        };

        let worker_task = tokio::spawn(async move {
            run_worker_on_stream(client, expected_token.to_string()).await
        });

        server_perform_handshake(&mut server, expected_token, vec![cfg], 16_384, false)
            .await
            .expect("handshake ok");

        let first: PipeEvent = read_frame(&mut server)
            .await
            .expect("read first frame")
            .expect("non-empty frame");
        if matches!(first, PipeEvent::Error { fatal: true, .. }) {
            let _ = worker_task.await;
            return;
        }

        // Stop reading on server while flooding small UDP packets to saturate the 64-byte pipe buffer.
        if let Ok(send_sock) = UdpSocket::bind("127.0.0.1:0") {
            for _ in 0..8 {
                let _ = send_sock.send_to(b"stall-test-packet", ("127.0.0.1", recv_port));
            }
        }
        tokio::time::sleep(Duration::from_millis(600)).await;

        write_frame(&mut server, &PipeControl::Stop)
            .await
            .expect("write Stop despite stalled read side");

        let worker_res = tokio::time::timeout(Duration::from_secs(2), worker_task)
            .await
            .expect("worker must exit promptly without deadlocking behind stalled write")
            .expect("worker task join");
        assert!(worker_res.is_ok(), "unexpected worker result: {worker_res:?}");
        drop(recv_sock);
        drop(server);
    }
}
