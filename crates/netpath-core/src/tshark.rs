//! Optional on-demand external TShark CLI packet decoder (never links GPL `libwireshark`).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::model::CoreError;
use crate::pcap_io::{compute_file_sha256_and_len, strip_windows_verbatim_prefix};

/// Default Windows installation path for Wireshark's `tshark.exe`.
pub const DEFAULT_WINDOWS_TSHARK_PATH: &str = r"C:\Program Files\Wireshark\tshark.exe";
const DEFAULT_WINDOWS_X86_TSHARK_PATH: &str = r"C:\Program Files (x86)\Wireshark\tshark.exe";
const TSHARK_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Locates `tshark.exe` (checking an optional user override first, then standard install paths and `PATH`).
pub fn detect_tshark_path(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(custom) = override_path.filter(|p| !p.as_os_str().is_empty()) {
        return custom.is_file().then(|| custom.to_path_buf());
    }

    for candidate in [DEFAULT_WINDOWS_TSHARK_PATH, DEFAULT_WINDOWS_X86_TSHARK_PATH] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }

    let path_var = std::env::var_os("PATH")?;
    let exe_name = if cfg!(windows) { "tshark.exe" } else { "tshark" };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Decodes a single 1-based frame from `pcap_path` via `tshark.exe -T json` with a 5-second timeout,
/// verifying file existence and optional `expected_sha256` / `expected_len` first.
pub fn inspect_packet_with_tshark(
    pcap_path: &Path,
    packet_index: u32,
    expected_sha256: Option<&str>,
    expected_len: Option<u64>,
) -> Result<serde_json::Value, CoreError> {
    inspect_packet_with_tshark_with_override(
        pcap_path,
        packet_index,
        expected_sha256,
        expected_len,
        None,
    )
}

/// Same as [`inspect_packet_with_tshark`], with an optional explicit `tshark.exe` override path.
pub fn inspect_packet_with_tshark_with_override(
    pcap_path: &Path,
    packet_index: u32,
    expected_sha256: Option<&str>,
    expected_len: Option<u64>,
    tshark_override: Option<&Path>,
) -> Result<serde_json::Value, CoreError> {
    if packet_index == 0 {
        return Err(CoreError::InvalidConfig(
            "packet_index must be >= 1 for TShark frame.number lookup".to_string(),
        ));
    }

    let normalized_pcap_path = strip_windows_verbatim_prefix(pcap_path.to_path_buf());
    verify_source_file(&normalized_pcap_path, expected_sha256, expected_len)?;

    let tshark_path = detect_tshark_path(tshark_override).ok_or_else(|| {
        CoreError::ExternalToolUnavailable(
            "TShark executable not found (checked Wireshark install directory and PATH)"
                .to_string(),
        )
    })?;

    let mut cmd = Command::new(&tshark_path);
    cmd.arg("-r")
        .arg(&normalized_pcap_path)
        .arg("-Y")
        .arg(format!("frame.number == {packet_index}"))
        .arg("-T")
        .arg("json")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = run_command_with_timeout(cmd, TSHARK_TIMEOUT, packet_index)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(CoreError::Parse(format!(
            "tshark failed ({}): {}",
            output.status,
            if stderr.is_empty() {
                "no stderr output"
            } else {
                &stderr
            }
        )));
    }

    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        CoreError::Parse(format!(
            "Failed to parse TShark JSON output for frame #{packet_index}: {e}"
        ))
    })?;

    let packet = match parsed {
        serde_json::Value::Array(mut arr) => {
            if arr.is_empty() {
                return Err(CoreError::Parse(format!(
                    "TShark returned no decoded frame for frame.number == {packet_index}"
                )));
            }
            arr.swap_remove(0)
        }
        other => other,
    };

    Ok(serde_json::json!({
        "source": "tshark_cli",
        "frame_number": packet_index,
        "tshark_path": tshark_path.to_string_lossy(),
        "packet": packet,
    }))
}

fn verify_source_file(
    pcap_path: &Path,
    expected_sha256: Option<&str>,
    expected_len: Option<u64>,
) -> Result<(), CoreError> {
    let meta = std::fs::metadata(pcap_path)
        .map_err(|_| CoreError::SourceMissingOrModified(pcap_path.display().to_string()))?;
    if !meta.is_file() {
        return Err(CoreError::SourceMissingOrModified(
            pcap_path.display().to_string(),
        ));
    }

    if let Some(exp_len) = expected_len {
        let actual_len = meta.len();
        if actual_len != exp_len {
            return Err(CoreError::SourceMissingOrModified(format!(
                "{} (expected {exp_len} bytes, found {actual_len} bytes)",
                pcap_path.display()
            )));
        }
    }

    if let Some(exp_sha) = expected_sha256 {
        let (actual_sha256, actual_len) = compute_file_sha256_and_len(pcap_path)
            .map_err(|_| CoreError::SourceMissingOrModified(pcap_path.display().to_string()))?;

        if let Some(exp_len) = expected_len {
            if actual_len != exp_len {
                return Err(CoreError::SourceMissingOrModified(format!(
                    "{} (expected {exp_len} bytes, found {actual_len} bytes)",
                    pcap_path.display()
                )));
            }
        }
        if !actual_sha256.eq_ignore_ascii_case(exp_sha) {
            return Err(CoreError::SourceMissingOrModified(format!(
                "{} (SHA-256 mismatch)",
                pcap_path.display()
            )));
        }
    }

    Ok(())
}

fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    packet_index: u32,
) -> Result<Output, CoreError> {
    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::ExternalToolUnavailable(format!("Failed spawning tshark: {e}")))?;

    // Drain stdout and stderr concurrently so large JSON payloads never block the child on full OS pipe buffers.
    let stdout_reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Avoid blocking on reader joins if a grandchild process inherited pipe handles.
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(CoreError::ExternalToolTimeout(format!(
                        "tshark timed out after {timeout:?} decoding frame #{packet_index}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(stdout_reader);
                drop(stderr_reader);
                return Err(CoreError::ExternalToolUnavailable(format!(
                    "Failed waiting for tshark: {err}"
                )));
            }
        }
    };

    let stdout = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_pcapng() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("pcap")
            .join("sample_web_tls_retransmit.pcapng")
    }

    #[test]
    fn tshark_cli_decodes_fixture_frame_and_rejects_modified_file() {
        let path = fixture_pcapng();
        assert!(path.exists(), "fixture missing at {}", path.display());

        let (sha256, file_len) = compute_file_sha256_and_len(&path).expect("hash fixture");

        let decoded = inspect_packet_with_tshark(&path, 1, Some(&sha256), Some(file_len))
            .expect("tshark should decode frame 1 of fixture");

        assert_eq!(decoded["source"], "tshark_cli");
        assert_eq!(decoded["frame_number"], 1);
        assert!(
            decoded["packet"]["_source"]["layers"].is_object(),
            "expected _source.layers object in tshark JSON: {decoded}"
        );
        assert!(
            decoded["packet"]["_source"]["layers"]["dns"].is_object(),
            "frame 1 in fixture should decode DNS layer"
        );

        let wrong_sha = "0".repeat(64);
        let err = inspect_packet_with_tshark(&path, 1, Some(&wrong_sha), Some(file_len))
            .expect_err("wrong sha256 must fail");
        assert!(
            matches!(err, CoreError::SourceMissingOrModified(_)),
            "expected SourceMissingOrModified, got {err:?}"
        );

        let len_err = inspect_packet_with_tshark(&path, 1, Some(&sha256), Some(file_len + 1))
            .expect_err("wrong length must fail");
        assert!(matches!(len_err, CoreError::SourceMissingOrModified(_)));

        let missing_err = inspect_packet_with_tshark(
            &path.with_file_name("does_not_exist_12345.pcapng"),
            1,
            None,
            None,
        )
        .expect_err("missing file must fail");
        assert!(matches!(missing_err, CoreError::SourceMissingOrModified(_)));
    }

    #[test]
    fn tshark_timeout_kills_slow_process_and_reports_unavailable_override() {
        let path = fixture_pcapng();
        let bad_override = Path::new(r"C:\nonexistent_dir_12345\tshark.exe");
        let err = inspect_packet_with_tshark_with_override(
            &path,
            1,
            None,
            None,
            Some(bad_override),
        )
        .expect_err("missing override must return ExternalToolUnavailable");
        assert!(matches!(err, CoreError::ExternalToolUnavailable(_)));

        let mut slow_cmd = if cfg!(windows) {
            let mut c = Command::new("powershell");
            c.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"]);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                c.creation_flags(CREATE_NO_WINDOW);
            }
            c
        } else {
            let mut c = Command::new("sleep");
            c.arg("5");
            c
        };
        slow_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let timeout_err = run_command_with_timeout(slow_cmd, Duration::from_millis(120), 1)
            .expect_err("slow child must hit timeout and be killed");
        match timeout_err {
            CoreError::ExternalToolTimeout(msg) => {
                assert!(
                    msg.contains("120ms"),
                    "expected sub-second timeout message to include 120ms, got: {msg}"
                );
            }
            other => panic!("expected ExternalToolTimeout, got {other:?}"),
        }
    }

    #[test]
    fn tshark_accepts_windows_verbatim_canonical_path() {
        let path = fixture_pcapng();
        let (sha256, file_len) = compute_file_sha256_and_len(&path).expect("hash fixture");
        let canonical = std::fs::canonicalize(&path).expect("canonicalize fixture");
        #[cfg(windows)]
        assert!(
            canonical.to_string_lossy().starts_with(r"\\?\"),
            "expected canonicalize on Windows to produce \\\\?\\ prefix: {}",
            canonical.display()
        );

        let decoded = inspect_packet_with_tshark(&canonical, 1, Some(&sha256), Some(file_len))
            .expect("tshark wrapper must strip verbatim prefix before invoking tshark.exe");
        assert_eq!(decoded["source"], "tshark_cli");
        assert_eq!(decoded["frame_number"], 1);
        assert!(decoded["packet"]["_source"]["layers"]["dns"].is_object());
    }
}
