//! Strict metadata-first privacy enforcement for disk PCAPNG truncation and HTTP path redaction.

use crate::model::PrivacyMode;

/// Truncates raw packet bytes at `l4_end_offset` when enforcing `PrivacyMode::MetadataFirst`,
/// or returns the full captured frame in `PrivacyMode::FullPayload`.
pub fn sanitize_frame_for_disk(raw: &[u8], l4_end_offset: usize, mode: PrivacyMode) -> Vec<u8> {
    match mode {
        PrivacyMode::MetadataFirst => {
            let end = l4_end_offset.min(raw.len());
            raw[..end].to_vec()
        }
        PrivacyMode::FullPayload => raw.to_vec(),
    }
}

/// Redacts HTTP request target paths/queries to `None` in `PrivacyMode::MetadataFirst`,
/// preserving the path only when `PrivacyMode::FullPayload` is active.
pub fn sanitize_http_path(path: Option<String>, mode: PrivacyMode) -> Option<String> {
    match mode {
        PrivacyMode::MetadataFirst => None,
        PrivacyMode::FullPayload => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::dissect_frame;
    use crate::model::LinkType;
    use etherparse::PacketBuilder;

    #[test]
    fn metadata_first_truncates_disk_bytes_to_l4_and_redacts_http_path() {
        let http_payload = b"GET /secret?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let builder = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4([10, 0, 0, 2], [93, 184, 216, 34], 64)
        .tcp(50123, 80, 1000, 65535)
        .psh()
        .ack(2000);
        let mut raw = Vec::with_capacity(builder.size(http_payload.len()));
        builder.write(&mut raw, http_payload).unwrap();

        let frame = dissect_frame(LinkType::Ethernet, &raw, &[], &[]);
        assert_eq!(frame.l4_end_offset, 54);
        let ram_path = frame.http.as_ref().and_then(|h| h.path.clone());
        assert_eq!(ram_path.as_deref(), Some("/secret?token=abc"));

        let disk_meta =
            sanitize_frame_for_disk(&raw, frame.l4_end_offset, PrivacyMode::MetadataFirst);
        assert_eq!(disk_meta.len(), 54);
        assert_eq!(disk_meta.as_slice(), &raw[..54]);
        assert!(!String::from_utf8_lossy(&disk_meta).contains("secret"));
        assert_eq!(
            sanitize_http_path(ram_path.clone(), PrivacyMode::MetadataFirst),
            None
        );

        let disk_full =
            sanitize_frame_for_disk(&raw, frame.l4_end_offset, PrivacyMode::FullPayload);
        assert_eq!(disk_full, raw);
        assert_eq!(
            sanitize_http_path(ram_path, PrivacyMode::FullPayload).as_deref(),
            Some("/secret?token=abc")
        );

        // Oversized l4_end_offset clamps safely to raw.len()
        let clamped = sanitize_frame_for_disk(&raw, raw.len() + 100, PrivacyMode::MetadataFirst);
        assert_eq!(clamped, raw);
    }
}
