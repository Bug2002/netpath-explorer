//! Local CMDB / asset inventory importer supporting UTF-8 BOM CSV and JSON manifests.

use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use uuid::Uuid;

use crate::model::{normalize_mac_address, CoreError, DeviceType, InventoryAsset};

#[derive(Debug, Deserialize)]
struct RawJsonAsset {
    #[serde(alias = "id")]
    asset_id: Option<String>,
    #[serde(alias = "name")]
    hostname: Option<String>,
    #[serde(alias = "ip")]
    ip_address: Option<String>,
    #[serde(alias = "mac")]
    mac_address: Option<String>,
    #[serde(alias = "type", alias = "role")]
    device_type: Option<String>,
    #[serde(alias = "manufacturer")]
    vendor: Option<String>,
    model: Option<String>,
    #[serde(alias = "serial")]
    serial_number: Option<String>,
    #[serde(alias = "location")]
    site: Option<String>,
    rack: Option<String>,
    owner: Option<String>,
    notes: Option<String>,
}

/// Parses a local JSON or CSV asset inventory file into normalized [`InventoryAsset`] rows.
pub fn parse_inventory_file(path: &Path) -> Result<Vec<InventoryAsset>, CoreError> {
    let raw_bytes = std::fs::read(path).map_err(|e| {
        CoreError::InvalidConfig(format!(
            "Failed to read inventory file '{}': {e}",
            path.display()
        ))
    })?;
    let text = String::from_utf8(raw_bytes).map_err(|e| {
        CoreError::InvalidConfig(format!(
            "Inventory file '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    let clean_text = text.trim_start_matches('\u{feff}').trim();
    if clean_text.is_empty() {
        return Err(CoreError::InvalidConfig(
            "Inventory file is empty".to_string(),
        ));
    }

    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || clean_text.starts_with('[')
        || clean_text.starts_with('{');

    let now = now_ns();
    let assets = if is_json {
        parse_json_inventory(clean_text, now)?
    } else {
        parse_csv_inventory(clean_text, now)?
    };

    if assets.is_empty() {
        return Err(CoreError::InvalidConfig(
            "Inventory file contained zero valid asset rows".to_string(),
        ));
    }
    Ok(assets)
}

fn parse_json_inventory(clean_text: &str, now: i64) -> Result<Vec<InventoryAsset>, CoreError> {
    let raw_items: Vec<RawJsonAsset> = if clean_text.starts_with('{') {
        #[derive(Deserialize)]
        struct Wrapper {
            assets: Vec<RawJsonAsset>,
        }
        serde_json::from_str::<Wrapper>(clean_text)
            .map(|w| w.assets)
            .map_err(|e| CoreError::InvalidConfig(format!("Invalid JSON inventory wrapper: {e}")))?
    } else {
        serde_json::from_str(clean_text)
            .map_err(|e| CoreError::InvalidConfig(format!("Invalid JSON asset list: {e}")))?
    };

    let mut out = Vec::with_capacity(raw_items.len());
    for (idx, item) in raw_items.into_iter().enumerate() {
        out.push(build_normalized_asset(item, idx + 1, now)?);
    }
    Ok(out)
}

fn parse_csv_inventory(clean_text: &str, now: i64) -> Result<Vec<InventoryAsset>, CoreError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(clean_text.as_bytes());

    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| CoreError::InvalidConfig(format!("Invalid CSV headers: {e}")))?
        .iter()
        .map(|h| {
            h.trim()
                .trim_start_matches('\u{feff}')
                .to_ascii_lowercase()
                .replace([' ', '-'], "_")
        })
        .collect();

    let mut out = Vec::new();
    for (idx, rec_res) in reader.records().enumerate() {
        let record = rec_res.map_err(|e| {
            CoreError::InvalidConfig(format!("Malformed CSV row {}: {e}", idx + 1))
        })?;
        if record.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let get_col = |keys: &[&str]| -> Option<String> {
            headers.iter().enumerate().find_map(|(col_idx, h)| {
                if keys.iter().any(|k| k == h) {
                    record
                        .get(col_idx)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                } else {
                    None
                }
            })
        };

        let raw = RawJsonAsset {
            asset_id: get_col(&["asset_id", "id"]),
            hostname: get_col(&["hostname", "name", "device_name"]),
            ip_address: get_col(&["ip_address", "ip", "mgmt_ip"]),
            mac_address: get_col(&["mac_address", "mac"]),
            device_type: get_col(&["device_type", "type", "role"]),
            vendor: get_col(&["vendor", "manufacturer"]),
            model: get_col(&["model"]),
            serial_number: get_col(&["serial_number", "serial"]),
            site: get_col(&["site", "location"]),
            rack: get_col(&["rack"]),
            owner: get_col(&["owner"]),
            notes: get_col(&["notes", "note"]),
        };
        out.push(build_normalized_asset(raw, idx + 1, now)?);
    }

    Ok(out)
}

fn build_normalized_asset(
    raw: RawJsonAsset,
    row_num: usize,
    now: i64,
) -> Result<InventoryAsset, CoreError> {
    let hostname = non_empty(raw.hostname);
    let ip_address = match non_empty(raw.ip_address) {
        Some(ip_raw) => {
            let parsed: IpAddr = ip_raw.parse().map_err(|_| {
                CoreError::InvalidConfig(format!(
                    "Inventory row {row_num} has invalid IP address '{ip_raw}'"
                ))
            })?;
            Some(parsed.to_string())
        }
        None => None,
    };
    let mac_address = match non_empty(raw.mac_address) {
        Some(mac_raw) => Some(normalize_mac_address(&mac_raw).ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "Inventory row {row_num} has invalid MAC address '{mac_raw}'"
            ))
        })?),
        None => None,
    };
    if hostname.is_none() && ip_address.is_none() && mac_address.is_none() {
        return Err(CoreError::InvalidConfig(format!(
            "Inventory row {row_num} must specify at least one of hostname, ip, or mac"
        )));
    }

    let device_type = non_empty(raw.device_type).map(|s| parse_asset_device_type(&s));

    Ok(InventoryAsset {
        asset_id: non_empty(raw.asset_id).unwrap_or_else(|| Uuid::new_v4().to_string()),
        hostname,
        ip_address,
        mac_address,
        device_type,
        vendor: non_empty(raw.vendor),
        model: non_empty(raw.model),
        serial_number: non_empty(raw.serial_number),
        site: non_empty(raw.site),
        rack: non_empty(raw.rack),
        owner: non_empty(raw.owner),
        notes: non_empty(raw.notes),
        imported_at_ns: now,
    })
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_asset_device_type(raw: &str) -> DeviceType {
    match raw.trim().to_ascii_lowercase().replace([' ', '-'], "_").as_str() {
        "switch" | "l2_switch" | "core_switch" => DeviceType::Switch,
        "access_point" | "ap" | "wap" | "wlan" => DeviceType::AccessPoint,
        "firewall" | "fw" => DeviceType::Firewall,
        "router" => DeviceType::Router,
        "gateway" | "gw" => DeviceType::Gateway,
        "local_host" | "workstation" | "host" => DeviceType::LocalHost,
        "server" | "cloud_server" | "vm" => DeviceType::CloudServer,
        "lan_neighbor" => DeviceType::LanNeighbor,
        _ => DeviceType::Unknown,
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DeviceType;
    use uuid::Uuid;

    #[test]
    fn parses_utf8_bom_csv_and_json_inventories_and_normalizes_macs() {
        let dir = std::env::temp_dir().join(format!("netpath_inv_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let csv_path = dir.join("assets.csv");
        let csv_bytes = [
            &[0xefu8, 0xbb, 0xbf][..],
            b"hostname,ip,mac,type,vendor,model,serial,site,rack,owner,notes\n\
              core-sw-01,10.0.0.2,aabb.ccdd.eeff,Switch,Cisco,C9300,SN100,\"HQ, Floor 2\",R4,NetOps,\"Primary core\"\n\
              branch-ap-02,10.0.0.15,00-15-5D-01-02-03,access_point,Ubiquiti,U6-Pro,SN200,Branch-1,,,\n",
        ]
        .concat();
        std::fs::write(&csv_path, csv_bytes).unwrap();

        let csv_assets = parse_inventory_file(&csv_path).expect("BOM CSV should parse cleanly");
        assert_eq!(csv_assets.len(), 2);
        assert_eq!(csv_assets[0].hostname.as_deref(), Some("core-sw-01"));
        assert_eq!(
            csv_assets[0].mac_address.as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(csv_assets[0].device_type, Some(DeviceType::Switch));
        assert_eq!(csv_assets[0].site.as_deref(), Some("HQ, Floor 2"));
        assert_eq!(
            csv_assets[1].mac_address.as_deref(),
            Some("00:15:5d:01:02:03")
        );
        assert_eq!(csv_assets[1].device_type, Some(DeviceType::AccessPoint));

        let json_path = dir.join("assets.json");
        std::fs::write(
            &json_path,
            r#"[
              {
                "hostname": "edge-fw-01",
                "ip": "192.168.1.1",
                "mac": "11:22:33:44:55:66",
                "device_type": "firewall",
                "vendor": "Netgate",
                "model": "6100",
                "serial_number": "FW-99",
                "site": "DC1"
              }
            ]"#,
        )
        .unwrap();

        let json_assets = parse_inventory_file(&json_path).expect("JSON inventory should parse");
        assert_eq!(json_assets.len(), 1);
        assert_eq!(json_assets[0].device_type, Some(DeviceType::Firewall));
        assert_eq!(json_assets[0].serial_number.as_deref(), Some("FW-99"));

        let empty_path = dir.join("empty.csv");
        std::fs::write(&empty_path, "hostname,ip,mac\n").unwrap();
        let err = parse_inventory_file(&empty_path).expect_err("empty CSV must reject cleanly");
        assert!(matches!(err, CoreError::InvalidConfig(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
