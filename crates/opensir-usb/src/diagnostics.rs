use crate::conflicts::detect_conflicting_apps;
use crate::scanner::{dump_usb_and_hid_inventory, UsbError};
use crate::win_jl_dll::discover_installed_nexus_dll;
use chrono::Utc;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

#[derive(Serialize)]
struct SystemSummary {
    timestamp_utc: String,
    os: String,
    arch: String,
    nexus_dll: crate::win_jl_dll::NexusDllStatus,
}

/// Exports a sanitized diagnostics `.zip` archive. Redacts USB serial numbers by default.
pub fn export_diagnostics_zip(
    output_path: Option<&Path>,
    include_private: bool,
) -> Result<PathBuf, UsbError> {
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let target = match output_path {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(format!("opensir_diagnostics_{ts}.zip")),
    };

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
        }
    }

    let mut inventory = dump_usb_and_hid_inventory(true)?;
    if !include_private {
        for u in &mut inventory.usb_devices {
            if u.serial.is_some() {
                u.serial = Some("<REDACTED>".into());
            }
        }
        for h in &mut inventory.hid_devices {
            if h.serial.is_some() {
                h.serial = Some("<REDACTED>".into());
            }
        }
    }

    let conflicts = detect_conflicting_apps();
    let system = SystemSummary {
        timestamp_utc: Utc::now().to_rfc3339(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        nexus_dll: discover_installed_nexus_dll(),
    };

    let file = std::fs::File::create(&target)
        .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let add_json = |zip: &mut ZipWriter<_>, name: &str, body: String| -> Result<(), UsbError> {
        zip.start_file(name, opts)
            .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
        zip.write_all(body.as_bytes())
            .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
        Ok(())
    };

    add_json(
        &mut zip,
        "system.json",
        serde_json::to_string_pretty(&system).map_err(|e| UsbError::OperationFailed(e.to_string()))?,
    )?;
    add_json(
        &mut zip,
        "usb_inventory.json",
        serde_json::to_string_pretty(&inventory).map_err(|e| UsbError::OperationFailed(e.to_string()))?,
    )?;
    add_json(
        &mut zip,
        "conflicts.json",
        serde_json::to_string_pretty(&conflicts).map_err(|e| UsbError::OperationFailed(e.to_string()))?,
    )?;

    zip.finish()
        .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_sanitized_diagnostics_zip() {
        let tmp = std::env::temp_dir().join("opensir_test_diag.zip");
        let _ = std::fs::remove_file(&tmp);
        let out = export_diagnostics_zip(Some(&tmp), false).expect("diagnostics zip should succeed");
        assert!(out.exists());
        assert!(std::fs::metadata(&out).unwrap().len() > 50);
        let _ = std::fs::remove_file(&out);
    }
}
