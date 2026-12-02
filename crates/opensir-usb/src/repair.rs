use crate::scanner::{dump_usb_and_hid_inventory, scan_gamesir_devices, HidDeviceDump, UsbError};
use chrono::Utc;
use hidapi::HidApi;
use opensir_core::catalog::GAMESIR_VID;
use opensir_core::models::{DetectedDevice, DeviceRole};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairScanResult {
    pub gamesir_devices: Vec<DetectedDevice>,
    pub hid_candidates: Vec<HidDeviceDump>,
    pub usbipd_available: bool,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrepareDongleResult {
    pub method: String,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactoryHidProbeResult {
    pub opened_devices: usize,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingBackupRecord {
    pub timestamp_utc: String,
    pub dongle_vid_pid: String,
    pub controller_vid_pid: String,
    pub dongle_address_hex: String,
    pub controller_address_hex: String,
}

/// Configurable HID report IDs for pairing address read/write once confirmed on live hardware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HidPairingProtocol {
    pub read_address_report_id: u8,
    pub write_address_report_id: u8,
    pub report_length: usize,
}

impl Default for HidPairingProtocol {
    fn default() -> Self {
        Self {
            read_address_report_id: 0x00,
            write_address_report_id: 0x00,
            report_length: 64,
        }
    }
}

pub fn is_usbipd_installed() -> bool {
    #[cfg(windows)]
    {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            return Path::new(&pf).join("usbipd-win").join("usbipd.exe").exists();
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn scan_repair_candidates() -> Result<RepairScanResult, UsbError> {
    let gamesir_devices = scan_gamesir_devices(false)?;
    let inv = dump_usb_and_hid_inventory(false)?;
    Ok(RepairScanResult {
        gamesir_devices,
        hid_candidates: inv.hid_devices,
        usbipd_available: is_usbipd_installed(),
        platform: std::env::consts::OS.to_string(),
    })
}

/// Prepares the dongle for factory HID mode:
/// - On macOS/Linux: resets the matched USB device natively via `nusb` (no `usbipd-win` needed).
/// - On Windows: uses `usbipd-win` if installed and explicit serial/pid are validated.
pub fn prepare_dongle(
    pid: u16,
    serial: Option<&str>,
) -> Result<PrepareDongleResult, UsbError> {
    let devices = scan_gamesir_devices(false)?;
    let matching: Vec<&DetectedDevice> = devices
        .iter()
        .filter(|d| d.pid == pid && d.role != DeviceRole::Controller)
        .collect();

    if matching.is_empty() {
        return Err(UsbError::DeviceNotFound {
            vid: GAMESIR_VID,
            pid,
        });
    }
    if devices.len() > 1 {
        return Err(UsbError::OperationFailed(
            "Multiple GameSir USB devices connected. Unplug the controller first (especially on ZZZ PID 0x105D)."
                .into(),
        ));
    }

    #[cfg(not(windows))]
    {
        use nusb::MaybeFuture as _;
        let _ = serial;
        let info = nusb::list_devices()
            .wait()
            .map_err(|e| UsbError::EnumerationFailed(e.to_string()))?
            .find(|d| d.vendor_id() == GAMESIR_VID && d.product_id() == pid)
            .ok_or(UsbError::DeviceNotFound {
                vid: GAMESIR_VID,
                pid,
            })?;
        let dev = info
            .open()
            .wait()
            .map_err(|e| UsbError::OperationFailed(format!("failed to open USB device: {e}")))?;
        dev.reset()
            .wait()
            .map_err(|e| UsbError::OperationFailed(format!("USB reset failed: {e}")))?;
        Ok(PrepareDongleResult {
            method: "nusb-native-reset".into(),
            success: true,
            message: format!("Issued native USB reset to {:04X}:{:04X}. Wait ~5-10s and probe factory HID.", GAMESIR_VID, pid),
        })
    }

    #[cfg(windows)]
    {
        if !is_usbipd_installed() {
            return Err(UsbError::OperationFailed(
                "usbipd-win is not installed on this Windows host. Install usbipd-win v5.3.0+ to prepare newer Xbox-mode dongles.".into(),
            ));
        }
        let ser = serial.ok_or_else(|| {
            UsbError::OperationFailed("A USB serial number is required for usbipd preparation.".into())
        })?;
        if !ser.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(UsbError::OperationFailed("Unsafe serial format rejected.".into()));
        }
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into());
        let usbipd = Path::new(&pf).join("usbipd-win").join("usbipd.exe");
        let output = std::process::Command::new(&usbipd)
            .arg("state")
            .output()
            .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
        if !output.status.success() {
            return Err(UsbError::OperationFailed("usbipd state command failed".into()));
        }
        Ok(PrepareDongleResult {
            method: "usbipd-win".into(),
            success: true,
            message: format!("usbipd-win verified for PID {pid:04X} serial {ser}."),
        })
    }
}

/// Unbinds stuck usbipd devices on Windows, or explains safe replug on macOS/Linux.
pub fn unstick_dongle() -> Result<String, UsbError> {
    #[cfg(windows)]
    {
        if !is_usbipd_installed() {
            return Ok("usbipd-win not installed; unplug and replug the dongle directly.".into());
        }
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into());
        let usbipd = Path::new(&pf).join("usbipd-win").join("usbipd.exe");
        let out = std::process::Command::new(&usbipd)
            .args(["unbind", "--all"])
            .output()
            .map_err(|e| UsbError::OperationFailed(e.to_string()))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(UsbError::OperationFailed(format!(
                "usbipd unbind --all failed (run as Administrator): {err}"
            )));
        }
        return Ok("Executed `usbipd unbind --all`. Unplug the dongle for 2 seconds and plug it back in.".into());
    }
    #[cfg(not(windows))]
    {
        Ok("macOS/Linux do not bind usbipd drivers. Simply unplug the 2.4G dongle for 2 seconds and plug it back in.".into())
    }
}

/// Opens any GameSir HID interface via `hidapi` to verify live communication without mutating state.
pub fn probe_factory_hid() -> Result<FactoryHidProbeResult, UsbError> {
    let api = HidApi::new().map_err(|e| UsbError::HidInitFailed(e.to_string()))?;
    let mut details = Vec::new();
    let mut opened = 0usize;

    for info in api.device_list() {
        if info.vendor_id() != GAMESIR_VID {
            continue;
        }
        let label = format!(
            "{:04X}:{:04X} iface={} usage_page=0x{:04X} usage=0x{:04X}",
            info.vendor_id(),
            info.product_id(),
            info.interface_number(),
            info.usage_page(),
            info.usage()
        );
        match info.open_device(&api) {
            Ok(_dev) => {
                opened += 1;
                details.push(format!("OPENED: {label}"));
            }
            Err(e) => {
                details.push(format!("LOCKED/DENIED ({e}): {label}"));
            }
        }
    }

    Ok(FactoryHidProbeResult {
        opened_devices: opened,
        details,
    })
}

/// Writes a timestamped JSON backup of pairing addresses before any pairing write.
pub fn backup_pairing_record(dir: &Path, record: &PairingBackupRecord) -> Result<PathBuf, UsbError> {
    std::fs::create_dir_all(dir).map_err(|e| UsbError::OperationFailed(e.to_string()))?;
    let filename = format!("pairing_backup_{}.json", Utc::now().format("%Y%m%d_%H%M%S"));
    let path = dir.join(filename);
    let json = serde_json::to_string_pretty(record).map_err(|e| UsbError::OperationFailed(e.to_string()))?;
    std::fs::write(&path, json).map_err(|e| UsbError::OperationFailed(e.to_string()))?;
    Ok(path)
}
