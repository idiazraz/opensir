//! Optional Windows-only dynamic loader for the user's already-installed official
//! Microsoft Store GameSir Nexus `JL_Upgrade_Gip.dll`.
//!
//! OpenSir NEVER bundles or redistributes GameSir DLLs or UWP packages.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NexusDllStatus {
    pub supported_on_os: bool,
    pub found: bool,
    pub dll_path: Option<String>,
    pub notes: String,
}

#[cfg(windows)]
pub mod imp {
    use super::NexusDllStatus;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};

    /// Typed signatures matching the 15 exported C symbols of `JL_Upgrade_Gip.dll`.
    #[allow(non_snake_case, dead_code)]
    pub struct JlUpgradeGipApi {
        _lib: libloading::Library,
        pub JL_openDevice: unsafe extern "C" fn() -> *mut c_void,
        pub JL_closeDevice: unsafe extern "C" fn(handle: *mut c_void) -> i32,
        pub JL_getDevicePidVid: unsafe extern "C" fn(handle: *mut c_void, vid: *mut u16, pid: *mut u16) -> i32,
        pub JL_loadFirmwareData: unsafe extern "C" fn(data: *const u8, len: u32) -> i32,
        pub JL_getFirmwarePidVid: unsafe extern "C" fn(vid: *mut u16, pid: *mut u16) -> i32,
        pub JL_getFirmwareDataCRC: unsafe extern "C" fn() -> u32,
        pub JL_getFirmwareOrigCRC: unsafe extern "C" fn() -> u32,
        pub JL_setDualBackupBurning: unsafe extern "C" fn(enabled: i32),
        pub JL_setDualUbootEnabled: unsafe extern "C" fn(enabled: i32),
        pub JL_setSdkAndToolId: unsafe extern "C" fn(sdk_id: u32, tool_id: u32),
        pub JL_upgradeDevice: unsafe extern "C" fn() -> i32,
        pub JL_upgradeDeviceByHandle: unsafe extern "C" fn(handle: *mut c_void) -> i32,
        pub JL_resetDevice: unsafe extern "C" fn(handle: *mut c_void) -> i32,
    }

    pub fn discover_installed_nexus_dll() -> NexusDllStatus {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(program_files) = std::env::var("ProgramFiles") {
            let winapps = Path::new(&program_files).join("WindowsApps");
            if let Ok(entries) = std::fs::read_dir(&winapps) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.contains("GameSir") && name.contains("Nexus") {
                        candidates.push(entry.path().join("FirmwarePackages").join("JL_Upgrade_Gip.dll"));
                    }
                }
            }
        }
        if let Some(found) = candidates.into_iter().find(|p| p.exists()) {
            NexusDllStatus {
                supported_on_os: true,
                found: true,
                dll_path: Some(found.to_string_lossy().to_string()),
                notes: "Found official GameSir Nexus JL_Upgrade_Gip.dll in WindowsApps.".into(),
            }
        } else {
            NexusDllStatus {
                supported_on_os: true,
                found: false,
                dll_path: None,
                notes: "Official GameSir Nexus JL_Upgrade_Gip.dll not found automatically; install GameSir Nexus from Microsoft Store or pass its path.".into(),
            }
        }
    }
}

#[cfg(not(windows))]
pub mod imp {
    use super::NexusDllStatus;

    pub fn discover_installed_nexus_dll() -> NexusDllStatus {
        NexusDllStatus {
            supported_on_os: false,
            found: false,
            dll_path: None,
            notes: "Windows Nexus DLL bridge is only active on Windows hosts; macOS/Linux use native USB/HID scanning & dry-run / native GIP.".into(),
        }
    }
}

pub use imp::discover_installed_nexus_dll;
