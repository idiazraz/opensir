#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use opensir_core::catalog::{dock_led_presets, edition_catalog, official_color_themes};
use opensir_core::i18n::{all_languages, LanguageBundle};
use opensir_core::models::{
    DetectedDevice, DeviceFlow, DockRgbConfig, Edition, FlashPlan, FlashStep, RgbColor,
};
use opensir_core::nexus::carve_nexus_dll;
use opensir_core::patcher::{apply_manifest, PatchManifest, PatchOptions};
use opensir_core::safety::{validate_flash_preflight, PreflightReport};
use opensir_core::ufw::{inspect_ufw, rekey_ufw, UfwImage};
use opensir_usb::conflicts::detect_conflicting_apps;
use opensir_usb::diagnostics::export_diagnostics_zip;
use opensir_usb::gip::{
    probe_connected_gip, DryRunFlashBackend, FlashBackend, NativeUsbGipBackend,
};
use opensir_usb::repair::{
    prepare_dongle, probe_factory_hid, scan_repair_candidates, unstick_dongle, RepairScanResult,
};
use opensir_usb::scanner::{dump_usb_and_hid_inventory, scan_gamesir_devices};
use opensir_usb::win_jl_dll::{discover_installed_nexus_dll, NexusDllStatus};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tauri::{AppHandle, Emitter};

#[derive(Serialize)]
struct CatalogResponse {
    editions: Vec<opensir_core::catalog::EditionSpec>,
    themes: Vec<opensir_core::models::ColorTheme>,
    presets: Vec<opensir_core::catalog::LedPreset>,
}

#[derive(Serialize)]
struct ScanBundle {
    devices: Vec<DetectedDevice>,
    conflicts: Vec<String>,
    nexus_dll: NexusDllStatus,
    platform: String,
}

#[derive(Deserialize)]
struct DockRgbInput {
    c1_0_25: Option<String>,
    c2_26_50: Option<String>,
    c3_51_75: Option<String>,
    c4_76_100: Option<String>,
}

impl DockRgbInput {
    fn to_config(&self) -> Result<DockRgbConfig, String> {
        let parse = |v: &Option<String>| -> Result<Option<RgbColor>, String> {
            match v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => RgbColor::from_hex(s).map(Some).map_err(|e| e.to_string()),
                None => Ok(None),
            }
        };
        Ok(DockRgbConfig {
            c1_0_25: parse(&self.c1_0_25)?,
            c2_26_50: parse(&self.c2_26_50)?,
            c3_51_75: parse(&self.c3_51_75)?,
            c4_76_100: parse(&self.c4_76_100)?,
        })
    }
}

#[derive(Deserialize)]
struct PreflightReq {
    flow: DeviceFlow,
    step: FlashStep,
    edition: Edition,
    theme_id: Option<String>,
    dock_rgb: DockRgbInput,
    dongle_already_updated: bool,
    dry_run: bool,
}

#[derive(Deserialize)]
struct ExecuteFlashReq {
    firmware_path: String,
    flow: DeviceFlow,
    step: FlashStep,
    edition: Edition,
    theme_id: Option<String>,
    dock_rgb: DockRgbInput,
    dongle_already_updated: bool,
    dry_run: bool,
    #[serde(default)]
    write_enabled: bool,
    #[serde(default)]
    keep_region_a: bool,
    #[serde(default)]
    allow_untested: bool,
    rekey_from: Option<String>,
    rekey_to: Option<String>,
}

fn parse_hex_u16(s: &str) -> Result<u16, String> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u16::from_str_radix(clean, 16).map_err(|e| format!("invalid hex '{s}': {e}"))
}

#[tauri::command]
fn get_catalogs() -> CatalogResponse {
    CatalogResponse {
        editions: edition_catalog(),
        themes: official_color_themes(),
        presets: dock_led_presets(),
    }
}

#[tauri::command]
fn get_i18n() -> Vec<LanguageBundle> {
    all_languages()
}

#[tauri::command]
fn scan_devices() -> Result<ScanBundle, String> {
    let devices = scan_gamesir_devices(false).map_err(|e| e.to_string())?;
    let conflicts = detect_conflicting_apps();
    let nexus_dll = discover_installed_nexus_dll();
    Ok(ScanBundle {
        devices,
        conflicts,
        nexus_dll,
        platform: std::env::consts::OS.to_string(),
    })
}

#[tauri::command]
fn preflight_flash(req: PreflightReq) -> Result<PreflightReport, String> {
    let devices = scan_gamesir_devices(false).map_err(|e| e.to_string())?;
    let conflicts = detect_conflicting_apps();
    let plan = FlashPlan {
        flow: req.flow,
        step: req.step,
        edition: req.edition,
        theme_id: req.theme_id,
        dock_rgb: req.dock_rgb.to_config()?,
        dongle_already_updated: req.dongle_already_updated,
        force_skip_dongle_warning: false,
        dry_run: req.dry_run,
        allow_untested: false,
    };
    Ok(validate_flash_preflight(&devices, &plan, &conflicts, false))
}

#[tauri::command]
fn execute_flash(app: AppHandle, req: ExecuteFlashReq) -> Result<String, String> {
    let mut fw_bytes =
        std::fs::read(&req.firmware_path).map_err(|e| format!("failed reading firmware: {e}"))?;

    if let (Some(fk), Some(tk)) = (req.rekey_from.as_deref(), req.rekey_to.as_deref()) {
        fw_bytes = rekey_ufw(&fw_bytes, parse_hex_u16(fk)?, parse_hex_u16(tk)?)
            .map_err(|e| e.to_string())?;
    }

    let plan = FlashPlan {
        flow: req.flow,
        step: req.step,
        edition: req.edition,
        theme_id: req.theme_id,
        dock_rgb: req.dock_rgb.to_config()?,
        dongle_already_updated: req.dongle_already_updated,
        force_skip_dongle_warning: false,
        dry_run: req.dry_run,
        allow_untested: req.allow_untested,
    };
    if req.write_enabled {
        let devices = scan_gamesir_devices(false).map_err(|e| e.to_string())?;
        let report = validate_flash_preflight(&devices, &plan, &detect_conflicting_apps(), false);
        if let Some(e) = report.issues.iter().find(|i| i.code == "UNTESTED_DEVICE") {
            return Err(e.message.clone());
        }
    }

    let mut emit_progress = |p: opensir_core::models::FlashProgress| {
        let _ = app.emit("flash-progress", &p);
    };

    let result = if req.dry_run {
        DryRunFlashBackend
            .flash(&plan, &fw_bytes, &mut emit_progress)
            .map_err(|e| e.to_string())?
    } else {
        NativeUsbGipBackend {
            write_enabled: req.write_enabled,
            keep_region_a: req.keep_region_a,
            existing_session_key: None,
        }
        .flash(&plan, &fw_bytes, &mut emit_progress)
        .map_err(|e| e.to_string())?
    };

    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())
}

#[tauri::command]
fn inspect_ufw_file(path: String, key_hex: Option<String>) -> Result<String, String> {
    let bytes = std::fs::read(&path).map_err(|e| format!("failed reading file: {e}"))?;
    let key = key_hex.as_deref().map(parse_hex_u16).transpose()?;
    let info = inspect_ufw(&bytes, key).map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&info).map_err(|e| e.to_string())
}

#[tauri::command]
fn rekey_ufw_file(
    input_path: String,
    output_path: String,
    from_hex: String,
    to_hex: String,
) -> Result<String, String> {
    let bytes = std::fs::read(&input_path).map_err(|e| format!("failed reading file: {e}"))?;
    let fk = parse_hex_u16(&from_hex)?;
    let tk = parse_hex_u16(&to_hex)?;
    let out = rekey_ufw(&bytes, fk, tk).map_err(|e| e.to_string())?;
    std::fs::write(&output_path, out).map_err(|e| format!("failed writing file: {e}"))?;
    Ok(format!("Re-keyed 0x{fk:04X} -> 0x{tk:04X} and saved to {output_path}"))
}

#[tauri::command]
fn apply_patch_file(
    firmware_path: String,
    manifest_path: String,
    output_path: String,
    dock_rgb: DockRgbInput,
    theme_id: Option<String>,
) -> Result<String, String> {
    let fw_bytes = std::fs::read(&firmware_path).map_err(|e| e.to_string())?;
    let man_str = std::fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let manifest: PatchManifest = serde_json::from_str(&man_str).map_err(|e| e.to_string())?;
    let opts = PatchOptions {
        dock_rgb: dock_rgb.to_config()?,
        theme_id,
    };
    let res = apply_manifest(&fw_bytes, &manifest, &opts).map_err(|e| e.to_string())?;
    std::fs::write(&output_path, &res.patched_bytes).map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
}

#[tauri::command]
fn repair_scan() -> Result<RepairScanResult, String> {
    scan_repair_candidates().map_err(|e| e.to_string())
}

#[tauri::command]
fn repair_prepare(pid_hex: String, serial: Option<String>) -> Result<String, String> {
    let pid = parse_hex_u16(&pid_hex)?;
    let res = prepare_dongle(pid, serial.as_deref()).map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
}

#[tauri::command]
fn repair_probe_hid() -> Result<String, String> {
    let res = probe_factory_hid().map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
}

#[tauri::command]
fn repair_unstick() -> Result<String, String> {
    unstick_dongle().map_err(|e| e.to_string())
}

#[tauri::command]
fn dump_raw_usb(include_all: bool) -> Result<String, String> {
    let inv = dump_usb_and_hid_inventory(include_all).map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&inv).map_err(|e| e.to_string())
}

#[tauri::command]
fn probe_gip_device(
    chip_key_hex: Option<String>,
    image_path: Option<String>,
    session_key_hex: Option<String>,
) -> Result<String, String> {
    let chip_key = match chip_key_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => parse_hex_u16(h)?,
        None => match image_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => {
                let bytes = std::fs::read(p).map_err(|e| format!("reading image: {e}"))?;
                let img = UfwImage::parse(bytes, None).map_err(|e| e.to_string())?;
                img.chipkey.unwrap_or(0xFFFF)
            }
            None => 0xFFFF,
        },
    };
    let sk = session_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_hex_u16)
        .transpose()?;
    let res = probe_connected_gip(chip_key, sk, 0, true).map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
}

#[tauri::command]
fn extract_nexus_dll(dll_path: String, out_dir: String) -> Result<String, String> {
    let written =
        carve_nexus_dll(Path::new(&dll_path), Path::new(&out_dir)).map_err(|e| e.to_string())?;
    let lines: Vec<String> = written
        .into_iter()
        .map(|(len, path)| format!("{len} bytes -> {}", path.display()))
        .collect();
    Ok(lines.join("\n"))
}

#[tauri::command]
fn export_diagnostics(output_path: String, include_private: bool) -> Result<String, String> {
    let saved = export_diagnostics_zip(Some(Path::new(&output_path)), include_private)
        .map_err(|e| e.to_string())?;
    Ok(saved.to_string_lossy().to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            get_catalogs,
            get_i18n,
            scan_devices,
            preflight_flash,
            execute_flash,
            inspect_ufw_file,
            rekey_ufw_file,
            apply_patch_file,
            repair_scan,
            repair_prepare,
            repair_probe_hid,
            repair_unstick,
            dump_raw_usb,
            probe_gip_device,
            extract_nexus_dll,
            export_diagnostics,
        ])
        .run(tauri::generate_context!())
        .expect("error while running OpenSir Tauri application");
}
