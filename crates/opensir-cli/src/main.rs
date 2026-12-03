use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use opensir_core::catalog::{edition_catalog, official_color_themes};
use opensir_core::models::{
    DeviceFlow, DockRgbConfig, Edition, FlashPlan, FlashStep, IssueSeverity, RgbColor,
};
use opensir_core::nexus::carve_nexus_dll;
use opensir_core::patcher::{apply_manifest, PatchManifest, PatchOptions};
use opensir_core::safety::validate_flash_preflight;
use opensir_core::ufw::{inspect_ufw, rekey_ufw, UfwImage};
use opensir_usb::conflicts::detect_conflicting_apps;
use opensir_usb::diagnostics::export_diagnostics_zip;
use opensir_usb::gip::{
    crc_connected_gip, probe_connected_gip_keys, DryRunFlashBackend, FlashBackend,
    NativeUsbGipBackend,
};
use opensir_usb::repair::{
    prepare_dongle, probe_factory_hid, scan_repair_candidates, unstick_dongle,
};
use opensir_usb::scanner::{dump_usb_and_hid_inventory, scan_gamesir_devices};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "opensir",
    version,
    about = "Free, open-source, cross-platform GameSir G7 Pro utility (no paywall, no Developer Mode)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan connected GameSir USB devices (or all USB devices with --all)
    Scan {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Dump detailed raw USB interfaces, endpoints, and HID usage tables
    InspectUsb {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// List all 18 official GameSir Nexus color themes and firmware editions
    Themes {
        #[arg(long)]
        json: bool,
    },
    /// JieLi .ufw/.fw container inspector, extractor, and key-group re-keyer
    Ufw {
        #[command(subcommand)]
        action: UfwAction,
    },
    /// Extract official .ufw and .json resources from a user-supplied HJC.GameSir.Nexus2_0.dll
    NexusExtract {
        dll: PathBuf,
        out_dir: PathBuf,
    },
    /// Read-only C0 handshake + C1 flash directory probe on a connected GIP device
    Probe {
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        chip_key: Option<String>,
        #[arg(long)]
        session_key: Option<String>,
        /// Wait up to N seconds for a device to boot into Xbox GIP mode (e.g. --wait 30)
        #[arg(long, num_args = 0..=1, default_missing_value = "30")]
        wait: Option<u64>,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Read-only C5 CRC-16 read of a flash range on a connected GIP device
    Crc {
        addr: String,
        length: String,
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        chip_key: Option<String>,
        #[arg(long)]
        session_key: Option<String>,
        #[arg(long, num_args = 0..=1, default_missing_value = "30")]
        wait: Option<u64>,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Apply a local JSON patch manifest (4-stage Dock RGB / color theme / checksums)
    Patch {
        #[command(subcommand)]
        action: PatchAction,
    },
    /// Check or flash a local user-supplied .ufw firmware file (checks-only unless --yes or --dry-run)
    Flash {
        firmware: PathBuf,
        #[arg(long, value_enum)]
        target: TargetArg,
        #[arg(long, value_enum)]
        edition: EditionArg,
        #[arg(long)]
        dry_run: bool,
        /// Actually erase & write inactive flash bank (otherwise performs read-only hardware checks)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        keep_region_a: bool,
        /// Allow flashing a device family OpenSir has not tested on hardware
        #[arg(long)]
        allow_untested: bool,
        #[arg(long)]
        session_key: Option<String>,
        #[arg(long)]
        rekey_from: Option<String>,
        #[arg(long)]
        rekey_to: Option<String>,
        #[arg(long)]
        dongle_updated: bool,
    },
    /// Rescue a pad stuck in Mask-ROM (BR23 UBOOT, USB 4c4a:2342). Linux only, run as root.
    Rescue {
        /// BR23 loader blob, bring your own (jl-uboot-tool data/loaderblobs/usb/br23loader.bin)
        #[arg(long, global = true)]
        loader: Option<PathBuf>,
        /// SCSI generic device; default: first /dev/sgN with vendor BR23
        #[arg(long, global = true)]
        device: Option<PathBuf>,
        /// Bytes to read from physical 0 for backups
        #[arg(long, global = true, default_value = "0x100000")]
        size: String,
        #[command(subcommand)]
        action: RescueAction,
    },
    /// 2.4G wireless re-pair tools
    Repair {
        #[command(subcommand)]
        action: RepairAction,
    },
    /// Export a sanitized diagnostics .zip archive
    Diagnostics {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        include_private: bool,
    },
}

#[derive(Subcommand)]
enum UfwAction {
    /// Inspect a .ufw/.fw file header, recovered chip key, CRCs, and embedded entries
    Inspect {
        file: PathBuf,
        #[arg(long)]
        key: Option<String>,
    },
    /// Extract decrypted entries from a .ufw/.fw file into an output folder
    Extract {
        file: PathBuf,
        out_dir: PathBuf,
        #[arg(long)]
        key: Option<String>,
    },
    /// Re-key a .ufw/.fw file (e.g. 0x4317 -> 0x86E1 for newer dongle batches)
    Rekey {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        from_key: String,
        #[arg(long)]
        to_key: String,
    },
}

#[derive(Subcommand)]
enum PatchAction {
    /// Apply a JSON patch manifest to a local firmware file
    Apply {
        firmware: PathBuf,
        manifest: PathBuf,
        output: PathBuf,
        #[arg(long)]
        c1: Option<String>,
        #[arg(long)]
        c2: Option<String>,
        #[arg(long)]
        c3: Option<String>,
        #[arg(long)]
        c4: Option<String>,
        #[arg(long)]
        theme: Option<String>,
    },
}

#[derive(Subcommand)]
enum RescueAction {
    /// Read the whole flash twice, save it if both reads match, show the bank layout
    Backup { output: PathBuf },
    /// Back up, then write FILE (or a slice of it) at physical ADDR, only changed 4 KB sectors.
    /// Refuses writes that touch a valid bank, the header or 0xFC000.. (VM/BTIF/key_mac).
    Write {
        addr: String,
        file: PathBuf,
        /// Start offset inside FILE
        #[arg(long, default_value = "0")]
        from: String,
        /// Bytes to take from FILE (default: to its end)
        #[arg(long)]
        len: Option<String>,
        /// Where the automatic pre-write backup goes
        #[arg(long, default_value = ".")]
        backup_dir: PathBuf,
        /// Actually write; without it this is a dry run
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RepairAction {
    /// Scan for dongle & factory HID re-pair candidates
    Scan,
    /// Prepare a dongle into factory HID mode (native USB reset on macOS/Linux; usbipd on Windows)
    Prepare {
        #[arg(long)]
        pid: String,
        #[arg(long)]
        serial: Option<String>,
    },
    /// Probe active GameSir HID interfaces
    ProbeHid,
    /// Unbind stuck usbipd devices on Windows (or print replug instructions)
    Unstick,
}

#[derive(Clone, ValueEnum)]
enum TargetArg {
    Dongle,
    Controller,
}

#[derive(Clone, ValueEnum)]
enum EditionArg {
    Wuchang,
    Zzz,
    Stock,
    Xbox360,
}

impl From<EditionArg> for Edition {
    fn from(v: EditionArg) -> Self {
        match v {
            EditionArg::Wuchang => Edition::Wuchang,
            EditionArg::Zzz => Edition::Zzz,
            EditionArg::Stock => Edition::Stock,
            EditionArg::Xbox360 => Edition::Xbox360Rgh,
        }
    }
}

fn parse_hex_u16(s: &str) -> Result<u16> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u16::from_str_radix(clean, 16).with_context(|| format!("invalid hex u16 '{s}'"))
}

fn parse_num_u32(s: &str) -> Result<u32> {
    let t = s.trim();
    if let Some(hex_part) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex_part, 16).with_context(|| format!("invalid hex u32 '{s}'"))
    } else {
        t.parse::<u32>().with_context(|| format!("invalid u32 '{s}'"))
    }
}

fn resolve_chip_key_and_image(
    image_path: Option<&PathBuf>,
    chip_key_hex: Option<&str>,
) -> Result<(u16, Option<UfwImage>)> {
    let img = match image_path {
        Some(p) => {
            let bytes = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            Some(UfwImage::parse(bytes, None)?)
        }
        None => None,
    };
    let key = match chip_key_hex {
        Some(h) => parse_hex_u16(h)?,
        None => img
            .as_ref()
            .and_then(|i| i.chipkey)
            .unwrap_or(0xFFFF),
    };
    Ok((key, img))
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan { all, json } => {
            let devices = scan_gamesir_devices(all)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
            } else if devices.is_empty() {
                println!("No GameSir USB devices detected (pass --all to list all USB devices).");
            } else {
                for d in devices {
                    println!(
                        "{:04X}:{:04X} | fw={} | role={:?} | mode={:?} | {} | {}",
                        d.vid,
                        d.pid,
                        d.firmware_version,
                        d.role,
                        d.mode,
                        d.product.as_deref().unwrap_or("Unknown"),
                        d.bus_info
                    );
                }
            }
        }
        Commands::InspectUsb { all, json } => {
            let inv = dump_usb_and_hid_inventory(all)?;
            let _ = json;
            println!("{}", serde_json::to_string_pretty(&inv)?);
        }
        Commands::Themes { json } => {
            let themes = official_color_themes();
            let editions = edition_catalog();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "editions": editions,
                        "themes": themes
                    }))?
                );
            } else {
                println!("Firmware Editions:");
                for ed in editions {
                    println!(
                        "  - {:<12} | Ctrl {} / Dongle {} | Xbox Wireless: {} | {}",
                        ed.edition.as_str(),
                        ed.controller_version,
                        ed.dongle_version,
                        ed.xbox_wireless,
                        ed.name
                    );
                }
                println!("\n18 Official Nexus Color Themes:");
                for t in themes {
                    println!(
                        "  [{:>2}] {:<18} {:<34} ({})",
                        t.color_id, t.id, t.display_name, t.accent_hex
                    );
                }
            }
        }
        Commands::Ufw { action } => match action {
            UfwAction::Inspect { file, key } => {
                let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
                let parsed_key = key.as_deref().map(parse_hex_u16).transpose()?;
                let info = inspect_ufw(&bytes, parsed_key)?;
                println!("{}", serde_json::to_string_pretty(&info)?);
            }
            UfwAction::Extract { file, out_dir, key } => {
                let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
                let parsed_key = key.as_deref().map(parse_hex_u16).transpose()?;
                let img = UfwImage::parse(bytes, parsed_key)?;
                let written = img.extract_to(&out_dir)?;
                println!("Extracted {} entries to {}:", written.len(), out_dir.display());
                for p in written {
                    println!("  - {}", p.display());
                }
            }
            UfwAction::Rekey {
                input,
                output,
                from_key,
                to_key,
            } => {
                let bytes = std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
                let fk = parse_hex_u16(&from_key)?;
                let tk = parse_hex_u16(&to_key)?;
                let out = rekey_ufw(&bytes, fk, tk)?;
                std::fs::write(&output, out).with_context(|| format!("writing {}", output.display()))?;
                println!(
                    "Re-keyed {} from 0x{fk:04X} to 0x{tk:04X} -> {}",
                    input.display(),
                    output.display()
                );
            }
        },
        Commands::NexusExtract { dll, out_dir } => {
            let written = carve_nexus_dll(&dll, &out_dir)?;
            println!("Carved {} embedded resources to {}:", written.len(), out_dir.display());
            for (len, path) in written {
                println!("  - {:>8} bytes  {}", len, path.display());
            }
        }
        Commands::Probe {
            image,
            chip_key,
            session_key,
            wait,
            verbose,
        } => {
            let mut keys = Vec::new();
            if image.is_some() || chip_key.is_some() {
                let (ck, _) = resolve_chip_key_and_image(image.as_ref(), chip_key.as_deref())?;
                keys.push(ck);
            }
            for k in [0x4317u16, 0x86E1, 0xFFFF] {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            let sk = session_key.as_deref().map(parse_hex_u16).transpose()?;
            let res = probe_connected_gip_keys(&keys, sk, wait.unwrap_or(0), verbose)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Crc {
            addr,
            length,
            image,
            chip_key,
            session_key,
            wait,
            verbose,
        } => {
            let (ck, img) = resolve_chip_key_and_image(image.as_ref(), chip_key.as_deref())?;
            let sk = session_key.as_deref().map(parse_hex_u16).transpose()?;
            let a = parse_num_u32(&addr)?;
            let l = parse_num_u32(&length)?;
            let res = crc_connected_gip(a, l, ck, sk, img.as_ref(), wait.unwrap_or(0), verbose)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Patch { action } => match action {
            PatchAction::Apply {
                firmware,
                manifest,
                output,
                c1,
                c2,
                c3,
                c4,
                theme,
            } => {
                let fw_bytes = std::fs::read(&firmware)?;
                let man_str = std::fs::read_to_string(&manifest)?;
                let man: PatchManifest = serde_json::from_str(&man_str)?;
                let opts = PatchOptions {
                    dock_rgb: DockRgbConfig {
                        c1_0_25: c1.as_deref().map(RgbColor::from_hex).transpose()?,
                        c2_26_50: c2.as_deref().map(RgbColor::from_hex).transpose()?,
                        c3_51_75: c3.as_deref().map(RgbColor::from_hex).transpose()?,
                        c4_76_100: c4.as_deref().map(RgbColor::from_hex).transpose()?,
                    },
                    theme_id: theme,
                };
                let res = apply_manifest(&fw_bytes, &man, &opts)?;
                std::fs::write(&output, &res.patched_bytes)?;
                println!("Patched -> {}", output.display());
                println!("Before SHA-256: {}", res.before_sha256);
                println!("After  SHA-256: {}", res.after_sha256);
                for c in res.applied_changes {
                    println!("  * {c}");
                }
            }
        },
        Commands::Flash {
            firmware,
            target,
            edition,
            dry_run,
            yes,
            keep_region_a,
            allow_untested,
            session_key,
            rekey_from,
            rekey_to,
            dongle_updated,
        } => {
            let mut fw_bytes = std::fs::read(&firmware)
                .with_context(|| format!("reading firmware {}", firmware.display()))?;

            if let (Some(fk), Some(tk)) = (rekey_from.as_deref(), rekey_to.as_deref()) {
                fw_bytes = rekey_ufw(&fw_bytes, parse_hex_u16(fk)?, parse_hex_u16(tk)?)?;
            }

            let step = match target {
                TargetArg::Dongle => FlashStep::Dongle,
                TargetArg::Controller => FlashStep::Controller,
            };
            let flow = match step {
                FlashStep::Dongle => DeviceFlow::DongleOnly,
                FlashStep::Controller => DeviceFlow::ControllerOnly,
            };

            let plan = FlashPlan {
                flow,
                step,
                edition: edition.into(),
                theme_id: None,
                dock_rgb: DockRgbConfig::default(),
                dongle_already_updated: dongle_updated,
                force_skip_dongle_warning: false,
                dry_run,
                allow_untested,
            };

            let devices = scan_gamesir_devices(false)?;
            let conflicts = detect_conflicting_apps();
            let preflight = validate_flash_preflight(&devices, &plan, &conflicts, false);

            for issue in &preflight.issues {
                eprintln!("[{:?}] {}: {}", issue.severity, issue.code, issue.message);
            }
            if !preflight.can_proceed {
                let errs: Vec<_> = preflight
                    .issues
                    .iter()
                    .filter(|i| i.severity == IssueSeverity::Error)
                    .map(|i| i.code.as_str())
                    .collect();
                bail!("Preflight blocked flashing: {}", errs.join(", "));
            }

            let sk = session_key.as_deref().map(parse_hex_u16).transpose()?;
            let res = if dry_run {
                DryRunFlashBackend.flash(&plan, &fw_bytes, &mut |p| {
                    println!("[{:>3}%] {}: {}", p.percent, p.stage, p.message);
                })?
            } else {
                NativeUsbGipBackend {
                    write_enabled: yes,
                    keep_region_a,
                    existing_session_key: sk,
                }
                .flash(&plan, &fw_bytes, &mut |p| {
                    println!("[{:>3}%] {}: {}", p.percent, p.stage, p.message);
                })?
            };

            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Rescue { loader, device, size, action } => {
            rescue(loader.as_deref(), device, parse_num_u32(&size)? as usize, action)?
        }
        Commands::Repair { action } => match action {
            RepairAction::Scan => {
                let res = scan_repair_candidates()?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            RepairAction::Prepare { pid, serial } => {
                let pid_u16 = parse_hex_u16(&pid)?;
                let res = prepare_dongle(pid_u16, serial.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            RepairAction::ProbeHid => {
                let res = probe_factory_hid()?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
            RepairAction::Unstick => {
                let msg = unstick_dongle()?;
                println!("{msg}");
            }
        },
        Commands::Diagnostics {
            output,
            include_private,
        } => {
            let out = export_diagnostics_zip(output.as_deref(), include_private)?;
            println!("Diagnostics exported to: {}", out.display());
        }
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn rescue(_: Option<&Path>, _: Option<PathBuf>, _: usize, _: RescueAction) -> Result<()> {
    anyhow::bail!("Rescue needs Linux (SCSI passthrough). Boot a Linux live USB and run it there.")
}

#[cfg(target_os = "linux")]
fn rescue(loader: Option<&Path>, device: Option<PathBuf>, size: usize, action: RescueAction) -> Result<()> {
    use opensir_core::rescue::{layout, plan_rescue_write, FlashLayout};
    use opensir_usb::rescue::{find_device, Rescue};
    use std::io::Write as _;

    fn show(what: &str, l: &FlashLayout) {
        println!("{what}: EOFFSET 0x{:02X}", l.eoffset);
        for b in &l.banks {
            let state = if b.valid { "valid" } else if b.head.is_some() { "head ok, data CRC bad" } else { "no head" };
            println!("  bank 0x{:05X}: {state}{}", b.addr, b.head.map(|h| format!(", len 0x{:X}", h.len)).unwrap_or_default());
        }
    }
    let progress = |total: usize| {
        move |n: usize| {
            if n % 0x10000 < 0x1000 || n == total {
                eprint!("\rreading {:3}%", n * 100 / total);
                let _ = std::io::stderr().flush();
            }
        }
    };
    let backup = |dev: &mut Rescue, out: &Path| -> Result<Vec<u8>> {
        let flash = dev.read_verified(size, &mut progress(2 * size))?;
        eprintln!();
        std::fs::write(out, &flash).with_context(|| format!("saving backup {}", out.display()))?;
        println!("backup: {} ({} bytes, two reads matched)", out.display(), flash.len());
        Ok(flash)
    };

    let path = match device {
        Some(p) => p,
        None => find_device()?,
    };
    let mut dev = Rescue::open(&path, loader).with_context(|| format!("opening {}", path.display()))?;
    println!("{}: flash ID 0x{:06X}", path.display(), dev.flash_id()?);

    match action {
        RescueAction::Backup { output } => {
            let flash = backup(&mut dev, &output)?;
            match layout(&flash) {
                Ok(l) => show("layout", &l),
                Err(e) => println!("layout: {e}"),
            }
        }
        RescueAction::Write { addr, file, from, len, backup_dir, yes } => {
            let src = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let from = parse_num_u32(&from)? as usize;
            let end = match len {
                Some(l) => from + parse_num_u32(&l)? as usize,
                None => src.len(),
            };
            let data = src.get(from..end).context("--from/--len outside FILE")?;
            let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            let flash = backup(&mut dev, &backup_dir.join(format!("opensir-rescue-{secs}.bin")))?;
            let addr = parse_num_u32(&addr)?;
            let plan = plan_rescue_write(&flash, addr, data).map_err(|e| anyhow::anyhow!("refused: {e}"))?;
            show("before", &plan.before);
            show("after", &plan.after_layout);
            println!("{} sector(s) change: {:X?}", plan.sectors.len(), plan.sectors);
            if plan.sectors.is_empty() {
                println!("flash already holds this data; nothing to write");
            } else if !yes {
                println!("dry run: add --yes to write");
            } else {
                let n = plan.sectors.len();
                dev.apply(&plan, &mut |i, s| eprint!("\rwriting sector 0x{s:05X} ({}/{n})", i + 1))?;
                eprintln!();
                println!("done: every sector read back and matched. Unplug and replug the pad.");
            }
        }
    }
    Ok(())
}
