use crate::models::{ColorTheme, DeviceFamily, DeviceRole, Edition};
use serde::{Deserialize, Serialize};

/// GameSir USB Vendor ID (`0x3537`).
pub const GAMESIR_VID: u16 = 0x3537;

/// Known GameSir G7 Pro USB Product IDs observed across modes and editions.
pub const PID_G7PRO_BASE: u16 = 0x1022;
pub const PID_G7PRO_DONGLE_ALT: u16 = 0x100A;
pub const PID_G7PRO_ZZZ_SHARED: u16 = 0x105D;
pub const PID_G7PRO_ZZZ_DONGLE: u16 = 0x105E;
pub const PID_G7PRO_DONGLE_XINPUT: u16 = 0x106B;
pub const PID_G7PRO_GIP_TELEMETRY: u16 = 0x109C;
pub const PID_G7PRO_8K_WIRED: u16 = 0x10C5;
pub const PID_G7PRO_8K_DONGLE: u16 = 0x10C6;
pub const PID_FACTORY_HID_A: u16 = 0x5437;
pub const PID_FACTORY_HID_B: u16 = 0x0575;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditionSpec {
    pub edition: Edition,
    pub name: String,
    pub controller_version: String,
    pub dongle_version: String,
    pub xbox_wireless: bool,
    pub xbox_360_rgh_only: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedPreset {
    pub id: String,
    pub name: String,
    pub hex: String,
}

/// Returns all 4 firmware editions documented for the G7 Pro.
pub fn edition_catalog() -> Vec<EditionSpec> {
    vec![
        EditionSpec {
            edition: Edition::Wuchang,
            name: "Wuchang: Fallen Feathers".into(),
            controller_version: "5.4.2".into(),
            dongle_version: "5.1.9".into(),
            xbox_wireless: true,
            xbox_360_rgh_only: false,
            notes: "Enables native 2.4G wireless play on Xbox One & Xbox Series X|S.".into(),
        },
        EditionSpec {
            edition: Edition::Zzz,
            name: "Zenless Zone Zero (ZZZ)".into(),
            controller_version: "6.3.7".into(),
            dongle_version: "6.1.3".into(),
            xbox_wireless: true,
            xbox_360_rgh_only: false,
            notes: "Note: ZZZ dongle and controller share PID 0x105D — connect only one during flashing or pairing.".into(),
        },
        EditionSpec {
            edition: Edition::Stock,
            name: "Original Factory Stock".into(),
            controller_version: "2.5.1".into(),
            dongle_version: "1.5.5".into(),
            xbox_wireless: false,
            xbox_360_rgh_only: false,
            notes: "Restores clean factory stock firmware.".into(),
        },
        EditionSpec {
            edition: Edition::Xbox360Rgh,
            name: "Xbox 360 Console Mode (RGH / UsbdSecPatch)".into(),
            controller_version: "6.3.7".into(),
            dongle_version: "6.0.9".into(),
            xbox_wireless: false,
            xbox_360_rgh_only: true,
            notes: "Dongle-only patch for modded Xbox 360 RGH/Freeboot consoles with UsbdSecPatch. Do not use on Xbox One/Series.".into(),
        },
    ]
}

/// Returns all 18 official GameSir Nexus G7 Pro color themes.
/// Color IDs are placeholder indices (`0..17`) unless overridden by a verified patch manifest.
pub fn official_color_themes() -> Vec<ColorTheme> {
    vec![
        ColorTheme { id: "white".into(), display_name: "White".into(), color_id: 0, accent_hex: "#F2F4F8".into() },
        ColorTheme { id: "black".into(), display_name: "Black / Shadow Ember".into(), color_id: 1, accent_hex: "#2B2D35".into() },
        ColorTheme { id: "dragons-dogma".into(), display_name: "Dragon's Dogma".into(), color_id: 2, accent_hex: "#A82424".into() },
        ColorTheme { id: "amazon".into(), display_name: "Amazon".into(), color_id: 3, accent_hex: "#FF9900".into() },
        ColorTheme { id: "gradient-silver".into(), display_name: "Gradient Silver".into(), color_id: 4, accent_hex: "#B8C2CC".into() },
        ColorTheme { id: "gradient-pink".into(), display_name: "Gradient Pink".into(), color_id: 5, accent_hex: "#FF66B2".into() },
        ColorTheme { id: "silver".into(), display_name: "Silver".into(), color_id: 6, accent_hex: "#D0D7DE".into() },
        ColorTheme { id: "purple".into(), display_name: "Purple".into(), color_id: 7, accent_hex: "#8A00FF".into() },
        ColorTheme { id: "orange".into(), display_name: "Orange".into(), color_id: 8, accent_hex: "#FF6A00".into() },
        ColorTheme { id: "gradient-gray".into(), display_name: "Gradient Gray".into(), color_id: 9, accent_hex: "#6B7280".into() },
        ColorTheme { id: "aimlabs".into(), display_name: "Aimlabs".into(), color_id: 10, accent_hex: "#00E5FF".into() },
        ColorTheme { id: "blue".into(), display_name: "Blue".into(), color_id: 11, accent_hex: "#2563EB".into() },
        ColorTheme { id: "sunset-boulevard".into(), display_name: "Sunset Boulevard".into(), color_id: 12, accent_hex: "#FF5E62".into() },
        ColorTheme { id: "ocean-breeze".into(), display_name: "Ocean Breeze".into(), color_id: 13, accent_hex: "#00B4D8".into() },
        ColorTheme { id: "black-pink".into(), display_name: "Black Pink".into(), color_id: 14, accent_hex: "#EC4899".into() },
        ColorTheme { id: "black-red".into(), display_name: "Black Red".into(), color_id: 15, accent_hex: "#DC2626".into() },
        ColorTheme { id: "mecha-break".into(), display_name: "Mecha Break".into(), color_id: 16, accent_hex: "#38BDF8".into() },
        ColorTheme { id: "rulong".into(), display_name: "Like a Dragon / Yakuza (RuLong)".into(), color_id: 17, accent_hex: "#E11D48".into() },
    ]
}

/// Built-in 24-bit Dock RGB presets.
pub fn dock_led_presets() -> Vec<LedPreset> {
    vec![
        LedPreset { id: "purple".into(), name: "Cyber Purple".into(), hex: "#8A00FF".into() },
        LedPreset { id: "cyan".into(), name: "Ocean Cyan".into(), hex: "#00E5FF".into() },
        LedPreset { id: "red".into(), name: "Crimson Red".into(), hex: "#FF1A1A".into() },
        LedPreset { id: "green".into(), name: "Emerald Green".into(), hex: "#00FF66".into() },
        LedPreset { id: "pink".into(), name: "Sakura Pink".into(), hex: "#FF4DA6".into() },
        LedPreset { id: "gold".into(), name: "Solar Gold".into(), hex: "#FFB300".into() },
        LedPreset { id: "white".into(), name: "Pure White".into(), hex: "#FFFFFF".into() },
        LedPreset { id: "off".into(), name: "Off / Stealth".into(), hex: "#000000".into() },
    ]
}

/// Infers G7 Pro family/role heuristics from PID and product string.
pub fn classify_gamesir_device(
    pid: u16,
    product: Option<&str>,
    bcd_device: u16,
) -> (Option<DeviceFamily>, DeviceRole, Option<Edition>) {
    let prod_lower = product.unwrap_or_default().to_ascii_lowercase();
    let family = if let Some(f) = DeviceFamily::from_product(&prod_lower) {
        Some(f)
    } else if matches!(
            pid,
            PID_G7PRO_BASE
                | PID_G7PRO_DONGLE_ALT
                | PID_G7PRO_ZZZ_SHARED
                | PID_G7PRO_ZZZ_DONGLE
                | PID_G7PRO_DONGLE_XINPUT
                | PID_G7PRO_GIP_TELEMETRY
                | PID_G7PRO_8K_WIRED
                | PID_G7PRO_8K_DONGLE
                | PID_FACTORY_HID_A
                | PID_FACTORY_HID_B
        )
    {
        Some(DeviceFamily::G7Pro)
    } else {
        None
    };

    let role = if prod_lower.contains("dongle") || prod_lower.contains("receiver") {
        DeviceRole::Dongle
    } else if prod_lower.contains("controller") || prod_lower.contains("gamepad") {
        DeviceRole::Controller
    } else {
        match pid {
            PID_G7PRO_DONGLE_ALT
            | PID_G7PRO_ZZZ_DONGLE
            | PID_G7PRO_DONGLE_XINPUT
            | PID_G7PRO_8K_DONGLE
            | PID_G7PRO_GIP_TELEMETRY => DeviceRole::Dongle,
            PID_G7PRO_BASE | PID_G7PRO_8K_WIRED => DeviceRole::Controller,
            _ => DeviceRole::Unknown,
        }
    };

    let major = (bcd_device >> 8) as u8;
    let edition = if family != Some(DeviceFamily::G7Pro) {
        None
    } else if matches!(pid, PID_G7PRO_ZZZ_SHARED | PID_G7PRO_ZZZ_DONGLE)
        || prod_lower.contains("zzz")
        || major == 6
    {
        Some(Edition::Zzz)
    } else if prod_lower.contains("wuchang") || major == 5 {
        Some(Edition::Wuchang)
    } else if major == 1 || major == 2 {
        Some(Edition::Stock)
    } else {
        None
    };

    (family, role, edition)
}

pub fn format_bcd_version(bcd: u16) -> String {
    let major = (bcd >> 8) & 0xFF;
    let minor_hi = (bcd >> 4) & 0x0F;
    let minor_lo = bcd & 0x0F;
    format!("{major}.{minor_hi}{minor_lo}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_all_18_themes() {
        assert_eq!(official_color_themes().len(), 18);
    }

    #[test]
    fn classify_zzz_shared_pid_gracefully() {
        let (fam, role, ed) = classify_gamesir_device(PID_G7PRO_ZZZ_SHARED, Some("GameSir-G7 Pro"), 0x0613);
        assert_eq!(fam, Some(DeviceFamily::G7Pro));
        assert_eq!(role, DeviceRole::Unknown);
        assert_eq!(ed, Some(Edition::Zzz));
    }

    #[test]
    fn families_from_product_strings() {
        let f = |s| DeviceFamily::from_product(s);
        assert_eq!(f("GameSir-G7 Pro"), Some(DeviceFamily::G7Pro));
        assert_eq!(f("GameSir G7 SE Plus"), Some(DeviceFamily::G7SePlus));
        assert_eq!(f("GameSir-G7 SE"), Some(DeviceFamily::G7Se));
        assert_eq!(f("GameSir-G7"), Some(DeviceFamily::G7));
        assert_eq!(f("GameSir-T7 Pro W"), Some(DeviceFamily::T7ProW));
        assert_eq!(f("GameSir-T7"), Some(DeviceFamily::T7));
        assert_eq!(f("GameSir K1 Flux"), Some(DeviceFamily::K1Flux));
        assert_eq!(f("Xbox Controller"), None);
        let (fam, _, ed) = classify_gamesir_device(0x1234, Some("GameSir-T3 Pro"), 0x0600);
        assert_eq!((fam, ed), (Some(DeviceFamily::T3Pro), None), "no G7 Pro edition guess for other families");
        assert!(DeviceFamily::ALL.iter().filter(|f| f.verified()).eq([DeviceFamily::G7Pro].iter()));
    }
}
