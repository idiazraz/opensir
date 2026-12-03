use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// GameSir device families, matching the devices GameSir Nexus 2.5.26 supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceFamily {
    G7,
    G7Se,
    G7SePlus,
    G7Mini,
    G7Pro,
    K1,
    K1Flux,
    K2x,
    T3Pro,
    T7,
    T7Pro,
    T7ProW,
    TurboDrive,
}

impl DeviceFamily {
    pub const ALL: [DeviceFamily; 13] = [
        Self::G7, Self::G7Se, Self::G7SePlus, Self::G7Mini, Self::G7Pro, Self::K1, Self::K1Flux,
        Self::K2x, Self::T3Pro, Self::T7, Self::T7Pro, Self::T7ProW, Self::TurboDrive,
    ];

    /// Display name and lowercase product-string needles (most specific families are matched first).
    pub fn info(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::G7 => ("G7", &["g7"]),
            Self::G7Se => ("G7 SE", &["g7 se", "g7se"]),
            Self::G7SePlus => ("G7 SE Plus", &["g7 se plus", "g7se plus", "g7se+", "g7 se+"]),
            Self::G7Mini => ("G7 Mini", &["g7 mini", "g7mini"]),
            Self::G7Pro => ("G7 Pro", &["g7 pro", "g7pro"]),
            Self::K1 => ("KALEID (K1)", &["kaleid", "k1"]),
            Self::K1Flux => ("K1 Flux", &["k1 flux", "k1flux"]),
            Self::K2x => ("K2X", &["k2x"]),
            Self::T3Pro => ("T3 Pro", &["t3 pro", "t3pro"]),
            Self::T7 => ("T7", &["t7"]),
            Self::T7Pro => ("T7 Pro", &["t7 pro", "t7pro"]),
            Self::T7ProW => ("T7 Pro W", &["t7 pro w", "t7pro w", "t7prow"]),
            Self::TurboDrive => ("Turbo Drive", &["turbo drive", "turbodrive"]),
        }
    }

    /// Folder of this family's firmware inside a Nexus resource extraction (`Core/FirmwarePackages/<dir>`).
    pub fn firmware_dir(self) -> &'static str {
        match self {
            Self::G7 => "G7",
            Self::G7Se => "G7SE",
            Self::G7SePlus => "G7SEPlus",
            Self::G7Mini => "G7Mini",
            Self::G7Pro => "G7Pro",
            Self::K1 => "K1",
            Self::K1Flux => "K1Flux",
            Self::K2x => "K2X",
            Self::T3Pro => "T3Pro",
            Self::T7 | Self::T7Pro => "T7Pro",
            Self::T7ProW => "T7ProW",
            Self::TurboDrive => "TurboDrive",
        }
    }

    /// Tested on real hardware. Writes to other families need an explicit "untested" acknowledgement.
    pub fn verified(self) -> bool {
        self == Self::G7Pro
    }

    /// Picks the family whose longest needle appears in a USB product string.
    pub fn from_product(product: &str) -> Option<Self> {
        let p = product.to_ascii_lowercase();
        Self::ALL
            .iter()
            .flat_map(|&f| f.info().1.iter().map(move |n| (f, *n)))
            .filter(|(_, n)| p.contains(n))
            .max_by_key(|(_, n)| n.len())
            .map(|(f, _)| f)
    }
}

/// Hardware role on the USB bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    Dongle,
    Controller,
    Unknown,
}

/// Active USB protocol / driver mode observed for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbMode {
    XboxGip,
    XInputHid,
    FactoryHid,
    JieLiUboot,
    UsbipdBound,
    Unknown,
}

/// Target firmware edition supported by OpenSir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edition {
    Wuchang,
    Zzz,
    Stock,
    Xbox360Rgh,
}

impl Edition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Edition::Wuchang => "wuchang",
            Edition::Zzz => "zzz",
            Edition::Stock => "stock",
            Edition::Xbox360Rgh => "xbox360_rgh",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Edition::Wuchang => "Wuchang: Fallen Feathers (5.4.2 / 5.1.9)",
            Edition::Zzz => "Zenless Zone Zero (6.3.7 / 6.1.3)",
            Edition::Stock => "Original Factory Stock (2.5.1 / 1.5.5)",
            Edition::Xbox360Rgh => "Xbox 360 Console Mode (RGH / 6.0.9)",
        }
    }
}

/// Device flow choice in the flasher wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceFlow {
    FullSet,
    DongleOnly,
    ControllerOnly,
}

/// Active flash step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashStep {
    Dongle,
    Controller,
}

/// 24-bit RGB color (`#RRGGBB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

#[derive(Debug, Error)]
pub enum ColorParseError {
    #[error("invalid hex color '{0}': expected 6 hex digits (#RRGGBB or RRGGBB)")]
    InvalidFormat(String),
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub fn from_hex(input: &str) -> Result<Self, ColorParseError> {
        let trimmed = input.trim().trim_start_matches('#');
        if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ColorParseError::InvalidFormat(input.to_string()));
        }
        let r = u8::from_str_radix(&trimmed[0..2], 16)
            .map_err(|_| ColorParseError::InvalidFormat(input.to_string()))?;
        let g = u8::from_str_radix(&trimmed[2..4], 16)
            .map_err(|_| ColorParseError::InvalidFormat(input.to_string()))?;
        let b = u8::from_str_radix(&trimmed[4..6], 16)
            .map_err(|_| ColorParseError::InvalidFormat(input.to_string()))?;
        Ok(Self { r, g, b })
    }

    pub fn to_hex(&self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

impl fmt::Display for RgbColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

/// Battery charging stage identifiers on the G7 Pro Charging Dock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockStage {
    C1_0_25,
    C2_26_50,
    C3_51_75,
    C4_76_100,
}

/// 4-stage 24-bit Dock charging RGB configuration (`None` keeps original firmware LED).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockRgbConfig {
    /// <=25% charging (1 center bar)
    pub c1_0_25: Option<RgbColor>,
    /// 26%-50% charging (3 mid bars) — hardware only drives Green/Blue (`r == 0`)
    pub c2_26_50: Option<RgbColor>,
    /// 51%-75% charging (5 bars)
    pub c3_51_75: Option<RgbColor>,
    /// >75% / Full charge (5 bars)
    pub c4_76_100: Option<RgbColor>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DockRgbError {
    #[error("stage 26-50% (c2_26_50) only supports Green/Blue (#00GGBB, Red must be 00), got {0}")]
    Stage2RedChannelUnsupported(String),
}

impl DockRgbConfig {
    /// Validates hardware LED channel constraints.
    pub fn validate(&self) -> Result<(), DockRgbError> {
        if let Some(c2) = self.c2_26_50 {
            if c2.r != 0 {
                return Err(DockRgbError::Stage2RedChannelUnsupported(c2.to_hex()));
            }
        }
        Ok(())
    }

    /// Returns the color for a given stage.
    pub fn get(&self, stage: DockStage) -> Option<RgbColor> {
        match stage {
            DockStage::C1_0_25 => self.c1_0_25,
            DockStage::C2_26_50 => self.c2_26_50,
            DockStage::C3_51_75 => self.c3_51_75,
            DockStage::C4_76_100 => self.c4_76_100,
        }
    }

    /// Copies the main >75% dock color to all 4 stages, stripping Red on stage 2 if needed.
    pub fn sync_from_c4(color: RgbColor) -> Self {
        Self {
            c1_0_25: Some(color),
            c2_26_50: Some(RgbColor::new(0, color.g, color.b)),
            c3_51_75: Some(color),
            c4_76_100: Some(color),
        }
    }

    /// Off / Stealth (`#000000`) across all 4 stages.
    pub fn off_stealth() -> Self {
        let off = RgbColor::new(0, 0, 0);
        Self {
            c1_0_25: Some(off),
            c2_26_50: Some(off),
            c3_51_75: Some(off),
            c4_76_100: Some(off),
        }
    }

    /// Resets all stages to original firmware colors.
    pub fn reset_all() -> Self {
        Self::default()
    }
}

/// Official GameSir Nexus G7 Pro color theme descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColorTheme {
    pub id: String,
    pub display_name: String,
    pub color_id: u8,
    pub accent_hex: String,
}

/// USB device discovered during scanning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedDevice {
    pub vid: u16,
    pub pid: u16,
    pub bcd_device: u16,
    pub firmware_version: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub family: Option<DeviceFamily>,
    pub role: DeviceRole,
    pub mode: UsbMode,
    pub guessed_edition: Option<Edition>,
    pub bus_info: String,
    pub has_gip_interface: bool,
    pub has_hid_interface: bool,
    pub has_msc_interface: bool,
}

/// Planned flash operation passed to preflight and flasher backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashPlan {
    pub flow: DeviceFlow,
    pub step: FlashStep,
    pub edition: Edition,
    pub theme_id: Option<String>,
    pub dock_rgb: DockRgbConfig,
    pub dongle_already_updated: bool,
    pub force_skip_dongle_warning: bool,
    pub dry_run: bool,
    /// User accepted writing to a device family OpenSir has not tested on hardware.
    #[serde(default)]
    pub allow_untested: bool,
}

/// Progress update emitted during firmware flashing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashProgress {
    pub percent: u8,
    pub stage: String,
    pub message: String,
}

/// Severity of a preflight safety finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Error,
    Warning,
}

/// Machine-readable safety finding from preflight checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyIssue {
    pub code: String,
    pub severity: IssueSeverity,
    pub i18n_key: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgb_parse_and_format() {
        let c = RgbColor::from_hex("#00e5ff").unwrap();
        assert_eq!(c, RgbColor::new(0x00, 0xE5, 0xFF));
        assert_eq!(c.to_hex(), "#00E5FF");

        let c2 = RgbColor::from_hex("8a00ff").unwrap();
        assert_eq!(c2, RgbColor::new(0x8A, 0x00, 0xFF));
        assert!(RgbColor::from_hex("ZZZZZZ").is_err());
        assert!(RgbColor::from_hex("#12345").is_err());
    }

    #[test]
    fn dock_rgb_stage2_rejects_red() {
        let bad = DockRgbConfig {
            c2_26_50: Some(RgbColor::new(0xFF, 0x10, 0x20)),
            ..Default::default()
        };
        assert_eq!(
            bad.validate(),
            Err(DockRgbError::Stage2RedChannelUnsupported("#FF1020".into()))
        );

        let synced = DockRgbConfig::sync_from_c4(RgbColor::new(0xFF, 0x4D, 0xA6));
        assert_eq!(synced.c2_26_50, Some(RgbColor::new(0x00, 0x4D, 0xA6)));
        assert!(synced.validate().is_ok());
    }
}
