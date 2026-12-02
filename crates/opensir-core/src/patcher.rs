use crate::catalog::official_color_themes;
use crate::models::{DeviceFamily, DeviceRole, DockRgbConfig, DockStage};
use crate::ufw::{crc16_xmodem, rekey_ufw};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("input firmware SHA-256 mismatch: expected {expected}, got {actual}")]
    InputSha256Mismatch { expected: String, actual: String },
    #[error("offset 0x{offset:X} + {len} exceeds firmware length {total}")]
    OutOfBounds { offset: usize, len: usize, total: usize },
    #[error("expected bytes mismatch at 0x{offset:X}: expected {expected}, got {actual}")]
    ExpectedBytesMismatch { offset: usize, expected: String, actual: String },
    #[error("invalid hex literal '{0}': {1}")]
    InvalidHex(String, String),
    #[error("invalid LED config: {0}")]
    InvalidLed(String),
    #[error("unknown theme '{0}' in manifest color map")]
    UnknownTheme(String),
    #[error("rekey operation failed: {0}")]
    RekeyFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RgbByteFormat {
    Rgb24,
    Grb24,
    Bgr24,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PatchOperation {
    FixedBytes {
        offset: usize,
        #[serde(default)]
        expected_hex: Option<String>,
        replacement_hex: String,
    },
    DockRgbStage {
        stage: DockStage,
        offset: usize,
        #[serde(default = "default_rgb_format")]
        format: RgbByteFormat,
    },
    ColorIdByte {
        offset: usize,
        #[serde(default)]
        expected_byte: Option<u8>,
        #[serde(default)]
        theme_map: HashMap<String, u8>,
    },
    RekeyHeader {
        from_key: u16,
        to_key: u16,
    },
}

fn default_rgb_format() -> RgbByteFormat {
    RgbByteFormat::Rgb24
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChecksumRule {
    Crc16Xmodem {
        start: usize,
        end: usize,
        write_offset: usize,
        #[serde(default = "default_true")]
        little_endian: bool,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchManifest {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub target_family: DeviceFamily,
    pub target_role: DeviceRole,
    #[serde(default)]
    pub expected_input_sha256: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    pub operations: Vec<PatchOperation>,
    #[serde(default)]
    pub checksums: Vec<ChecksumRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PatchOptions {
    pub dock_rgb: DockRgbConfig,
    pub theme_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchResult {
    pub before_sha256: String,
    pub after_sha256: String,
    pub applied_changes: Vec<String>,
    #[serde(skip)]
    pub patched_bytes: Vec<u8>,
}

fn decode_hex_str(s: &str) -> Result<Vec<u8>, PatchError> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(&clean).map_err(|e| PatchError::InvalidHex(s.to_string(), e.to_string()))
}

fn ensure_range(buf_len: usize, offset: usize, len: usize) -> Result<(), PatchError> {
    if offset.checked_add(len).map_or(true, |end| end > buf_len) {
        return Err(PatchError::OutOfBounds {
            offset,
            len,
            total: buf_len,
        });
    }
    Ok(())
}

/// Deterministically validates and applies a local `PatchManifest` to a user-supplied firmware buffer.
pub fn apply_manifest(
    firmware: &[u8],
    manifest: &PatchManifest,
    options: &PatchOptions,
) -> Result<PatchResult, PatchError> {
    options
        .dock_rgb
        .validate()
        .map_err(|e| PatchError::InvalidLed(e.to_string()))?;

    let before_sha256 = hex::encode(Sha256::digest(firmware));
    if let Some(expected_sha) = &manifest.expected_input_sha256 {
        let exp = expected_sha.trim().to_ascii_lowercase();
        if !exp.is_empty() && exp != before_sha256 {
            return Err(PatchError::InputSha256Mismatch {
                expected: exp,
                actual: before_sha256,
            });
        }
    }

    let mut out = firmware.to_vec();
    let mut changes = Vec::new();

    for op in &manifest.operations {
        match op {
            PatchOperation::FixedBytes {
                offset,
                expected_hex,
                replacement_hex,
            } => {
                let rep = decode_hex_str(replacement_hex)?;
                ensure_range(out.len(), *offset, rep.len())?;
                if let Some(exp_hex) = expected_hex {
                    let exp = decode_hex_str(exp_hex)?;
                    ensure_range(out.len(), *offset, exp.len())?;
                    let actual = &out[*offset..*offset + exp.len()];
                    if actual != exp.as_slice() {
                        return Err(PatchError::ExpectedBytesMismatch {
                            offset: *offset,
                            expected: hex::encode(&exp),
                            actual: hex::encode(actual),
                        });
                    }
                }
                out[*offset..*offset + rep.len()].copy_from_slice(&rep);
                changes.push(format!("FixedBytes @ 0x{offset:X} ({} bytes)", rep.len()));
            }
            PatchOperation::DockRgbStage {
                stage,
                offset,
                format,
            } => {
                if let Some(color) = options.dock_rgb.get(*stage) {
                    ensure_range(out.len(), *offset, 3)?;
                    let bytes = match format {
                        RgbByteFormat::Rgb24 => [color.r, color.g, color.b],
                        RgbByteFormat::Grb24 => [color.g, color.r, color.b],
                        RgbByteFormat::Bgr24 => [color.b, color.g, color.r],
                    };
                    out[*offset..*offset + 3].copy_from_slice(&bytes);
                    changes.push(format!("DockRgb {:?} -> {} @ 0x{offset:X}", stage, color.to_hex()));
                }
            }
            PatchOperation::ColorIdByte {
                offset,
                expected_byte,
                theme_map,
            } => {
                if let Some(theme_id) = &options.theme_id {
                    ensure_range(out.len(), *offset, 1)?;
                    if let Some(exp) = expected_byte {
                        if out[*offset] != *exp {
                            return Err(PatchError::ExpectedBytesMismatch {
                                offset: *offset,
                                expected: format!("{exp:02x}"),
                                actual: format!("{:02x}", out[*offset]),
                            });
                        }
                    }
                    let byte_val = if let Some(&mapped) = theme_map.get(theme_id) {
                        mapped
                    } else if let Some(found) = official_color_themes()
                        .into_iter()
                        .find(|t| t.id == *theme_id)
                    {
                        found.color_id
                    } else {
                        return Err(PatchError::UnknownTheme(theme_id.clone()));
                    };
                    out[*offset] = byte_val;
                    changes.push(format!("ColorTheme '{theme_id}' (0x{byte_val:02X}) @ 0x{offset:X}"));
                }
            }
            PatchOperation::RekeyHeader { from_key, to_key } => {
                out = rekey_ufw(&out, *from_key, *to_key)
                    .map_err(|e| PatchError::RekeyFailed(e.to_string()))?;
                changes.push(format!("RekeyHeader 0x{from_key:04X} -> 0x{to_key:04X}"));
            }
        }
    }

    for rule in &manifest.checksums {
        match rule {
            ChecksumRule::Crc16Xmodem {
                start,
                end,
                write_offset,
                little_endian,
            } => {
                if *start > *end || *end > out.len() {
                    return Err(PatchError::OutOfBounds {
                        offset: *start,
                        len: end.saturating_sub(*start),
                        total: out.len(),
                    });
                }
                ensure_range(out.len(), *write_offset, 2)?;
                let crc = crc16_xmodem(&out[*start..*end]);
                let bytes = if *little_endian {
                    crc.to_le_bytes()
                } else {
                    crc.to_be_bytes()
                };
                out[*write_offset..*write_offset + 2].copy_from_slice(&bytes);
                changes.push(format!("Checksum CRC16-XMODEM 0x{crc:04X} @ 0x{write_offset:X}"));
            }
        }
    }

    let after_sha256 = hex::encode(Sha256::digest(&out));
    Ok(PatchResult {
        before_sha256,
        after_sha256,
        applied_changes: changes,
        patched_bytes: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RgbColor;

    #[test]
    fn applies_dock_rgb_color_id_and_crc() {
        let mut fw = vec![0u8; 64];
        fw[10] = 0xAA;
        fw[11] = 0xBB;
        fw[32] = 0x01; // expected original color id

        let manifest = PatchManifest {
            id: "test".into(),
            name: "Test".into(),
            description: String::new(),
            target_family: DeviceFamily::G7Pro,
            target_role: DeviceRole::Controller,
            expected_input_sha256: None,
            notes: None,
            operations: vec![
                PatchOperation::FixedBytes {
                    offset: 10,
                    expected_hex: Some("AABB".into()),
                    replacement_hex: "CCDD".into(),
                },
                PatchOperation::DockRgbStage {
                    stage: DockStage::C4_76_100,
                    offset: 28,
                    format: RgbByteFormat::Rgb24,
                },
                PatchOperation::ColorIdByte {
                    offset: 32,
                    expected_byte: Some(0x01),
                    theme_map: HashMap::from([("aimlabs".into(), 0x0A)]),
                },
            ],
            checksums: vec![ChecksumRule::Crc16Xmodem {
                start: 4,
                end: 36,
                write_offset: 2,
                little_endian: true,
            }],
        };

        let opts = PatchOptions {
            dock_rgb: DockRgbConfig {
                c4_76_100: Some(RgbColor::new(0xFF, 0x4D, 0xA6)),
                ..Default::default()
            },
            theme_id: Some("aimlabs".into()),
        };

        let res = apply_manifest(&fw, &manifest, &opts).expect("patch should apply");
        assert_eq!(&res.patched_bytes[10..12], &[0xCC, 0xDD]);
        assert_eq!(&res.patched_bytes[28..31], &[0xFF, 0x4D, 0xA6]);
        assert_eq!(res.patched_bytes[32], 0x0A);
        let expected_crc = crc16_xmodem(&res.patched_bytes[4..36]);
        assert_eq!(
            u16::from_le_bytes([res.patched_bytes[2], res.patched_bytes[3]]),
            expected_crc
        );
    }
}
