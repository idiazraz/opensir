//! Clean-room JieLi AC695X `.ufw` (GameSir Nexus) and `.fw` (Download Tool) parser,
//! chip-key recovery, entry extractor, and key-group re-keyer.
//!
//! Protocol and container layout credited to the public-domain (Unlicense) `xsyetopz/gamesir-fw`
//! project.
//!
//! Format summary:
//! - Header (`0x40` bytes) + Entry Table (`count * 0x50` bytes) are ENC-scrambled with `0xFFFF`
//!   in `.ufw` images, or with the 16-bit chip key in `.fw` images.
//! - Entry bodies (except flash images `FLASH_TYPES` in `.ufw`) use JieLi SFC: 32-byte blocks
//!   each ENC-keyed with `chip_key ^ ((file_offset + at) >> 2)`.
//! - `isd_config.ini` (`kind == 0x34`) starts with 32 bytes of `'#'` (`0x23`), allowing exact
//!   16-bit chip-key recovery (`0xFFFF`, `0x4317`, `0x86E1`, etc.) across `0..=0xFFFF`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Default ENC key for `.ufw` headers, entry tables, and `_No_Key` images.
pub const ENC_DEFAULT_KEY: u16 = 0xFFFF;
/// Known JieLi key groups encountered on G7 Pro / AC695X images.
pub const KNOWN_KEY_GROUPS: &[u16] = &[0xFFFF, 0x4317, 0x86E1];

/// Length of the container header.
pub const HEADER_LEN: usize = 0x40;
/// Length of one entry-table record.
pub const ENTRY_LEN: usize = 0x50;
/// Entry types sent raw to the device flasher (already encrypted for the on-chip flash layout).
pub const FLASH_TYPES: [u16; 6] = [0x00, 0x20, 0x21, 0x22, 0x23, 0x24];
/// Entry type of `isd_config.ini`.
pub const ISD_CONFIG_TYPE: u16 = 0x34;
/// First 32 plaintext bytes of every `isd_config.ini`.
pub const ISD_PLAINTEXT_HEAD: [u8; 32] = [b'#'; 32];
/// Entry type of the flash image containing `app.bin`.
pub const APP_FLASH_TYPE: u16 = 0x00;

const POLY: u16 = 0x1021;
const TOP_BIT: u16 = 0x8000;
const SFC_BLOCK: usize = 32;
const SFC_OFFSET_SHIFT: u32 = 2;

const HDR_CRC_AT: usize = 0;
const LIST_CRC_AT: usize = 2;
const SIZE_AT: usize = 4;
const COUNT_AT: usize = 8;
const F0A_AT: usize = 10;
const F0C_AT: usize = 12;
const CHIP_AT: usize = 0x10;
const CHIP_LEN: usize = HEADER_LEN - CHIP_AT;
const HDR_CRC_COVERS: usize = LIST_CRC_AT;

const KIND_AT: usize = 0;
const INDEX_AT: usize = 2;
const ENTRY_CRC_AT: usize = 4;
const OFFSET_AT: usize = 8;
const ENTRY_SIZE_AT: usize = 12;
const PADDED_AT: usize = 16;
const NAME_AT: usize = 0x40;
const NAME_LEN: usize = ENTRY_LEN - NAME_AT;

#[derive(Debug, Error)]
pub enum UfwError {
    #[error("file too small ({0} bytes): expected at least {HEADER_LEN} bytes for a JieLi UFW/FW header")]
    FileTooSmall(usize),
    #[error("truncated {what} ({len} bytes)")]
    Truncated { what: &'static str, len: usize },
    #[error("invalid UFW/FW header CRC (tried {tried:?})")]
    InvalidHeader { tried: Vec<String> },
    #[error("failed to recover chip key from isd_config.ini")]
    MissingChipKey,
    #[error("I/O error on {path}: {err}")]
    Io { path: String, err: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UfwFormat {
    /// Nexus `.ufw`: header key `0xFFFF`, entry bodies SFC-keyed by absolute offset.
    Ufw,
    /// Download-tool `.fw`: header key is the chip key, only `isd_config.ini` is encrypted.
    Fw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UfwEntry {
    pub kind: u16,
    pub index: u16,
    pub crc: u16,
    pub offset: u32,
    pub size: u32,
    pub padded: u32,
    pub name: String,
    pub crc_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UfwInspection {
    pub size_bytes: usize,
    pub sha256: String,
    pub format: UfwFormat,
    pub header_key_hex: String,
    pub header_key: u16,
    pub chip_key: Option<u16>,
    pub chip_key_hex: Option<String>,
    pub hdr_crc_stored: u16,
    pub hdr_crc_ok: bool,
    pub list_crc_stored: u16,
    pub list_crc_ok: bool,
    pub declared_size: u32,
    pub chip_name: String,
    pub entries: Vec<UfwEntry>,
}

/// One step of the 16-bit LFSR (poly `0x1021`).
const fn lfsr_step(value: u16) -> u16 {
    let shifted = value.wrapping_shl(1);
    if value & TOP_BIT == 0 {
        shifted
    } else {
        shifted ^ POLY
    }
}

/// CRC-16/XMODEM (poly `0x1021`, init `0`, non-reflected).
pub fn crc16_xmodem(data: &[u8]) -> u16 {
    data.iter().fold(0, |crc, &b| {
        (0..8).fold(crc ^ (u16::from(b) << 8), |c, _| lfsr_step(c))
    })
}

/// JieLi ENC: XOR each byte with the low byte of a 16-bit LFSR (poly `0x1021`) initialized to `key`.
pub fn jl_enc(data: &[u8], key: u16) -> Vec<u8> {
    let mut state = key;
    data.iter()
        .map(|&b| {
            let [lo, _] = state.to_le_bytes();
            state = lfsr_step(state);
            b ^ lo
        })
        .collect()
}

/// JieLi SFC: 32-byte ENC blocks, each keyed with `key ^ (((base + at) >> 2) as u16)`.
pub fn jl_sfc(data: &[u8], key: u16, base: usize) -> Vec<u8> {
    (0..data.len())
        .step_by(SFC_BLOCK)
        .flat_map(|at| {
            let block_key = key ^ ((base.wrapping_add(at) >> SFC_OFFSET_SHIFT) as u16);
            let end = (at + SFC_BLOCK).min(data.len());
            jl_enc(&data[at..end], block_key)
        })
        .collect()
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn window(data: &[u8], at: usize, len: usize) -> &[u8] {
    let start = at.min(data.len());
    let end = start.saturating_add(len).min(data.len());
    &data[start..end]
}

fn ascii_name(bytes: &[u8]) -> String {
    let raw = bytes.split(|&b| b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(raw).into_owned()
}

#[derive(Debug, Clone)]
pub struct UfwImage {
    pub data: Vec<u8>,
    pub format: UfwFormat,
    pub hdr_key: u16,
    pub hdr_crc: u16,
    pub list_crc: u16,
    pub size: u32,
    pub count: u16,
    pub f0a: u16,
    pub f0c: u32,
    pub chip: String,
    pub hdr_ok: bool,
    pub list_ok: bool,
    pub entries: Vec<UfwEntry>,
    pub chipkey: Option<u16>,
}

impl UfwImage {
    /// Parses a `.ufw` (or `.fw` if header key is non-`0xFFFF`) firmware container.
    pub fn parse(data: Vec<u8>, explicit_key: Option<u16>) -> Result<Self, UfwError> {
        if data.len() < HEADER_LEN {
            return Err(UfwError::FileTooSmall(data.len()));
        }

        if let Some(key) = explicit_key {
            let fmt = if key == ENC_DEFAULT_KEY {
                UfwFormat::Ufw
            } else {
                UfwFormat::Fw
            };
            let mut img = Self::with_key(data, key, fmt)?;
            if !img.hdr_ok {
                return Err(UfwError::InvalidHeader {
                    tried: vec![format!("0x{key:04X}")],
                });
            }
            img.chipkey = match fmt {
                UfwFormat::Ufw => img.find_chipkey(),
                UfwFormat::Fw => Some(key),
            };
            img.refresh_entry_crcs();
            return Ok(img);
        }

        // Default `.ufw` probe (`0xFFFF`).
        let mut img = Self::with_key(data.clone(), ENC_DEFAULT_KEY, UfwFormat::Ufw)?;
        if img.hdr_ok {
            img.chipkey = img.find_chipkey();
            img.refresh_entry_crcs();
            return Ok(img);
        }

        // Fall back to `.fw` key search (known keys first, then full 16-bit space).
        for &k in KNOWN_KEY_GROUPS {
            if let Ok(mut candidate) = Self::with_key(data.clone(), k, UfwFormat::Fw) {
                if candidate.hdr_ok {
                    candidate.chipkey = Some(k);
                    candidate.refresh_entry_crcs();
                    return Ok(candidate);
                }
            }
        }
        for k in 0..=u16::MAX {
            let head = jl_enc(window(&data, 0, HEADER_LEN), k);
            if u16_at(&head, HDR_CRC_AT) == Some(crc16_xmodem(&head[HDR_CRC_COVERS..])) {
                let mut candidate = Self::with_key(data, k, UfwFormat::Fw)?;
                if candidate.hdr_ok && candidate.list_ok {
                    candidate.chipkey = Some(k);
                    candidate.refresh_entry_crcs();
                    return Ok(candidate);
                }
                return Err(UfwError::InvalidHeader {
                    tried: vec!["0xFFFF".into(), "0x4317".into(), "0x86E1".into()],
                });
            }
        }

        Err(UfwError::InvalidHeader {
            tried: vec!["0xFFFF".into(), "0x4317".into(), "0x86E1".into(), "0x0000..=0xFFFF".into()],
        })
    }

    fn with_key(data: Vec<u8>, hdr_key: u16, format: UfwFormat) -> Result<Self, UfwError> {
        let head = jl_enc(window(&data, 0, HEADER_LEN), hdr_key);
        if head.len() < HEADER_LEN {
            return Err(UfwError::Truncated {
                what: "header",
                len: head.len(),
            });
        }
        let hdr_crc = u16_at(&head, HDR_CRC_AT).unwrap();
        let list_crc = u16_at(&head, LIST_CRC_AT).unwrap();
        let size = u32_at(&head, SIZE_AT).unwrap();
        let count = u16_at(&head, COUNT_AT).unwrap();
        let f0a = u16_at(&head, F0A_AT).unwrap();
        let f0c = u32_at(&head, F0C_AT).unwrap();
        let chip = ascii_name(&head[CHIP_AT..CHIP_AT + CHIP_LEN]);
        let hdr_ok = crc16_xmodem(&head[HDR_CRC_COVERS..]) == hdr_crc;

        let table_len = usize::from(count).saturating_mul(ENTRY_LEN);
        let table = window(&data, HEADER_LEN, table_len);
        let list_ok = table.len() == table_len && crc16_xmodem(table) == list_crc;

        let mut entries = Vec::new();
        for chunk in table.chunks(ENTRY_LEN) {
            if chunk.len() < ENTRY_LEN {
                return Err(UfwError::Truncated {
                    what: "entry",
                    len: chunk.len(),
                });
            }
            let plain = jl_enc(chunk, hdr_key);
            entries.push(UfwEntry {
                kind: u16_at(&plain, KIND_AT).unwrap(),
                index: u16_at(&plain, INDEX_AT).unwrap(),
                crc: u16_at(&plain, ENTRY_CRC_AT).unwrap(),
                offset: u32_at(&plain, OFFSET_AT).unwrap(),
                size: u32_at(&plain, ENTRY_SIZE_AT).unwrap(),
                padded: u32_at(&plain, PADDED_AT).unwrap(),
                name: ascii_name(&plain[NAME_AT..NAME_AT + NAME_LEN]),
                crc_ok: false,
            });
        }

        Ok(Self {
            data,
            format,
            hdr_key,
            hdr_crc,
            list_crc,
            size,
            count,
            f0a,
            f0c,
            chip,
            hdr_ok,
            list_ok,
            entries,
            chipkey: None,
        })
    }

    pub fn raw_entry(&self, entry: &UfwEntry) -> &[u8] {
        window(&self.data, entry.offset as usize, entry.size as usize)
    }

    /// Recovers the 16-bit chip key from `isd_config.ini` (`kind == 0x34`), whose first 32
    /// plaintext bytes are `'#'`.
    pub fn find_chipkey(&self) -> Option<u16> {
        let cfg = self.entries.iter().find(|e| e.kind == ISD_CONFIG_TYPE)?;
        let raw = window(&self.data, cfg.offset as usize, SFC_BLOCK);
        if raw.len() < SFC_BLOCK {
            return None;
        }
        let shift = (cfg.offset >> SFC_OFFSET_SHIFT) as u16;
        // Try common key groups first for instant return, then full 16-bit scan.
        for &k in KNOWN_KEY_GROUPS {
            if jl_enc(raw, k ^ shift) == ISD_PLAINTEXT_HEAD {
                return Some(k);
            }
        }
        (0..=u16::MAX).find(|&k| jl_enc(raw, k ^ shift) == ISD_PLAINTEXT_HEAD)
    }

    /// Returns the decrypted plaintext of an entry (or raw bytes for flash-type entries in `.ufw`).
    pub fn plain_entry(&self, entry: &UfwEntry) -> Vec<u8> {
        let raw = self.raw_entry(entry);
        match self.format {
            UfwFormat::Ufw => {
                if FLASH_TYPES.contains(&entry.kind) {
                    raw.to_vec()
                } else if let Some(key) = self.chipkey {
                    jl_sfc(raw, key, entry.offset as usize)
                } else {
                    raw.to_vec()
                }
            }
            UfwFormat::Fw => {
                if entry.kind == ISD_CONFIG_TYPE {
                    if let Some(key) = self.chipkey {
                        jl_sfc(raw, key, 0)
                    } else {
                        raw.to_vec()
                    }
                } else {
                    raw.to_vec()
                }
            }
        }
    }

    fn refresh_entry_crcs(&mut self) {
        for i in 0..self.entries.len() {
            let entry = self.entries[i].clone();
            let ok = match self.format {
                UfwFormat::Ufw => crc16_xmodem(&self.plain_entry(&entry)) == entry.crc,
                UfwFormat::Fw => {
                    let padded = window(&self.data, entry.offset as usize, entry.padded as usize);
                    crc16_xmodem(padded) == entry.crc
                }
            };
            self.entries[i].crc_ok = ok;
        }
    }

    /// Returns `(name, raw_flash_bytes)` for every flash-type entry in the container.
    pub fn flash_entries(&self) -> Vec<(&str, &[u8])> {
        self.entries
            .iter()
            .filter(|e| FLASH_TYPES.contains(&e.kind))
            .map(|e| (e.name.as_str(), self.raw_entry(e)))
            .collect()
    }

    /// Writes each decrypted entry to `out_dir/NN_name`.
    pub fn extract_to(&self, out_dir: &Path) -> Result<Vec<PathBuf>, UfwError> {
        fs::create_dir_all(out_dir).map_err(|e| UfwError::Io {
            path: out_dir.display().to_string(),
            err: e.to_string(),
        })?;
        let mut written = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let base = entry
                .name
                .split('/')
                .rfind(|p| !p.is_empty() && *p != ".")
                .unwrap_or("unnamed");
            let dest = out_dir.join(format!("{:02}_{base}", entry.index));
            fs::write(&dest, self.plain_entry(entry)).map_err(|e| UfwError::Io {
                path: dest.display().to_string(),
                err: e.to_string(),
            })?;
            written.push(dest);
        }
        Ok(written)
    }
}

/// Inspects a `.ufw` or `.fw` container and returns its structured metadata.
pub fn inspect_ufw(bytes: &[u8], explicit_key: Option<u16>) -> Result<UfwInspection, UfwError> {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let img = UfwImage::parse(bytes.to_vec(), explicit_key)?;
    Ok(UfwInspection {
        size_bytes: bytes.len(),
        sha256,
        format: img.format,
        header_key_hex: format!("0x{:04X}", img.hdr_key),
        header_key: img.hdr_key,
        chip_key: img.chipkey,
        chip_key_hex: img.chipkey.map(|k| format!("0x{k:04X}")),
        hdr_crc_stored: img.hdr_crc,
        hdr_crc_ok: img.hdr_ok,
        list_crc_stored: img.list_crc,
        list_crc_ok: img.list_ok,
        declared_size: img.size,
        chip_name: img.chip,
        entries: img.entries,
    })
}

/// Re-keys the `isd_config.ini` chip key inside a `.ufw` container (or the header/entry-table
/// key in a `.fw` container) from `from_key` to `to_key`, updating CRCs cleanly.
pub fn rekey_ufw(bytes: &[u8], from_key: u16, to_key: u16) -> Result<Vec<u8>, UfwError> {
    if bytes.len() < HEADER_LEN {
        return Err(UfwError::FileTooSmall(bytes.len()));
    }
    let img = UfwImage::parse(bytes.to_vec(), None)?;
    let mut out = bytes.to_vec();

    match img.format {
        UfwFormat::Ufw => {
            // Re-encrypt all non-flash entries (such as `isd_config.ini`) from `from_key` to `to_key`.
            let found_key = img.chipkey.ok_or(UfwError::MissingChipKey)?;
            if found_key != from_key {
                return Err(UfwError::InvalidHeader {
                    tried: vec![format!("0x{from_key:04X} (found 0x{found_key:04X})")],
                });
            }
            for entry in &img.entries {
                if FLASH_TYPES.contains(&entry.kind) {
                    continue;
                }
                let off = entry.offset as usize;
                let sz = entry.size as usize;
                if off + sz <= out.len() {
                    let plain = jl_sfc(&out[off..off + sz], from_key, off);
                    let re_enc = jl_sfc(&plain, to_key, off);
                    out[off..off + sz].copy_from_slice(&re_enc);
                }
            }
        }
        UfwFormat::Fw => {
            if img.hdr_key != from_key {
                return Err(UfwError::InvalidHeader {
                    tried: vec![format!("0x{from_key:04X} (found 0x{:04X})", img.hdr_key)],
                });
            }
            let mut head = jl_enc(&out[..HEADER_LEN], from_key);
            let table_len = usize::from(img.count).saturating_mul(ENTRY_LEN);
            if HEADER_LEN + table_len > out.len() {
                return Err(UfwError::Truncated {
                    what: "entry table",
                    len: out.len(),
                });
            }
            let mut plain_table = Vec::with_capacity(table_len);
            for chunk in out[HEADER_LEN..HEADER_LEN + table_len].chunks(ENTRY_LEN) {
                plain_table.extend_from_slice(&jl_enc(chunk, from_key));
            }
            let mut enc_table = Vec::with_capacity(table_len);
            for chunk in plain_table.chunks(ENTRY_LEN) {
                enc_table.extend_from_slice(&jl_enc(chunk, to_key));
            }
            let new_list_crc = crc16_xmodem(&enc_table);
            head[LIST_CRC_AT..LIST_CRC_AT + 2].copy_from_slice(&new_list_crc.to_le_bytes());
            let new_hdr_crc = crc16_xmodem(&head[HDR_CRC_COVERS..]);
            head[HDR_CRC_AT..HDR_CRC_AT + 2].copy_from_slice(&new_hdr_crc.to_le_bytes());

            out[..HEADER_LEN].copy_from_slice(&jl_enc(&head, to_key));
            out[HEADER_LEN..HEADER_LEN + table_len].copy_from_slice(&enc_table);

            for entry in &img.entries {
                if entry.kind == ISD_CONFIG_TYPE {
                    let off = entry.offset as usize;
                    let sz = entry.size as usize;
                    if off + sz <= out.len() {
                        let plain = jl_sfc(&out[off..off + sz], from_key, 0);
                        out[off..off + sz].copy_from_slice(&jl_sfc(&plain, to_key, 0));
                    }
                }
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
pub(crate) fn build_synthetic_ufw_for_test(chip_key: u16, chip: &str, flash_payload: &[u8]) -> Vec<u8> {
    let isd_plain = b"################################\nCHIP=AC695X\n".to_vec();
    let e0_off = HEADER_LEN + 2 * ENTRY_LEN;
    let e0_padded = ((isd_plain.len() + SFC_BLOCK - 1) / SFC_BLOCK) * SFC_BLOCK;
    let e1_off = e0_off + e0_padded;
    let total_size = e1_off + flash_payload.len();

    let mut out = vec![0u8; total_size];

    let isd_enc = jl_sfc(&isd_plain, chip_key, e0_off);
    out[e0_off..e0_off + isd_enc.len()].copy_from_slice(&isd_enc);
    out[e1_off..e1_off + flash_payload.len()].copy_from_slice(flash_payload);

    let make_entry = |kind: u16, idx: u16, crc: u16, off: u32, sz: u32, pad: u32, name: &[u8]| {
        let mut e = vec![0u8; ENTRY_LEN];
        e[KIND_AT..KIND_AT + 2].copy_from_slice(&kind.to_le_bytes());
        e[INDEX_AT..INDEX_AT + 2].copy_from_slice(&idx.to_le_bytes());
        e[ENTRY_CRC_AT..ENTRY_CRC_AT + 2].copy_from_slice(&crc.to_le_bytes());
        e[OFFSET_AT..OFFSET_AT + 4].copy_from_slice(&off.to_le_bytes());
        e[ENTRY_SIZE_AT..ENTRY_SIZE_AT + 4].copy_from_slice(&sz.to_le_bytes());
        e[PADDED_AT..PADDED_AT + 4].copy_from_slice(&pad.to_le_bytes());
        let nlen = name.len().min(NAME_LEN);
        e[NAME_AT..NAME_AT + nlen].copy_from_slice(&name[..nlen]);
        jl_enc(&e, ENC_DEFAULT_KEY)
    };

    let t0 = make_entry(
        ISD_CONFIG_TYPE,
        0,
        crc16_xmodem(&isd_plain),
        e0_off as u32,
        isd_plain.len() as u32,
        e0_padded as u32,
        b"isd_config.ini",
    );
    let t1 = make_entry(
        APP_FLASH_TYPE,
        1,
        crc16_xmodem(flash_payload),
        e1_off as u32,
        flash_payload.len() as u32,
        flash_payload.len() as u32,
        b"flash.bin",
    );

    let mut table = Vec::with_capacity(2 * ENTRY_LEN);
    table.extend_from_slice(&t0);
    table.extend_from_slice(&t1);
    out[HEADER_LEN..HEADER_LEN + table.len()].copy_from_slice(&table);

    let mut head = vec![0u8; HEADER_LEN];
    head[LIST_CRC_AT..LIST_CRC_AT + 2].copy_from_slice(&crc16_xmodem(&table).to_le_bytes());
    head[SIZE_AT..SIZE_AT + 4].copy_from_slice(&(total_size as u32).to_le_bytes());
    head[COUNT_AT..COUNT_AT + 2].copy_from_slice(&2u16.to_le_bytes());
    let cb = chip.as_bytes();
    head[CHIP_AT..CHIP_AT + cb.len().min(CHIP_LEN)].copy_from_slice(&cb[..cb.len().min(CHIP_LEN)]);
    let hcrc = crc16_xmodem(&head[HDR_CRC_COVERS..]);
    head[HDR_CRC_AT..HDR_CRC_AT + 2].copy_from_slice(&hcrc.to_le_bytes());
    out[..HEADER_LEN].copy_from_slice(&jl_enc(&head, ENC_DEFAULT_KEY));

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ufw_inspect_chipkey_and_rekey_round_trip() {
        let flash = vec![0x5A; 256];
        let legacy = build_synthetic_ufw_for_test(0x4317, "AC695X", &flash);

        let info = inspect_ufw(&legacy, None).expect("parse UFW and recover chip key 0x4317");
        assert_eq!(info.format, UfwFormat::Ufw);
        assert!(info.hdr_crc_ok);
        assert!(info.list_crc_ok);
        assert_eq!(info.chip_key, Some(0x4317));
        assert_eq!(info.chip_name, "AC695X");
        assert!(info.entries.iter().all(|e| e.crc_ok));

        let rekeyed = rekey_ufw(&legacy, 0x4317, 0x86E1).expect("rekey 0x4317 -> 0x86E1");
        let info2 = inspect_ufw(&rekeyed, None).expect("parse rekeyed UFW and recover 0x86E1");
        assert_eq!(info2.chip_key, Some(0x86E1));
        assert!(info2.entries.iter().all(|e| e.crc_ok));
    }

    #[test]
    fn ufw_rejects_corrupted_header() {
        let mut bad = vec![0u8; HEADER_LEN + 64];
        bad[0] = 0x12;
        assert!(inspect_ufw(&bad, Some(ENC_DEFAULT_KEY)).is_err());
    }
}
