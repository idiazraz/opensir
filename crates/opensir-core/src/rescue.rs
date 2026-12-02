//! Rescue (BR23 UBOOT mass-storage) planning: bank-head parsing and the write guard.
//!
//! Physical layout of a G7 Pro controller (1 MB SPI flash, EOFFSET 0x10):
//! - `0x00000` / `0x01000` / `0x10000`: copies of the image flash header (plaintext `EOFFSET` at 0xFC9)
//! - `0x11000`, `0x86000`: app banks (logical `app_dir_head` / `app_dir_head2` + EOFFSET shift)
//! - `0xFC000..`: VM, BTIF, key_mac/calibration: never written here

use crate::jieli::{eoffset_shift, image_eoffset, parse_flash_head, FLASH_HEAD_KEY, FLASH_HEAD_LEN, PROTECTED_FROM, SECTOR};
use crate::ufw::{crc16_xmodem, jl_enc};
use serde::Serialize;

pub const BANK_HEAD_LEN: usize = 0x20;

/// Decrypted 32-byte app bank head: `[0..2]` CRC16 of `[2..32]`, `[4..6]` CRC16 of the data,
/// `[8..12]` data length. Data starts right after the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct BankHead {
    pub data_crc: u16,
    pub len: u32,
}

pub fn parse_bank_head(raw: &[u8]) -> Option<BankHead> {
    let h = jl_enc(raw.get(..BANK_HEAD_LEN)?, FLASH_HEAD_KEY);
    let le16 = |at: usize| u16::from_le_bytes([h[at], h[at + 1]]);
    (le16(0) == crc16_xmodem(&h[2..])).then(|| BankHead {
        data_crc: le16(4),
        len: u32::from_le_bytes([h[8], h[9], h[10], h[11]]),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Bank {
    pub addr: u32,
    pub head: Option<BankHead>,
    /// Head CRC and data CRC both match: the bootloader can run this bank.
    pub valid: bool,
}

impl Bank {
    /// Bytes this bank occupies when valid (head + data).
    pub fn span(&self) -> u32 {
        self.head.map_or(BANK_HEAD_LEN as u32, |h| BANK_HEAD_LEN as u32 + h.len)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FlashLayout {
    pub eoffset: u8,
    pub banks: Vec<Bank>,
}

fn bank_at(flash: &[u8], addr: u32) -> Bank {
    let at = addr as usize;
    let head = flash.get(at..).and_then(parse_bank_head);
    let valid = head.is_some_and(|h| {
        let start = at + BANK_HEAD_LEN;
        flash
            .get(start..start + h.len as usize)
            .is_some_and(|d| crc16_xmodem(d) == h.data_crc)
    });
    Bank { addr, head, valid }
}

/// Reads the layout of a full physical dump from the header copy at physical 0.
pub fn layout(flash: &[u8]) -> Result<FlashLayout, String> {
    let head = parse_flash_head(flash.get(..FLASH_HEAD_LEN).ok_or("dump too short")?, 0, 0)
        .map_err(|e| e.to_string())?;
    if !head.header_ok {
        return Err("flash header at physical 0 fails its CRC".into());
    }
    let (_, eoffset) = image_eoffset(flash).ok_or("flash header has no EOFFSET field")?;
    let shift = eoffset_shift(eoffset).ok_or_else(|| format!("unsupported EOFFSET 0x{eoffset:02X}"))?;
    let banks = ["app_dir_head", "app_dir_head2"]
        .iter()
        .filter_map(|n| head.addr(n))
        .map(|a| bank_at(flash, a + shift))
        .collect();
    Ok(FlashLayout { eoffset, banks })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RescuePlan {
    /// 4 KB-aligned sector addresses whose contents change.
    pub sectors: Vec<u32>,
    /// Full flash image after the write; sector contents come from here.
    #[serde(skip)]
    pub after: Vec<u8>,
    pub before: FlashLayout,
    pub after_layout: FlashLayout,
}

/// Plans writing `data` at physical `addr` on top of a verified full `backup`.
///
/// Refuses when the write reaches the protected tail (`0xFC000..`), changes a bank that is
/// valid now, breaks the header at physical 0, or turns a bootable flash unbootable.
/// A flash with no valid bank may be repaired in several steps.
pub fn plan_rescue_write(backup: &[u8], addr: u32, data: &[u8]) -> Result<RescuePlan, String> {
    let end = u64::from(addr) + data.len() as u64;
    if data.is_empty() || end > u64::from(PROTECTED_FROM) || end > backup.len() as u64 {
        return Err(format!(
            "write 0x{addr:X}..0x{end:X} must be non-empty and end at or below 0x{PROTECTED_FROM:X}"
        ));
    }
    let before = layout(backup)?;
    let mut after = backup.to_vec();
    after[addr as usize..end as usize].copy_from_slice(data);
    let after_layout = layout(&after).map_err(|e| format!("after this write: {e}"))?;

    for b in before.banks.iter().filter(|b| b.valid) {
        let r = b.addr as usize..(b.addr + b.span()) as usize;
        if backup[r.clone()] != after[r] {
            return Err(format!("write changes the valid bank at 0x{:X}", b.addr));
        }
    }
    let bootable = |l: &FlashLayout| l.banks.iter().any(|b| b.valid);
    if bootable(&before) && !bootable(&after_layout) {
        return Err("after this write no bank would be valid (device would not boot)".into());
    }

    let first = addr & !(SECTOR - 1);
    let sectors = (first..end as u32)
        .step_by(SECTOR as usize)
        .filter(|&s| {
            let r = s as usize..(s + SECTOR) as usize;
            backup[r.clone()] != after[r]
        })
        .collect();
    Ok(RescuePlan { sectors, after, before, after_layout })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: usize = 0x10_0000;

    fn bank_head(data: &[u8]) -> Vec<u8> {
        let mut h = vec![0xFFu8; BANK_HEAD_LEN];
        h[2..4].fill(0);
        h[4..6].copy_from_slice(&crc16_xmodem(data).to_le_bytes());
        h[6..8].fill(0);
        h[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let c = crc16_xmodem(&h[2..]);
        h[..2].copy_from_slice(&c.to_le_bytes());
        jl_enc(&h, FLASH_HEAD_KEY)
    }

    /// Synthetic G7 Pro-like dump: header at 0, EOFFSET 0x10, banks at 0x11000 / 0x86000.
    fn dump(bank1_ok: bool, bank2_ok: bool) -> Vec<u8> {
        let mut f = vec![0xFFu8; MB];
        let mut hdr = vec![0u8; 32];
        hdr[8..12].copy_from_slice(&0xFF000u32.to_le_bytes());
        hdr[13] = 0x10;
        let c = crc16_xmodem(&hdr[2..]);
        hdr[..2].copy_from_slice(&c.to_le_bytes());
        f[..32].copy_from_slice(&jl_enc(&hdr, FLASH_HEAD_KEY));
        for (i, (a, n)) in [(0x1000u32, &b"app_dir_head"[..]), (0x76000, &b"app_dir_head2"[..])].into_iter().enumerate() {
            let mut e = vec![0u8; 32];
            e[8..12].copy_from_slice(&a.to_le_bytes());
            e[16..16 + n.len()].copy_from_slice(n);
            f[32 * (i + 1)..32 * (i + 2)].copy_from_slice(&jl_enc(&e, FLASH_HEAD_KEY));
        }
        f[0xFC9..0xFD1].copy_from_slice(b"EOFFSET\0");
        f[0xFD1..0xFD5].copy_from_slice(&0x10u32.to_le_bytes());
        for (bank, ok) in [(0x11000usize, bank1_ok), (0x86000, bank2_ok)] {
            let data: Vec<u8> = (0..0x5000u32).map(|i| (i * 7 + bank as u32) as u8).collect();
            f[bank..bank + 0x20].copy_from_slice(&bank_head(&data));
            f[bank + 0x20..bank + 0x20 + data.len()].copy_from_slice(&data);
            if !ok {
                f[bank + 0x100] ^= 0xFF;
            }
        }
        f
    }

    #[test]
    fn bank_head_and_layout() {
        let f = dump(true, false);
        let l = layout(&f).unwrap();
        assert_eq!(l.eoffset, 0x10);
        assert_eq!(l.banks.iter().map(|b| (b.addr, b.valid)).collect::<Vec<_>>(), [(0x11000, true), (0x86000, false)]);
        assert_eq!(l.banks[0].head.unwrap().len, 0x5000);
        assert!(parse_bank_head(&[0u8; 32]).is_none());
    }

    #[test]
    fn repairs_broken_bank_by_sector() {
        // 2026-12-02 recovery shape: bank 1 head fine, data clobbered; restore its bytes.
        let good = dump(true, false);
        let mut broken = good.clone();
        broken[0x13000..0x14000].fill(0xAA);
        let plan = plan_rescue_write(&broken, 0x12000, &good[0x12000..0x16000]).unwrap();
        assert_eq!(plan.sectors, [0x13000]);
        assert!(plan.after_layout.banks[0].valid);
    }

    #[test]
    fn guard_refusals() {
        let f = dump(true, false);
        // The brick: writing over a valid bank.
        assert!(plan_rescue_write(&f, 0x12000, &[0u8; 0x100]).unwrap_err().contains("valid bank"));
        // Protected tail and out of range.
        assert!(plan_rescue_write(&f, 0xFC000, &[0u8; 1]).is_err());
        assert!(plan_rescue_write(&f, 0xFB000, &[0u8; 0x1001]).is_err());
        assert!(plan_rescue_write(&f, 0, &[]).is_err());
        // Header destroyed.
        assert!(plan_rescue_write(&f, 0, &[0u8; 0x20]).unwrap_err().contains("after this write"));
        // Already-dead flash: intermediate repair steps are allowed.
        let dead = dump(false, false);
        assert!(plan_rescue_write(&dead, 0x90000, &[0u8; 4]).is_ok());
        // Writing the invalid bank 2 area is fine while bank 1 stays valid.
        assert_eq!(plan_rescue_write(&f, 0x90000, &[0u8; 4]).unwrap().sectors, [0x90000]);
    }
}
