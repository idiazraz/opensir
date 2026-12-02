//! JieLi AC695X-over-Xbox-GIP upgrade protocol (`JSUD` packets, `C0..CB` commands,
//! `4A`/`4C` fragmentation, `FlashHead` directory, and dual-bank safe flash planner).
//!
//! Protocol specification credited to the public-domain (Unlicense) `xsyetopz/gamesir-fw`
//! project (`docs/jieli-gip-protocol.md`).

use crate::ufw::{crc16_xmodem, jl_enc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const PACKET_LEN: usize = 0x200;
pub const MAGIC: [u8; 4] = *b"JSUD";
pub const TOOL_ID: u16 = 0x1011;
pub const SDK_ID: [u8; 4] = *b"HJX1";

const HEAD_CRC_AT: usize = 4;
const VERSION_AT: usize = 6;
const VERSION: u16 = 1;
const BODY_CRC_AT: usize = 8;
const BODY_LEN_AT: usize = 10;
const TAG_AT: usize = 12;
pub const BODY_AT: usize = 0x10;
const MAX_BODY: usize = PACKET_LEN - BODY_AT;

pub const FRAG_CMD: u8 = 0x4A;
pub const ACK_CMD: u8 = 0x4C;
pub const FRAG_TOTAL: u8 = 10;
pub const FRAG_DATA: usize = 0x34;
const FRAG_HEAD: usize = 4;
pub const FRAG_LEN: usize = FRAG_HEAD + FRAG_DATA;
pub const OUT_PREFIX: [u8; 4] = [0xF0, 0x00, 0x00, 0x00];
pub const REPLY_MARK: u8 = 0xF1;
pub const GIP_VENDOR_CMD: u8 = 0x0F;
pub const GIP_FLAGS: u8 = 0x00;
pub const GIP_POWER_ON: [u8; 5] = [0x05, 0x20, 0x00, 0x01, 0x00];
pub const GIP_NEEDS_ACK: u8 = 0x10;
const GIP_ACK_CMD: u8 = 0x01;
const GIP_INTERNAL: u8 = 0x20;
const GIP_ACK_LEN: u8 = 0x09;
const LEN_CONTINUES: u8 = 0x80;
const REPLY_PREFIX_LEN: usize = 4;

pub const C0_HANDSHAKE: u8 = 0xC0;
pub const C1_QUERY: u8 = 0xC1;
pub const C2_RESULT: u8 = 0xC2;
pub const C3_ERASE: u8 = 0xC3;
pub const C4_WRITE: u8 = 0xC4;
pub const C5_CRC: u8 = 0xC5;
pub const CA_RESET: u8 = 0xCA;
pub const CB_RANGE: u8 = 0xCB;

pub const REPLY_HANDSHAKE: u32 = 1;
pub const REPLY_STATUS: u32 = 2;
pub const STATUS_OK: i32 = 0;
pub const STATUS_KEY_MISMATCH: i32 = -3;
pub const RAND_LEN: usize = 16;
pub const MAX_WRITE: usize = 0x100;
pub const PAGE: u32 = 0x100;
pub const SECTOR: u32 = 0x1000;
pub const BLOCK: u32 = 0x10000;

pub const FLASH_HEAD_KEY: u16 = 0xFFFF;
pub const FLASH_HEAD_LEN: usize = 0x100;
pub const ERASED_BYTE: u8 = 0xFF;
pub const KILL_LEN: usize = 0x20;

const ERASE_UNITS: [(u32, u8); 3] = [(PAGE, 1), (SECTOR, 2), (BLOCK, 3)];
const FIELDS_AT: usize = 4;
const FIXED_BODY_LEN: usize = 0x18;
const C4_CRC_AT: usize = 0x0A;
const C4_LEN_AT: usize = 0x0C;
const C4_DATA_AT: usize = 0x10;

const REPLY_TYPE_AT: usize = BODY_AT;
const STATUS_AT: usize = BODY_AT + FIELDS_AT;
const REPLY_DATA_AT: usize = STATUS_AT + 4;
const PAD_RAND_AT: usize = 0x1C;
const WORD_AT: usize = 0x1C;
const EXTRA_AT: usize = 0x28;
const EXTRA_LEN: usize = 16;
const MODE_AT: usize = REPLY_DATA_AT + FLASH_HEAD_LEN + 2;
const EOFFSET_AT: usize = MODE_AT + 1;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("invalid protocol argument: {0}")]
    Invalid(String),
    #[error("bad JieLi packet: {0}")]
    BadPacket(String),
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn i32_at(data: &[u8], at: usize) -> Option<i32> {
    data.get(at..at + 4)
        .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn window(data: &[u8], at: usize, len: usize) -> &[u8] {
    let s = at.min(data.len());
    let e = s.saturating_add(len).min(data.len());
    &data[s..e]
}

fn put(dst: &mut [u8], at: usize, src: &[u8]) {
    if at < dst.len() {
        let len = src.len().min(dst.len() - at);
        dst[at..at + len].copy_from_slice(&src[..len]);
    }
}

pub fn new_tag() -> u32 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let [a, b, c, d, ..] = millis.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// Frames `body` into a 512-byte `JSUD` packet and ENC-scrambles it with `key`.
pub fn build_packet(body: &[u8], key: u16, tag: Option<u32>) -> Result<Vec<u8>, ProtocolError> {
    let len = u16::try_from(body.len())
        .ok()
        .filter(|&n| usize::from(n) <= MAX_BODY)
        .ok_or_else(|| ProtocolError::Invalid(format!("body {} bytes exceeds {MAX_BODY}", body.len())))?;
    let mut pkt = vec![0u8; PACKET_LEN];
    put(&mut pkt, BODY_AT, body);
    put(&mut pkt, VERSION_AT, &VERSION.to_le_bytes());
    put(&mut pkt, BODY_CRC_AT, &crc16_xmodem(body).to_le_bytes());
    put(&mut pkt, BODY_LEN_AT, &len.to_le_bytes());
    put(&mut pkt, TAG_AT, &tag.unwrap_or_else(new_tag).to_le_bytes());
    put(&mut pkt, 0, &MAGIC);
    let head_crc = crc16_xmodem(&pkt[VERSION_AT..BODY_AT]);
    put(&mut pkt, HEAD_CRC_AT, &head_crc.to_le_bytes());
    Ok(jl_enc(&pkt, key))
}

/// Descrambles a 512-byte `JSUD` packet with `key` and verifies magic, version, and CRCs.
pub fn unscramble_packet(pkt: &[u8], key: u16) -> Result<Vec<u8>, ProtocolError> {
    if pkt.len() < PACKET_LEN {
        return Err(ProtocolError::BadPacket(format!(
            "{} bytes, need {PACKET_LEN}",
            pkt.len()
        )));
    }
    let plain = jl_enc(&pkt[..PACKET_LEN], key);
    if plain[..4] != MAGIC {
        return Err(ProtocolError::BadPacket(format!(
            "magic {:02X?} != JSUD (wrong session key?)",
            &plain[..4]
        )));
    }
    let header_ok = u16_at(&plain, HEAD_CRC_AT) == Some(crc16_xmodem(&plain[VERSION_AT..BODY_AT]));
    if !header_ok || u16_at(&plain, VERSION_AT) != Some(VERSION) {
        return Err(ProtocolError::BadPacket("header CRC or version mismatch".into()));
    }
    let blen = u16_at(&plain, BODY_LEN_AT).map_or(usize::MAX, usize::from);
    if blen > MAX_BODY
        || u16_at(&plain, BODY_CRC_AT) != Some(crc16_xmodem(&plain[BODY_AT..BODY_AT + blen]))
    {
        return Err(ProtocolError::BadPacket("body CRC mismatch".into()));
    }
    Ok(plain)
}

/// Searches all 16-bit ENC keys for one that descrambles `pkt` cleanly.
pub fn find_packet_key(pkt: &[u8]) -> Option<u16> {
    if pkt.len() < PACKET_LEN {
        return None;
    }
    (0..=u16::MAX)
        .filter(|&k| jl_enc(&pkt[..4], k) == MAGIC)
        .find(|&k| unscramble_packet(pkt, k).is_ok())
}

pub fn packet_tag(plain: &[u8]) -> Result<u32, ProtocolError> {
    u32_at(plain, TAG_AT).ok_or_else(|| ProtocolError::BadPacket("packet too short for tag".into()))
}

/// Splits a 512-byte packet into ten 56-byte `4A 0A idx len data[52]` fragments.
pub fn fragments(pkt: &[u8]) -> Vec<[u8; FRAG_LEN]> {
    (1..=FRAG_TOTAL)
        .zip((0..).step_by(FRAG_DATA))
        .map(|(idx, at)| {
            let chunk = window(pkt, at, FRAG_DATA);
            let len = u8::try_from(chunk.len()).unwrap_or(u8::MAX);
            let mut frag = [0u8; FRAG_LEN];
            put(&mut frag, 0, &[FRAG_CMD, FRAG_TOTAL, idx, len]);
            put(&mut frag, FRAG_HEAD, chunk);
            frag
        })
        .collect()
}

pub fn is_ack(frag: &[u8], idx: u8) -> bool {
    frag.get(..3) == Some(&[ACK_CMD, FRAG_TOTAL, idx][..])
}

#[derive(Clone, Debug, Default)]
pub struct Reassembler {
    parts: HashMap<u8, Vec<u8>>,
    total: u8,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, frag: &[u8]) -> Option<Vec<u8>> {
        let &[cmd, total, idx, n, ref data @ ..] = frag else {
            return None;
        };
        if cmd != FRAG_CMD || idx == 0 || idx > total || usize::from(n) > data.len() {
            return None;
        }
        if total != self.total {
            self.parts.clear();
            self.total = total;
        }
        self.parts.insert(idx, data[..usize::from(n)].to_vec());
        if self.parts.len() < usize::from(total) {
            return None;
        }
        let pkt = (1..=total)
            .map(|i| self.parts.get(&i).map(Vec::as_slice))
            .collect::<Option<Vec<_>>>()?
            .concat();
        self.parts.clear();
        self.total = 0;
        Some(pkt)
    }
}

pub fn gip_wrap(frag: &[u8; FRAG_LEN], seq: u8, flags: u8) -> Vec<u8> {
    let len = u8::try_from(OUT_PREFIX.len() + FRAG_LEN).unwrap_or(u8::MAX);
    [&[GIP_VENDOR_CMD, flags, seq, len][..], &OUT_PREFIX, frag].concat()
}

pub fn gip_unwrap(msg: &[u8]) -> Option<(u8, u8, u8, &[u8])> {
    let &[cmd, flags, seq, len, ref rest @ ..] = msg else {
        return None;
    };
    if len & LEN_CONTINUES != 0 {
        return None;
    }
    Some((cmd, flags, seq, window(rest, 0, usize::from(len))))
}

pub const fn gip_ack(cmd: u8, flags: u8, seq: u8, len: u8) -> [u8; 13] {
    [
        GIP_ACK_CMD,
        GIP_INTERNAL,
        seq,
        GIP_ACK_LEN,
        0x00,
        cmd,
        flags & !GIP_NEEDS_ACK,
        len,
        0,
        0,
        0,
        0,
        0,
    ]
}

pub fn reply_fragment(payload: &[u8]) -> Option<&[u8]> {
    (payload.len() >= REPLY_PREFIX_LEN + FRAG_HEAD && payload.first() == Some(&REPLY_MARK))
        .then(|| window(payload, REPLY_PREFIX_LEN, FRAG_LEN))
}

fn fixed_body(cmd: u8, fields: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; FIXED_BODY_LEN];
    put(&mut body, 0, &[cmd]);
    put(&mut body, FIELDS_AT, fields);
    body
}

pub fn c0_handshake(host_rand: &[u8; RAND_LEN]) -> Vec<u8> {
    fixed_body(C0_HANDSHAKE, &[&SDK_ID[..], host_rand].concat())
}

pub fn derive_session_key(
    host_rand: &[u8; RAND_LEN],
    reply_plain: &[u8],
) -> Result<u16, ProtocolError> {
    let kind = u32_at(reply_plain, REPLY_TYPE_AT)
        .ok_or_else(|| ProtocolError::BadPacket("C0 reply too short".into()))?;
    let id = window(reply_plain, REPLY_DATA_AT, SDK_ID.len());
    if kind != REPLY_HANDSHAKE || id != SDK_ID {
        return Err(ProtocolError::BadPacket(format!(
            "not a handshake reply (type {kind}, id {:02X?})",
            id
        )));
    }
    Ok(crc16_xmodem(host_rand) ^ crc16_xmodem(window(reply_plain, PAD_RAND_AT, RAND_LEN)))
}

pub fn c1_query(chip_key: u16) -> Vec<u8> {
    fixed_body(C1_QUERY, &chip_key.to_le_bytes())
}

pub fn c2_result() -> Vec<u8> {
    fixed_body(C2_RESULT, &[])
}

pub fn c3_erase(addr: u32, unit: u32) -> Result<Vec<u8>, ProtocolError> {
    let (_, code) = ERASE_UNITS
        .iter()
        .find(|&&(sz, _)| sz == unit)
        .ok_or_else(|| ProtocolError::Invalid(format!("erase unit 0x{unit:X} not supported")))?;
    Ok(fixed_body(
        C3_ERASE,
        &[&addr.to_le_bytes()[..], &[*code]].concat(),
    ))
}

pub fn c4_write(addr: u32, data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if data.is_empty() || data.len() > MAX_WRITE {
        return Err(ProtocolError::Invalid("write chunk must be 1..=256 bytes".into()));
    }
    let mut body = vec![0u8; data.len() + FIXED_BODY_LEN];
    put(&mut body, 0, &[C4_WRITE]);
    put(&mut body, FIELDS_AT, &addr.to_le_bytes());
    put(&mut body, C4_CRC_AT, &crc16_xmodem(data).to_le_bytes());
    put(&mut body, C4_LEN_AT, &(data.len() as u32).to_le_bytes());
    put(&mut body, C4_DATA_AT, data);
    Ok(body)
}

pub fn c5_crc(addr: u32, length: u32) -> Vec<u8> {
    fixed_body(C5_CRC, &[addr.to_le_bytes(), length.to_le_bytes()].concat())
}

pub fn ca_reset() -> Vec<u8> {
    fixed_body(CA_RESET, &[])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolStatus {
    pub code: i32,
    pub word: u32,
    pub extra: [u8; EXTRA_LEN],
}

pub fn parse_status(plain: &[u8]) -> Result<ProtocolStatus, ProtocolError> {
    let kind = u32_at(plain, REPLY_TYPE_AT)
        .ok_or_else(|| ProtocolError::BadPacket("reply too short".into()))?;
    let status = i32_at(plain, STATUS_AT)
        .ok_or_else(|| ProtocolError::BadPacket("reply too short".into()))?;
    if kind != REPLY_STATUS {
        return Err(ProtocolError::BadPacket(format!(
            "reply type {kind}, expected {REPLY_STATUS}"
        )));
    }
    let extra = window(plain, EXTRA_AT, EXTRA_LEN)
        .try_into()
        .map_err(|_| ProtocolError::BadPacket("reply extra too short".into()))?;
    Ok(ProtocolStatus {
        code: status,
        word: u32_at(plain, WORD_AT)
            .ok_or_else(|| ProtocolError::BadPacket("reply too short".into()))?,
        extra,
    })
}

pub fn parse_crc(plain: &[u8]) -> Result<(i32, u16), ProtocolError> {
    Ok((
        i32_at(plain, STATUS_AT).ok_or_else(|| ProtocolError::BadPacket("C5 reply too short".into()))?,
        u16_at(plain, REPLY_DATA_AT).ok_or_else(|| ProtocolError::BadPacket("C5 reply too short".into()))?,
    ))
}

pub fn parse_result(plain: &[u8]) -> Result<i32, ProtocolError> {
    i32_at(plain, STATUS_AT).ok_or_else(|| ProtocolError::BadPacket("C2 reply too short".into()))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub addr: u32,
    pub addr_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashHead {
    pub header_ok: bool,
    pub size: u32,
    pub unit_byte: u8,
    pub entries: Vec<DirEntry>,
    pub mode: u8,
    pub eoffset: u8,
}

impl FlashHead {
    pub fn addr(&self, name: &str) -> Option<u32> {
        self.entries.iter().rev().find(|e| e.name == name).map(|e| e.addr)
    }
}

pub fn parse_flash_head(head: &[u8], mode: u8, eoffset: u8) -> Result<FlashHead, ProtocolError> {
    let header = jl_enc(window(head, 0, 32), FLASH_HEAD_KEY);
    if header.len() < 14 {
        return Err(ProtocolError::BadPacket(format!(
            "flash head {} bytes, need >= 14",
            header.len()
        )));
    }
    let header_ok = u16_at(&header, 0) == Some(crc16_xmodem(&header[2..]));
    let size = u32_at(&header, 8).unwrap_or_default();
    let unit_byte = header.get(13).copied().unwrap_or_default();

    let mut entries = Vec::new();
    for at in (32..FLASH_HEAD_LEN).step_by(32) {
        let raw = jl_enc(window(head, at, 32), FLASH_HEAD_KEY);
        if raw.len() < 32 {
            continue;
        }
        let name_bytes = raw[16..32].split(|&b| b == 0).next().unwrap_or_default();
        if name_bytes.is_empty()
            || name_bytes.iter().all(|&b| b == ERASED_BYTE)
            || !name_bytes.is_ascii()
        {
            continue;
        }
        let addr = u32_at(&raw, 8).unwrap_or_default();
        entries.push(DirEntry {
            name: String::from_utf8_lossy(name_bytes).into_owned(),
            addr,
            addr_hex: format!("0x{addr:08X}"),
        });
    }

    Ok(FlashHead {
        header_ok,
        size,
        unit_byte,
        entries,
        mode,
        eoffset,
    })
}

pub fn parse_c1(plain: &[u8]) -> Result<(ProtocolStatus, Option<FlashHead>), ProtocolError> {
    let status = parse_status(plain)?;
    if status.code != STATUS_OK {
        return Ok((status, None));
    }
    let mode = *plain
        .get(MODE_AT)
        .ok_or_else(|| ProtocolError::BadPacket("C1 reply missing mode".into()))?;
    let eoffset = *plain
        .get(EOFFSET_AT)
        .ok_or_else(|| ProtocolError::BadPacket("C1 reply missing eoffset".into()))?;
    let head = parse_flash_head(window(plain, REPLY_DATA_AT, FLASH_HEAD_LEN), mode, eoffset)?;
    Ok((status, Some(head)))
}

pub const fn eoffset_shift(eoffset: u8) -> Option<u32> {
    match eoffset {
        0 => Some(0),
        1 => Some(0x1000),
        0x10 => Some(0x10000),
        _ => None,
    }
}

/// From here to the end of a 1 MB part sit VM, BTIF and key_mac/calibration. Never written.
pub const PROTECTED_FROM: u32 = 0xFC000;
const EOFFSET_TAG: &[u8; 8] = b"EOFFSET\0";
/// `EOFFSET\0` tag plus its u32 value, as stored in the image header.
pub const EOFFSET_FIELD_LEN: usize = EOFFSET_TAG.len() + 4;

/// Finds the plaintext `EOFFSET` field in an image header (`.ufw` flash*.bin start at logical 0).
/// Returns (offset of the field, EOFFSET value). The C1 reply's eoffset byte is not trusted:
/// a G7 Pro controller reports 0 there but boots with 0x10 (+0x10000).
pub fn image_eoffset(flash: &[u8]) -> Option<(usize, u8)> {
    let hdr = window(flash, 0, 0x1000);
    let at = hdr.windows(EOFFSET_TAG.len()).position(|w| w == EOFFSET_TAG)?;
    let val = u8::try_from(u32_at(hdr, at + EOFFSET_TAG.len())?).ok()?;
    Some((at, val))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualBankPlan {
    pub mode: u8,
    pub unit: u32,
    pub eoffset: u8,
    /// Image header up to the first bank; must match the device's header at physical 0.
    pub region_a: Vec<u8>,
    /// Image `EOFFSET` field: physical address and bytes. The device CRC here must match
    /// before any write, which proves the device uses the same logical-to-physical shift.
    pub eoffset_addr: u32,
    pub eoffset_field: Vec<u8>,
    pub region_c: Vec<u8>,
    pub c_addr: u32,
    pub kill_addr: u32,
}

fn overlaps(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    a < b + b_len && b < a + a_len
}

pub fn plan_dual_bank_flash(flash: &[u8], dev: &FlashHead) -> Result<DualBankPlan, ProtocolError> {
    let img = parse_flash_head(window(flash, 0, FLASH_HEAD_LEN), 0, 0)?;
    if !img.header_ok || !dev.header_ok {
        return Err(ProtocolError::Invalid("flash head CRC failed".into()));
    }
    let img_unit = u32::from_le_bytes([0, img.unit_byte, 0, 0]);
    let dev_unit = u32::from_le_bytes([0, dev.unit_byte, 0, 0]);
    if img_unit != dev_unit {
        return Err(ProtocolError::Invalid(format!(
            "erase unit mismatch: image 0x{img_unit:X}, device 0x{dev_unit:X}"
        )));
    }
    let dh = dev
        .addr("app_dir_head")
        .filter(|&a| img.addr("app_dir_head") == Some(a))
        .ok_or_else(|| ProtocolError::Invalid("app_dir_head directory mismatch".into()))?;
    let dh2 = dev
        .addr("app_dir_head2")
        .filter(|&a| img.addr("app_dir_head2") == Some(a))
        .ok_or_else(|| ProtocolError::Invalid("app_dir_head2 directory mismatch".into()))?;
    let (eoffset_at, eoffset) = image_eoffset(flash)
        .ok_or_else(|| ProtocolError::Invalid("image header has no EOFFSET field".into()))?;
    let shift = eoffset_shift(eoffset)
        .ok_or_else(|| ProtocolError::Invalid(format!("unsupported image EOFFSET 0x{eoffset:02X}")))?;

    let dirhead = u64::from(dh) + u64::from(shift);
    let dirhead2 = u64::from(dh2) + u64::from(shift);
    let region_c = window(flash, dh as usize, flash.len());
    let len = region_c.len() as u64;
    let protected = u64::from(PROTECTED_FROM.min(dev.size.max(1)));

    let (c_addr, kill_addr, limit) = match dev.mode {
        1 => (dirhead2, dirhead, protected),
        2 => (dirhead, dirhead2, dirhead2.min(protected)),
        m => {
            return Err(ProtocolError::Invalid(format!(
                "device mode {m} is unsupported for dual-bank write"
            )))
        }
    };

    if region_c.is_empty() || c_addr + len > limit {
        return Err(ProtocolError::Invalid(format!(
            "region C (0x{len:X} bytes at 0x{c_addr:X}) exceeds limit 0x{limit:X}"
        )));
    }
    // ponytail: running bank length assumed = image bank length; read the live bank head when a read command exists.
    if overlaps(c_addr, len, kill_addr, len) {
        return Err(ProtocolError::Invalid(format!(
            "target bank 0x{c_addr:X}+0x{len:X} overlaps running bank at 0x{kill_addr:X}"
        )));
    }

    let u32_of = |v: u64, what: &str| {
        u32::try_from(v).map_err(|_| ProtocolError::Invalid(format!("{what} overflow")))
    };
    Ok(DualBankPlan {
        mode: dev.mode,
        unit: dev_unit,
        eoffset,
        region_a: flash[..dh as usize].to_vec(),
        eoffset_addr: eoffset_at as u32,
        eoffset_field: window(flash, eoffset_at, EOFFSET_FIELD_LEN).to_vec(),
        region_c: region_c.to_vec(),
        c_addr: u32_of(c_addr, "c_addr")?,
        kill_addr: u32_of(kill_addr, "kill_addr")?,
    })
}

pub fn erase_steps(addr: u32, length: u32, unit: u32) -> Result<Vec<(u32, u32)>, ProtocolError> {
    if unit == 0 {
        return Err(ProtocolError::Invalid("erase unit cannot be 0".into()));
    }
    let mut steps = Vec::new();
    let mut off = 0u32;
    while off < length {
        let at = addr
            .checked_add(off)
            .ok_or_else(|| ProtocolError::Invalid("erase address overflow".into()))?;
        let left = length - off;
        let fits = |sz: u32| at % sz == 0 && left >= sz;
        let size = if fits(BLOCK) {
            BLOCK
        } else if fits(SECTOR) {
            SECTOR
        } else {
            unit
        };
        steps.push((at, size));
        let Some(next) = off.checked_add(size) else {
            break;
        };
        off = next;
    }
    Ok(steps)
}

/// Rotates chunk 0 last so the bank's directory head is written only after all payload blocks.
pub fn write_chunks(addr: u32, data: &[u8]) -> Result<Vec<(u32, &[u8])>, ProtocolError> {
    let mut chunks = data
        .chunks(MAX_WRITE)
        .zip((0u32..).step_by(MAX_WRITE))
        .map(|(c, off)| {
            addr.checked_add(off)
                .map(|at| (at, c))
                .ok_or_else(|| ProtocolError::Invalid("write address overflow".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !chunks.is_empty() {
        chunks.rotate_left(1);
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_and_fragment_round_trip() {
        let rand = [0x11u8; RAND_LEN];
        let pkt = build_packet(&c0_handshake(&rand), TOOL_ID, Some(0x12345678)).unwrap();
        assert_eq!(pkt.len(), PACKET_LEN);
        let plain = unscramble_packet(&pkt, TOOL_ID).unwrap();
        assert_eq!(packet_tag(&plain).unwrap(), 0x12345678);
        assert_eq!(find_packet_key(&pkt), Some(TOOL_ID));

        let frags = fragments(&pkt);
        assert_eq!(frags.len(), 10);
        let mut reasm = Reassembler::new();
        let mut reassembled = None;
        for f in frags {
            let wrapped = gip_wrap(&f, 1, GIP_FLAGS);
            let (_, _, _, payload) = gip_unwrap(&wrapped).unwrap();
            assert_eq!(&payload[..4], &OUT_PREFIX);
            reassembled = reasm.feed(&payload[4..]);
        }
        assert_eq!(reassembled.unwrap(), pkt);
    }

    /// Synthetic image: encrypted flash head with two app dirs, plaintext EOFFSET field at 0xFC9
    /// (where G7 Pro images keep it), and `body` filler bytes after the first bank head.
    fn image(size: u32, dh: u32, dh2: u32, eoffset: Option<u32>, total: usize) -> Vec<u8> {
        let mut hdr = vec![0u8; 32];
        hdr[8..12].copy_from_slice(&size.to_le_bytes());
        hdr[13] = 0x10; // unit = 0x1000
        let hcrc = crc16_xmodem(&hdr[2..]);
        hdr[0..2].copy_from_slice(&hcrc.to_le_bytes());
        let mut flash = vec![0xA5u8; total];
        flash[..32].copy_from_slice(&jl_enc(&hdr, FLASH_HEAD_KEY));
        for (i, (addr, name)) in [(dh, &b"app_dir_head"[..]), (dh2, &b"app_dir_head2"[..])].into_iter().enumerate() {
            let mut e = vec![0u8; 32];
            e[8..12].copy_from_slice(&addr.to_le_bytes());
            e[16..16 + name.len()].copy_from_slice(name);
            flash[32 * (i + 1)..32 * (i + 2)].copy_from_slice(&jl_enc(&e, FLASH_HEAD_KEY));
        }
        if let Some(v) = eoffset {
            flash[0xFC9..0xFD1].copy_from_slice(b"EOFFSET\0");
            flash[0xFD1..0xFD5].copy_from_slice(&v.to_le_bytes());
        }
        flash
    }

    fn dev(flash: &[u8], mode: u8, c1_eoffset: u8) -> FlashHead {
        parse_flash_head(&flash[..FLASH_HEAD_LEN], mode, c1_eoffset).unwrap()
    }

    #[test]
    fn g7pro_brick_regression_uses_image_eoffset() {
        // 2026-12-02 brick: C1 said eoffset 0, real EOFFSET 0x10; bank 2 went to 0x76000 over the app tail.
        let flash = image(0xFF000, 0x1000, 0x76000, Some(0x10), 0x6A000);
        let plan = plan_dual_bank_flash(&flash, &dev(&flash, 1, 0)).unwrap();
        assert_eq!(plan.eoffset, 0x10);
        assert_eq!(plan.c_addr, 0x86000);
        assert_eq!(plan.kill_addr, 0x11000);
        assert_eq!(plan.region_c.len(), 0x69000);
        assert_eq!(plan.region_a.len(), 0x1000);
        assert_eq!(plan.eoffset_addr, 0xFC9);
        assert_eq!(plan.eoffset_field, b"EOFFSET\0\x10\0\0\0");
        assert!(plan.c_addr + plan.region_c.len() as u32 <= PROTECTED_FROM);

        // Running from bank 2: write bank 1.
        let plan2 = plan_dual_bank_flash(&flash, &dev(&flash, 2, 0)).unwrap();
        assert_eq!((plan2.c_addr, plan2.kill_addr), (0x11000, 0x86000));

        let chunks = write_chunks(plan.c_addr, &plan.region_c).unwrap();
        assert_eq!(chunks.last().unwrap().0, plan.c_addr, "bank head written last");
    }

    #[test]
    fn eoffset_shift_values() {
        let flash = image(0x80000, 0x2000, 0x40000, Some(1), 0x3000);
        let plan = plan_dual_bank_flash(&flash, &dev(&flash, 1, 0x10)).unwrap();
        assert_eq!((plan.c_addr, plan.kill_addr), (0x41000, 0x3000));
        let flash0 = image(0xFF000, 0x1000, 0x76000, Some(0), 0x2000);
        let plan0 = plan_dual_bank_flash(&flash0, &dev(&flash0, 1, 0)).unwrap();
        assert_eq!((plan0.c_addr, plan0.kill_addr), (0x76000, 0x1000));
    }

    #[test]
    fn refuses_unsafe_plans() {
        let no_eo = image(0xFF000, 0x1000, 0x76000, None, 0x6A000);
        assert!(plan_dual_bank_flash(&no_eo, &dev(&no_eo, 1, 0x10)).is_err(), "no EOFFSET field");
        let odd = image(0xFF000, 0x1000, 0x76000, Some(7), 0x6A000);
        assert!(plan_dual_bank_flash(&odd, &dev(&odd, 1, 0)).is_err(), "unknown EOFFSET");
        let big = image(0xFF000, 0x1000, 0x86000, Some(0x10), 0x6A000);
        assert!(plan_dual_bank_flash(&big, &dev(&big, 1, 0)).is_err(), "crosses 0xFC000 (VM/BTIF/key_mac)");
        let close = image(0xFF000, 0x1000, 0x40000, Some(0x10), 0x6A000);
        assert!(plan_dual_bank_flash(&close, &dev(&close, 2, 0)).is_err(), "overlaps running bank");
        assert!(plan_dual_bank_flash(&close, &dev(&close, 1, 0)).is_err(), "overlaps running bank");
        let flash = image(0xFF000, 0x1000, 0x76000, Some(0x10), 0x6A000);
        assert!(plan_dual_bank_flash(&flash, &dev(&flash, 0, 0)).is_err(), "mode 0");
    }
}
