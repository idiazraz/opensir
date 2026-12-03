//! Controller settings protocol: GIP vendor command `0x0F` on the Xbox-mode (GIP) interface.
//!
//! Learned from our own USB captures of a G7 Pro (2026-12-02) and from the button order and
//! profile layout GameSir Nexus 2.5.26 uses. See `docs/protocol.md`. Other GameSir devices are
//! assumed to share it (untested).
//!
//! Frames: `0f 00 <seq> <len> <body>` host to device. A profile is a flat byte table:
//! - write  `03 <profile> <offset BE16> <n> <n bytes>`, padded to 60 bytes, then commit `21`
//! - read   `04 <profile> <offset BE16> <n>`; the reply arrives in the device's `0x10` stream
//!   as `10 00 <seq> 3c 05 <profile> <offset BE16> <n> <n bytes>`

pub const CMD: u8 = 0x0F;
pub const REPLY_CMD: u8 = 0x10;
const WRITE: u8 = 0x03;
const READ: u8 = 0x04;
const READ_REPLY: u8 = 0x05;
const COMMIT: u8 = 0x21;
const WRITE_BODY_LEN: usize = 0x3C;
/// Largest chunk Nexus reads at once.
pub const READ_CHUNK: u8 = 0x37;
/// Bytes per controller profile (profiles 1..=5).
pub const PROFILE_LEN: u16 = 0x1E0;

/// Wraps a body in a GIP `0x0F` frame.
pub fn frame(seq: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![CMD, 0x00, seq, body.len() as u8];
    f.extend_from_slice(body);
    f
}

/// Write `data` at `offset` in `profile`. Send `commit()` after it.
pub fn write(profile: u8, offset: u16, data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= WRITE_BODY_LEN - 5, "write too long");
    let mut b = vec![WRITE, profile];
    b.extend_from_slice(&offset.to_be_bytes());
    b.push(data.len() as u8);
    b.extend_from_slice(data);
    b.resize(WRITE_BODY_LEN, 0);
    b
}

pub fn commit() -> Vec<u8> {
    vec![COMMIT]
}

pub fn read(profile: u8, offset: u16, n: u8) -> Vec<u8> {
    let [hi, lo] = offset.to_be_bytes();
    vec![READ, profile, hi, lo, n]
}

/// Read bodies covering `len` bytes of `profile`, in Nexus-sized chunks.
pub fn read_all(profile: u8, len: u16) -> Vec<Vec<u8>> {
    (0..len)
        .step_by(READ_CHUNK as usize)
        .map(|off| read(profile, off, (len - off).min(u16::from(READ_CHUNK)) as u8))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadReply {
    pub profile: u8,
    pub offset: u16,
    pub data: Vec<u8>,
}

/// Parses a device-to-host frame; `None` unless it is a read reply.
pub fn parse_reply(frame: &[u8]) -> Option<ReadReply> {
    if frame.first() != Some(&REPLY_CMD) || frame.get(4) != Some(&READ_REPLY) {
        return None;
    }
    let n = *frame.get(8)? as usize;
    Some(ReadReply {
        profile: frame[5],
        offset: u16::from_be_bytes([frame[6], frame[7]]),
        data: frame.get(9..9 + n)?.to_vec(),
    })
}

/// Buttons as numbered by the device (also the remap target codes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Button {
    DpadUp = 1,
    DpadDown,
    DpadLeft,
    DpadRight,
    Lb,
    Rb,
    L3,
    R3,
    A,
    B,
    X,
    Y,
    Home,
    View,
    Menu,
    Share,
    L4,
    R4,
    Lt,
    Rt,
    LsUp,
    LsDown,
    LsLeft,
    LsRight,
    RsUp,
    RsDown,
    RsLeft,
    RsRight,
    LeftTouchpad,
    RightTouchpad,
    L5,
    R5,
}

const MAP_TABLE: u16 = 0x40;
const MAP_ENTRY_LEN: u16 = 7;
const MAP_TYPE_BUTTON: u8 = 0x01;

/// Start of a button's 7-byte mapping entry; byte +2 = type, +3 = target code.
pub fn map_entry(button: Button) -> u16 {
    MAP_TABLE + MAP_ENTRY_LEN * (button as u16 - 1)
}

/// Make `from` act as `to`.
pub fn remap(profile: u8, from: Button, to: Button) -> Vec<u8> {
    write(profile, map_entry(from) + 2, &[MAP_TYPE_BUTTON, to as u8])
}

/// Restore a button's default behaviour.
pub fn reset_mapping(profile: u8, button: Button) -> Vec<u8> {
    write(profile, map_entry(button) + 2, &[0, 0])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Motor {
    LeftGrip = 0x20,
    RightGrip = 0x21,
    LeftTrigger = 0x22,
    RightTrigger = 0x23,
}

/// Vibration level 0 (off) ..= 4 (max); stored as level * 25.
pub fn vibration(profile: u8, motor: Motor, level: u8) -> Vec<u8> {
    write(profile, motor as u16, &[level.min(4) * 25])
}

/// Report rate in Hz: 250, 500 or 1000.
pub fn report_rate(profile: u8, hz: u16) -> Option<Vec<u8>> {
    // ponytail: 250 Hz = 0 is inferred from 500 = 1 and 1000 = 2, not captured yet.
    let v = match hz {
        250 => 0,
        500 => 1,
        1000 => 2,
        _ => return None,
    };
    Some(write(profile, 0x30, &[v]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stick {
    Left,
    Right,
}

/// Stick blocks are 0x20 bytes apart; byte 3 is the inner deadzone (the UI value).
pub fn stick_block(stick: Stick) -> u16 {
    match stick {
        Stick::Left => 0x13C,
        Stick::Right => 0x15C,
    }
}

pub fn stick_deadzone(profile: u8, stick: Stick, value: u8) -> Vec<u8> {
    write(profile, stick_block(stick) + 3, &[value.min(100)])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Host frames copied from the 2026-12-02 G7 Pro capture (60-byte bodies, zero padded).
    fn cap(hex: &str) -> Vec<u8> {
        let mut v = hex::decode(hex).unwrap();
        if v[3] == 0x3C {
            v.resize(4 + 0x3C, 0);
        }
        v
    }

    #[test]
    fn matches_captured_frames() {
        assert_eq!(frame(0xE6, &remap(1, Button::A, Button::B)), cap("0f00e63c0301007a02010a"));
        assert_eq!(frame(0x43, &reset_mapping(1, Button::A)), cap("0f00433c0301007a020000"));
        assert_eq!(frame(0xBF, &vibration(1, Motor::LeftGrip, 4)), cap("0f00bf3c03010020016400"));
        assert_eq!(frame(0x68, &report_rate(1, 1000).unwrap()), cap("0f00683c03010030010200"));
        assert_eq!(frame(0xF5, &stick_deadzone(1, Stick::Left, 3)), cap("0f00f53c0301013f0103"));
        assert_eq!(frame(0xA5, &commit()), cap("0f00a50121"));
        assert_eq!(frame(0x03, &read(1, 0, READ_CHUNK)), cap("0f0003050401000037"));
    }

    #[test]
    fn layout() {
        assert_eq!(map_entry(Button::A), 0x78);
        assert_eq!((Button::B as u8, Button::X as u8), (0x0A, 0x0B));
        assert_eq!(stick_block(Stick::Right) - stick_block(Stick::Left), 0x20);
        assert_eq!(report_rate(1, 333), None);
        let reads = read_all(1, PROFILE_LEN);
        assert_eq!(reads.len(), 9);
        assert_eq!(reads.last().unwrap(), &read(1, 0x1B8, 0x28));
    }

    #[test]
    fn parses_read_reply() {
        let full = hex::decode(format!("1000193c050100dc37{}", "64".repeat(0x37))).unwrap();
        let r = parse_reply(&full).unwrap();
        assert_eq!((r.profile, r.offset, r.data.len()), (1, 0xDC, 0x37));
        assert_eq!(parse_reply(&full[..20]), None, "truncated");
        assert_eq!(parse_reply(&hex::decode("1000803ce0808080").unwrap()), None, "sensor frame");
    }
}
