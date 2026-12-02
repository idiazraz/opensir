//! Real cross-platform `nusb 0.2` Xbox GIP (`0xFF/0x47/0xD0`) transport and
//! JieLi AC695X upgrade session (`C0..CA`).

use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Direction, In, Interrupt, Out};
use nusb::{Endpoint, Interface, MaybeFuture as _};
use opensir_core::catalog::GAMESIR_VID;
use opensir_core::jieli::{
    build_packet, c0_handshake, c1_query, c2_result, c3_erase, c4_write, c5_crc,
    derive_session_key, erase_steps, find_packet_key, fragments, gip_ack,
    gip_unwrap, gip_wrap, is_ack, packet_tag, parse_c1, parse_crc, parse_result,
    plan_dual_bank_flash, reply_fragment, unscramble_packet, write_chunks, DualBankPlan,
    FlashHead, ProtocolError, Reassembler, GIP_FLAGS, GIP_NEEDS_ACK, GIP_POWER_ON, KILL_LEN,
    RAND_LEN, STATUS_KEY_MISMATCH, STATUS_OK, TOOL_ID,
};
use opensir_core::models::{FlashPlan, FlashProgress};
use opensir_core::ufw::{crc16_xmodem, inspect_ufw, UfwImage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::hash::{BuildHasher as _, Hasher as _};
use std::time::{Duration, Instant};
use thiserror::Error;

const POWER_ON_WAIT: Duration = Duration::from_millis(500);
const SEND_TRIES: usize = 5;
const POLL: Duration = Duration::from_millis(100);
const ACK_WAIT: Duration = Duration::from_secs(1);
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const REPLY_WAIT_SECS: u32 = 5;
const CRC_WAIT_SECS: u32 = 10;
const SETTLE: Duration = Duration::from_secs(1);
const REGION_TRIES: usize = 3;
const ERASE_TRIES: usize = 3;

#[derive(Debug, Error)]
pub enum FlashError {
    #[error("USB error: {0}")]
    Usb(String),
    #[error("firmware error: {0}")]
    Firmware(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("pad rejected or failed: {0}")]
    Pad(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashResult {
    pub backend: String,
    pub dry_run: bool,
    pub firmware_sha256: String,
    pub ufw_summary: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub device_name: String,
    pub vid_pid: String,
    pub bcd_device: String,
    pub session_key_hex: String,
    pub chip_key_hex: String,
    pub status_code: i32,
    pub flash_head: Option<FlashHead>,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrcReadResult {
    pub addr_hex: String,
    pub length_hex: String,
    pub status: i32,
    pub crc16_hex: String,
    pub crc16: u16,
    pub image_crc16_hex: Option<String>,
    pub matches_image: Option<bool>,
    pub session_key_hex: String,
    pub logs: Vec<String>,
}

pub trait FlashBackend {
    fn name(&self) -> &'static str;
    fn flash(
        &self,
        plan: &FlashPlan,
        firmware_bytes: &[u8],
        on_progress: &mut dyn FnMut(FlashProgress),
    ) -> Result<FlashResult, FlashError>;
}

/// Safe dry-run backend: parses/validates `.ufw` headers and simulates staged progress.
pub struct DryRunFlashBackend;

impl FlashBackend for DryRunFlashBackend {
    fn name(&self) -> &'static str {
        "dry-run"
    }

    fn flash(
        &self,
        _plan: &FlashPlan,
        firmware_bytes: &[u8],
        on_progress: &mut dyn FnMut(FlashProgress),
    ) -> Result<FlashResult, FlashError> {
        on_progress(FlashProgress {
            percent: 10,
            stage: "validate".into(),
            message: "Validating firmware container...".into(),
        });

        let ufw_summary = match inspect_ufw(firmware_bytes, None) {
            Ok(info) => Some(format!(
                "UFW valid ({:?}, chip {}, chip_key={}, {} entries)",
                info.format,
                info.chip_name,
                info.chip_key_hex.as_deref().unwrap_or("unknown"),
                info.entries.len(),
            )),
            Err(e) => Some(format!("Raw/non-standard firmware image ({e})")),
        };

        for (pct, stage, msg) in [
            (35, "prepare", "Dry-run: simulating device C0/C1 handshake..."),
            (65, "erase_write", "Dry-run: simulating dual-bank flash block write..."),
            (90, "verify", "Dry-run: verifying simulated C5 CRC & readback..."),
            (100, "complete", "Dry-run complete. No USB writes were performed."),
        ] {
            on_progress(FlashProgress {
                percent: pct,
                stage: stage.into(),
                message: msg.into(),
            });
        }

        let sha = hex::encode(Sha256::digest(firmware_bytes));
        Ok(FlashResult {
            backend: self.name().into(),
            dry_run: true,
            firmware_sha256: sha,
            ufw_summary,
            message: "Dry-run simulation completed cleanly.".into(),
        })
    }
}

/// Abstract packet transport to a GameSir device in Xbox GIP mode.
pub trait GipLink {
    fn send(&mut self, pkt: &[u8]) -> Result<(), FlashError>;
    fn reply(&mut self, wait_secs: u32) -> Result<Vec<u8>, FlashError>;
    fn drain(&mut self, dur: Duration) -> Result<(), FlashError>;
}

/// Real `nusb 0.2` USB transport bound to the Xbox GIP (`0xFF / 0x47 / 0xD0`) interface.
pub struct UsbGipLink {
    pub device_name: String,
    pub vid: u16,
    pub pid: u16,
    pub bcd_device: u16,
    out: Endpoint<Interrupt, Out>,
    inp: Endpoint<Interrupt, In>,
    flags: u8,
    seq: u8,
    trace_log: Vec<String>,
    verbose: bool,
    _interface: Interface,
}

impl UsbGipLink {
    fn find_gip_endpoints(
        cfg: &nusb::descriptors::ConfigurationDescriptor,
    ) -> Option<(u8, u8, u8)> {
        for alt in cfg.interface_alt_settings() {
            if alt.class() == 0xFF && alt.subclass() == 0x47 && alt.protocol() == 0xD0 {
                let mut out_ep = None;
                let mut in_ep = None;
                for ep in alt.endpoints() {
                    if ep.transfer_type() == TransferType::Interrupt {
                        match ep.direction() {
                            Direction::Out => out_ep = Some(ep.address()),
                            Direction::In => in_ep = Some(ep.address()),
                        }
                    }
                }
                if let (Some(o), Some(i)) = (out_ep, in_ep) {
                    return Some((alt.interface_number(), o, i));
                }
            }
        }
        None
    }

    pub fn open_first(wait_secs: u64, verbose: bool) -> Result<Self, FlashError> {
        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        let mut selected: Option<(nusb::DeviceInfo, nusb::Device, u8, u8, u8)> = None;

        loop {
            let mut last_seen = Vec::new();
            let list = nusb::list_devices()
                .wait()
                .map_err(|e| FlashError::Usb(format!("list_devices: {e}")))?;

            for info in list {
                if info.vendor_id() != GAMESIR_VID {
                    continue;
                }
                last_seen.push(format!("{:04X}:{:04X}", info.vendor_id(), info.product_id()));
                let Ok(device) = info.open().wait() else {
                    continue;
                };
                let cfg_opt = device
                    .active_configuration()
                    .ok()
                    .or_else(|| device.configurations().next());
                let Some(cfg) = cfg_opt else {
                    continue;
                };
                if let Some((if_num, out_ep, in_ep)) = Self::find_gip_endpoints(&cfg) {
                    let cfg_val = cfg.configuration_value();
                    if device.active_configuration().is_err() {
                        device
                            .set_configuration(cfg_val)
                            .wait()
                            .map_err(|e| FlashError::Usb(format!("set_configuration({cfg_val}): {e}")))?;
                    }
                    selected = Some((info, device, if_num, out_ep, in_ep));
                    break;
                }
            }

            if selected.is_some() {
                break;
            }
            if wait_secs == 0 || Instant::now() >= deadline {
                if last_seen.is_empty() {
                    return Err(FlashError::Usb("No GameSir device (VID 0x3537) found.".into()));
                }
                return Err(FlashError::Usb(format!(
                    "Devices [{}] have no active Xbox GIP (ff/47/d0) interrupt interface.",
                    last_seen.join(", ")
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let (info, device, if_num, out_addr, in_addr) = selected.unwrap();
        let vid = info.vendor_id();
        let pid = info.product_id();
        let bcd_device = info.device_version();
        let device_name = info.product_string().unwrap_or("GameSir G7 Pro").to_string();

        // Retry detach_and_claim_interface briefly after set_configuration(1) so macOS IOKit
        // finishes publishing IOUSBHostInterface@0.
        let claim_deadline = Instant::now() + Duration::from_millis(1500);
        let interface = loop {
            match device.detach_and_claim_interface(if_num).wait() {
                Ok(iface) => break iface,
                Err(e) if e.kind() == nusb::ErrorKind::NotFound && Instant::now() < claim_deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    return Err(FlashError::Usb(format!("claim interface {if_num}: {e}")));
                }
            }
        };

        let out = interface
            .endpoint::<Interrupt, Out>(out_addr)
            .map_err(|e| FlashError::Usb(format!("OUT endpoint 0x{out_addr:02X}: {e}")))?;
        let inp = interface
            .endpoint::<Interrupt, In>(in_addr)
            .map_err(|e| FlashError::Usb(format!("IN endpoint 0x{in_addr:02X}: {e}")))?;

        let mut link = Self {
            device_name,
            vid,
            pid,
            bcd_device,
            out,
            inp,
            flags: GIP_FLAGS,
            seq: 0,
            trace_log: Vec::new(),
            verbose,
            _interface: interface,
        };

        link.write_raw(&GIP_POWER_ON)?;
        link.drain(POWER_ON_WAIT)?;
        Ok(link)
    }

    pub fn take_logs(&mut self) -> Vec<String> {
        std::mem::take(&mut self.trace_log)
    }

    fn record_trace(&mut self, dir: &str, bytes: &[u8]) {
        if self.verbose {
            self.trace_log.push(format!("{dir} {}", hex::encode(bytes)));
        }
    }

    fn write_raw(&mut self, msg: &[u8]) -> Result<(), FlashError> {
        self.record_trace(">", msg);
        let done = self.out.transfer_blocking(Buffer::from(msg.to_vec()), WRITE_TIMEOUT);
        done.status
            .map_err(|e| FlashError::Usb(format!("USB write failed: {e}")))
    }

    fn read_raw(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FlashError> {
        if self.inp.pending() == 0 {
            let buf = self.inp.allocate(self.inp.max_packet_size());
            self.inp.submit(buf);
        }
        let Some(done) = self.inp.wait_next_complete(timeout) else {
            return Ok(None);
        };
        done.status
            .map_err(|e| FlashError::Usb(format!("USB read failed: {e}")))?;
        let msg = done.buffer.to_vec();
        self.record_trace("<", &msg);

        if let Some((cmd, flags, seq, payload)) = gip_unwrap(&msg) {
            if flags & GIP_NEEDS_ACK != 0 {
                let len = u8::try_from(payload.len()).unwrap_or(u8::MAX);
                self.write_raw(&gip_ack(cmd, flags, seq, len))?;
            }
        }
        Ok(Some(msg))
    }

    fn fragment_in(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FlashError> {
        let Some(msg) = self.read_raw(timeout)? else {
            return Ok(None);
        };
        let Some((_, _, _, payload)) = gip_unwrap(&msg) else {
            return Ok(None);
        };
        Ok(reply_fragment(payload).map(<[u8]>::to_vec))
    }

    fn wait_ack(&mut self, idx: u8) -> Result<bool, FlashError> {
        let deadline = Instant::now() + ACK_WAIT;
        while Instant::now() < deadline {
            if self.fragment_in(POLL)?.is_some_and(|f| is_ack(&f, idx)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl GipLink for UsbGipLink {
    fn send(&mut self, pkt: &[u8]) -> Result<(), FlashError> {
        for frag in fragments(pkt) {
            let idx = frag[2];
            let mut acked = false;
            for _ in 0..SEND_TRIES {
                self.seq = self.seq.checked_add(1).unwrap_or(1);
                self.write_raw(&gip_wrap(&frag, self.seq, self.flags))?;
                if self.wait_ack(idx)? {
                    acked = true;
                    break;
                }
            }
            if !acked {
                return Err(FlashError::Pad(format!(
                    "no fragment ACK received for fragment {idx}/10"
                )));
            }
        }
        Ok(())
    }

    fn reply(&mut self, wait_secs: u32) -> Result<Vec<u8>, FlashError> {
        let mut reasm = Reassembler::new();
        let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));
        while Instant::now() < deadline {
            if let Some(frag) = self.fragment_in(POLL)? {
                if let Some(pkt) = reasm.feed(&frag) {
                    return Ok(pkt);
                }
            }
        }
        Err(FlashError::Pad("timed out waiting for GIP reply packet".into()))
    }

    fn drain(&mut self, dur: Duration) -> Result<(), FlashError> {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            let _ = self.read_raw(POLL)?;
        }
        Ok(())
    }
}

fn random16() -> [u8; RAND_LEN] {
    let st = std::collections::hash_map::RandomState::new();
    let mut h1 = st.build_hasher();
    h1.write_u8(1);
    let mut h2 = st.build_hasher();
    h2.write_u8(2);
    let mut out = [0u8; RAND_LEN];
    let bytes = h1
        .finish()
        .to_le_bytes()
        .into_iter()
        .chain(h2.finish().to_le_bytes());
    for (dst, b) in out.iter_mut().zip(bytes) {
        *dst = b;
    }
    out
}

fn unscramble_any(pkt: &[u8], key: u16, what: &str, logs: &mut Vec<String>) -> Result<Vec<u8>, FlashError> {
    if let Ok(plain) = unscramble_packet(pkt, key) {
        return Ok(plain);
    }
    let found = find_packet_key(pkt).ok_or_else(|| {
        FlashError::Pad(format!(
            "{what}: no 16-bit ENC key descrambles reply (head={})",
            hex::encode(&pkt[..pkt.len().min(32)])
        ))
    })?;
    logs.push(format!("{what}: device scrambled reply with 0x{found:04X} (expected 0x{key:04X})"));
    Ok(unscramble_packet(pkt, found)?)
}

fn request_reply(
    link: &mut dyn GipLink,
    body: &[u8],
    key: u16,
    what: &str,
    wait_secs: u32,
    logs: &mut Vec<String>,
) -> Result<Vec<u8>, FlashError> {
    let req_pkt = build_packet(body, key, None)?;
    let expected_tag = packet_tag(&unscramble_packet(&req_pkt, key)?)?;
    link.send(&req_pkt)?;
    for _ in 0..20 {
        let raw = link.reply(wait_secs)?;
        let plain = unscramble_any(&raw, key, what, logs)?;
        if packet_tag(&plain)? == expected_tag {
            return Ok(plain);
        }
    }
    Err(FlashError::Pad(format!("{what}: no reply echoed tag 0x{expected_tag:08X}")))
}

/// Active JieLi GIP session supporting read-only probe, CRC verification, and dual-bank flash.
pub struct GipSession<'a> {
    pub link: &'a mut dyn GipLink,
    pub session_key: u16,
    pub chip_key: u16,
    pub head: FlashHead,
    pub logs: Vec<String>,
}

fn establish_session_key(
    link: &mut dyn GipLink,
    existing_session_key: Option<u16>,
    logs: &mut Vec<String>,
) -> Result<u16, FlashError> {
    match existing_session_key {
        Some(k) => {
            logs.push(format!("Reusing supplied session key 0x{k:04X}"));
            Ok(k)
        }
        None => {
            let host_rand = random16();
            let c0_plain = request_reply(
                link,
                &c0_handshake(&host_rand),
                TOOL_ID,
                "C0 handshake",
                REPLY_WAIT_SECS,
                logs,
            )?;
            let sk = derive_session_key(&host_rand, &c0_plain)?;
            logs.push(format!("C0 handshake ok -> session key 0x{sk:04X}"));
            Ok(sk)
        }
    }
}

fn query_c1(
    link: &mut dyn GipLink,
    session_key: u16,
    chip_key: u16,
    logs: &mut Vec<String>,
) -> Result<(i32, Option<FlashHead>), FlashError> {
    let c1_plain = request_reply(
        link,
        &c1_query(chip_key),
        session_key,
        &format!("C1(0x{chip_key:04X})"),
        REPLY_WAIT_SECS,
        logs,
    )?;
    let (status, head_opt) = parse_c1(&c1_plain)?;
    logs.push(format!(
        "C1(0x{chip_key:04X}) -> status {} (word=0x{:08X})",
        status.code, status.word
    ));
    Ok((status.code, head_opt))
}

impl<'a> GipSession<'a> {
    pub fn open(
        link: &'a mut dyn GipLink,
        chip_key: u16,
        existing_session_key: Option<u16>,
    ) -> Result<Self, FlashError> {
        let mut logs = Vec::new();
        let session_key = establish_session_key(link, existing_session_key, &mut logs)?;
        let (code, head_opt) = query_c1(link, session_key, chip_key, &mut logs)?;
        if code == STATUS_KEY_MISMATCH {
            return Err(FlashError::Pad(format!(
                "C1 returned KEY_MISMATCH (-3) for chip key 0x{chip_key:04X}. Try re-keying or the matching firmware image."
            )));
        }
        if code != STATUS_OK {
            return Err(FlashError::Pad(format!("C1 returned error status {code}")));
        }
        let head = head_opt.ok_or_else(|| FlashError::Pad("C1 succeeded but omitted flash head".into()))?;
        logs.push(format!(
            "C1 query ok: mode={}, eoffset=0x{:02X}, size=0x{:X}, {} dir entries",
            head.mode,
            head.eoffset,
            head.size,
            head.entries.len()
        ));

        Ok(Self {
            link,
            session_key,
            chip_key,
            head,
            logs,
        })
    }

    pub fn read_crc(&mut self, addr: u32, len: u32) -> Result<u16, FlashError> {
        let plain = request_reply(
            self.link,
            &c5_crc(addr, len),
            self.session_key,
            "C5 CRC",
            CRC_WAIT_SECS,
            &mut self.logs,
        )?;
        let (status, crc) = parse_crc(&plain)?;
        if status != STATUS_OK {
            return Err(FlashError::Pad(format!("C5 CRC at 0x{addr:X} failed with status {status}")));
        }
        Ok(crc)
    }

    fn erase_region(&mut self, addr: u32, len: u32, unit: u32) -> Result<bool, FlashError> {
        let steps = erase_steps(addr, len, unit)?;
        let blank_crc = crc16_xmodem(&vec![0xFFu8; len as usize]);
        for _attempt in 1..=ERASE_TRIES {
            for &(a, sz) in &steps {
                let pkt = build_packet(&c3_erase(a, sz)?, self.session_key, None)?;
                self.link.send(&pkt)?;
            }
            self.link.drain(SETTLE)?;
            if self.read_crc(addr, len)? == blank_crc {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn write_and_verify(
        &mut self,
        addr: u32,
        data: &[u8],
        on_progress: &mut dyn FnMut(FlashProgress),
    ) -> Result<bool, FlashError> {
        let chunks = write_chunks(addr, data)?;
        let total = chunks.len().max(1);
        for (idx, (at, chunk)) in chunks.into_iter().enumerate() {
            let pkt = build_packet(&c4_write(at, chunk)?, self.session_key, None)?;
            self.link.send(&pkt)?;
            let n = idx + 1;
            if n % 64 == 0 || n == total {
                let pct = 45 + (((n * 39) / total) as u8).min(39);
                on_progress(FlashProgress {
                    percent: pct,
                    stage: "erase_write".into(),
                    message: format!("Writing inactive bank chunk {n}/{total}..."),
                });
            }
        }
        self.link.drain(SETTLE)?;
        let got = self.read_crc(addr, data.len() as u32)?;
        let want = crc16_xmodem(data);
        self.logs.push(format!(
            "Verify write @ 0x{addr:X}+0x{:X}: device=0x{got:04X}, image=0x{want:04X}",
            data.len()
        ));
        Ok(got == want)
    }

    /// Runs pre-flash checks against the live device; only writes when `write_enabled == true`.
    pub fn check_and_flash(
        &mut self,
        image: &UfwImage,
        write_enabled: bool,
        keep_region_a: bool,
        on_progress: &mut dyn FnMut(FlashProgress),
    ) -> Result<FlashResult, FlashError> {
        let mut candidates: Vec<(&str, &[u8], DualBankPlan)> = Vec::new();
        for (name, bytes) in image.flash_entries() {
            if let Ok(plan) = plan_dual_bank_flash(bytes, &self.head) {
                candidates.push((name, bytes, plan));
            }
        }
        if candidates.is_empty() {
            return Err(FlashError::Firmware(
                "No flash entry inside .ufw matches this device's flash layout.".into(),
            ));
        }

        let (entry_name, _entry_bytes, plan) = if candidates.len() == 1 {
            candidates.remove(0)
        } else {
            // Physical 0 always holds a copy of the image header, whatever EOFFSET is.
            let live_0x60_crc = self.read_crc(0x60, 0x20)?;
            self.logs.push(format!(
                "Disambiguating {} matching flash entries via live CRC @ 0x60+0x20 = 0x{live_0x60_crc:04X}",
                candidates.len()
            ));
            candidates
                .into_iter()
                .find(|(name, bytes, _)| {
                    bytes
                        .get(0x60..0x80)
                        .is_some_and(|slice| {
                            let c = crc16_xmodem(slice);
                            self.logs.push(format!("  candidate {name} [0x60..0x80] crc = 0x{c:04X}"));
                            c == live_0x60_crc
                        })
                })
                .ok_or_else(|| {
                    FlashError::Firmware(format!(
                        "Multiple flash entries matched directory layout, but none matched live 0x60..0x80 CRC 0x{live_0x60_crc:04X}."
                    ))
                })?
        };

        on_progress(FlashProgress {
            percent: 25,
            stage: "check_region_a".into(),
            message: format!("Comparing Region A & target bank for {entry_name}..."),
        });

        let have_eo = self.read_crc(plan.eoffset_addr, plan.eoffset_field.len() as u32)?;
        let want_eo = crc16_xmodem(&plan.eoffset_field);
        self.logs.push(format!(
            "EOFFSET field @ 0x{:X} (image EOFFSET 0x{:02X}, C1 said 0x{:02X}): device=0x{have_eo:04X}, image=0x{want_eo:04X}",
            plan.eoffset_addr, plan.eoffset, self.head.eoffset
        ));
        if have_eo != want_eo {
            return Err(FlashError::Pad(
                "Device EOFFSET does not match the image; refusing to write (bank addresses would be wrong).".into(),
            ));
        }

        let have_a = self.read_crc(0, plan.region_a.len() as u32)?;
        let want_a = crc16_xmodem(&plan.region_a);
        self.logs.push(format!(
            "Region A (0x0+0x{:X}): device=0x{have_a:04X}, image=0x{want_a:04X}",
            plan.region_a.len()
        ));
        if have_a != want_a && !keep_region_a {
            return Err(FlashError::Pad(
                "Region A (boot/isd_config) differs from image. Re-run with keep_region_a=true to write Region C safely without touching boot area."
                    .into(),
            ));
        }

        let have_c = self.read_crc(plan.c_addr, plan.region_c.len() as u32)?;
        let want_c = crc16_xmodem(&plan.region_c);
        self.logs.push(format!(
            "Target bank Region C (0x{:X}+0x{:X}): device=0x{have_c:04X}, image=0x{want_c:04X}",
            plan.c_addr,
            plan.region_c.len()
        ));

        let sha = hex::encode(Sha256::digest(&image.data));
        if !write_enabled {
            on_progress(FlashProgress {
                percent: 100,
                stage: "check_only".into(),
                message: "Read-only layout & CRC check passed. Nothing written.".into(),
            });
            return Ok(FlashResult {
                backend: "native-usb-gip (check-only)".into(),
                dry_run: false,
                firmware_sha256: sha,
                ufw_summary: Some(format!("Entry {entry_name}: target bank 0x{:X}, CRC 0x{have_c:04X} (image 0x{want_c:04X})", plan.c_addr)),
                message: "Live hardware checks passed; pass --yes / enable write mode to flash Region C.".into(),
            });
        }

        on_progress(FlashProgress {
            percent: 45,
            stage: "erase_write".into(),
            message: format!("Erasing & writing inactive bank at 0x{:X}...", plan.c_addr),
        });

        let mut ok = false;
        for _ in 1..=REGION_TRIES {
            if self.erase_region(plan.c_addr, plan.region_c.len() as u32, plan.unit)?
                && self.write_and_verify(plan.c_addr, &plan.region_c, on_progress)?
            {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(FlashError::Pad(
                "Failed writing inactive bank after 3 retries; running bank untouched.".into(),
            ));
        }

        on_progress(FlashProgress {
            percent: 85,
            stage: "switch_bank".into(),
            message: format!("Committing inactive bank (zeroing old dir head at 0x{:X})...", plan.kill_addr),
        });

        let zeros = [0u8; KILL_LEN];
        let kill_pkt = build_packet(&c4_write(plan.kill_addr, &zeros)?, self.session_key, None)?;
        self.link.send(&kill_pkt)?;
        self.link.drain(SETTLE)?;
        let kill_crc = self.read_crc(plan.kill_addr, KILL_LEN as u32)?;
        if kill_crc != crc16_xmodem(&zeros) {
            return Err(FlashError::Pad("Failed verifying zeroed dir head".into()));
        }

        let c2_plain = request_reply(
            self.link,
            &c2_result(),
            self.session_key,
            "C2 result",
            REPLY_WAIT_SECS,
            &mut self.logs,
        )?;
        let c2_status = parse_result(&c2_plain)?;
        if c2_status != 0 {
            return Err(FlashError::Pad(format!("C2 returned non-zero status {c2_status}")));
        }

        on_progress(FlashProgress {
            percent: 100,
            stage: "complete".into(),
            message: "Flash verified and committed! Unplug and replug the device.".into(),
        });

        Ok(FlashResult {
            backend: "native-usb-gip".into(),
            dry_run: false,
            firmware_sha256: sha,
            ufw_summary: Some(format!("Flashed {entry_name} -> 0x{:X} (CRC 0x{want_c:04X})", plan.c_addr)),
            message: "Firmware written and verified cleanly. Unplug and replug your device.".into(),
        })
    }
}

/// Live read-only `C0` + multi-key `C1` probe on a connected GIP device.
pub fn probe_connected_gip_keys(
    chip_keys: &[u16],
    existing_session_key: Option<u16>,
    wait_secs: u64,
    verbose: bool,
) -> Result<ProbeResult, FlashError> {
    let keys = if chip_keys.is_empty() {
        &[0x4317u16, 0x86E1, 0xFFFF][..]
    } else {
        chip_keys
    };

    let mut link = UsbGipLink::open_first(wait_secs, verbose)?;
    let device_name = link.device_name.clone();
    let vid_pid = format!("{:04X}:{:04X}", link.vid, link.pid);
    let bcd_device = format!("0x{:04X}", link.bcd_device);

    let mut logs = Vec::new();
    let sk = establish_session_key(&mut link, existing_session_key, &mut logs)?;

    let mut last_key = keys[0];
    let mut last_code = STATUS_KEY_MISMATCH;
    let mut matched_head = None;

    for &ck in keys {
        last_key = ck;
        let (code, head_opt) = query_c1(&mut link, sk, ck, &mut logs)?;
        last_code = code;
        if code == STATUS_OK {
            if let Some(ref head) = head_opt {
                logs.push(format!(
                    "C1 matched chip key 0x{ck:04X}: mode={}, eoffset=0x{:02X}, size=0x{:X}, {} dir entries",
                    head.mode,
                    head.eoffset,
                    head.size,
                    head.entries.len()
                ));
            }
            matched_head = head_opt;
            break;
        }
        if code != STATUS_KEY_MISMATCH {
            break;
        }
    }

    logs.extend(link.take_logs());

    Ok(ProbeResult {
        device_name,
        vid_pid,
        bcd_device,
        session_key_hex: format!("0x{sk:04X}"),
        chip_key_hex: format!("0x{last_key:04X}"),
        status_code: last_code,
        flash_head: matched_head,
        logs,
    })
}

/// Live read-only `C0 + C1` probe on a connected GIP device.
pub fn probe_connected_gip(
    chip_key: u16,
    existing_session_key: Option<u16>,
    wait_secs: u64,
    verbose: bool,
) -> Result<ProbeResult, FlashError> {
    probe_connected_gip_keys(&[chip_key], existing_session_key, wait_secs, verbose)
}

/// Live read-only `C5` CRC read on a connected GIP device.
pub fn crc_connected_gip(
    addr: u32,
    len: u32,
    chip_key: u16,
    existing_session_key: Option<u16>,
    image: Option<&UfwImage>,
    wait_secs: u64,
    verbose: bool,
) -> Result<CrcReadResult, FlashError> {
    let mut link = UsbGipLink::open_first(wait_secs, verbose)?;
    let mut session = GipSession::open(&mut link, chip_key, existing_session_key)?;
    let crc = session.read_crc(addr, len)?;
    let sk = session.session_key;

    let image_crc = image.and_then(|img| {
        img.flash_entries().into_iter().find_map(|(_, raw)| {
            let start = addr as usize;
            let end = start.checked_add(len as usize)?;
            raw.get(start..end).map(crc16_xmodem)
        })
    });

    let mut logs = session.logs;
    logs.extend(link.take_logs());

    Ok(CrcReadResult {
        addr_hex: format!("0x{addr:X}"),
        length_hex: format!("0x{len:X}"),
        status: STATUS_OK,
        crc16_hex: format!("0x{crc:04X}"),
        crc16: crc,
        image_crc16_hex: image_crc.map(|c| format!("0x{c:04X}")),
        matches_image: image_crc.map(|c| c == crc),
        session_key_hex: format!("0x{sk:04X}"),
        logs,
    })
}

/// Cross-platform native USB GIP backend built on `nusb 0.2`.
pub struct NativeUsbGipBackend {
    pub write_enabled: bool,
    pub keep_region_a: bool,
    pub existing_session_key: Option<u16>,
}

impl FlashBackend for NativeUsbGipBackend {
    fn name(&self) -> &'static str {
        "native-usb-gip"
    }

    fn flash(
        &self,
        plan: &FlashPlan,
        firmware_bytes: &[u8],
        on_progress: &mut dyn FnMut(FlashProgress),
    ) -> Result<FlashResult, FlashError> {
        if plan.dry_run {
            return DryRunFlashBackend.flash(plan, firmware_bytes, on_progress);
        }
        let img = UfwImage::parse(firmware_bytes.to_vec(), None)
            .map_err(|e| FlashError::Firmware(e.to_string()))?;
        let chip_key = img.chipkey.unwrap_or(0xFFFF);

        on_progress(FlashProgress {
            percent: 10,
            stage: "handshake".into(),
            message: format!("Opening USB GIP link (chip key 0x{chip_key:04X})..."),
        });

        let mut link = UsbGipLink::open_first(0, false)?;
        let mut session = GipSession::open(&mut link, chip_key, self.existing_session_key)?;
        session.check_and_flash(&img, self.write_enabled, self.keep_region_a, on_progress)
    }
}
