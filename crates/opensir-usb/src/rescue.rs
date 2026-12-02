//! Rescue backend: JieLi BR23 `UBOOT1.00` mass-storage mode (USB `4c4a:2342`) over Linux SG_IO.
//!
//! Protocol from kagaimiq/jl-uboot-tool (MIT): vendor SCSI CDBs `[cmd u16 BE][args][0xFF pad]`.
//! UBOOT only accepts memory writes, so a BR23 loader blob (bring your own; not shipped) is
//! uploaded to RAM and started; it then answers the "LoaderV2" flash commands.
//!
//! macOS cannot do this (IOUSBMassStorageDriver owns the interface): use a Linux live USB.
// ponytail: Linux only; Windows needs IOCTL_SCSI_PASS_THROUGH_DIRECT when someone asks for it.

use opensir_core::jieli::SECTOR;
use opensir_core::rescue::RescuePlan;
use opensir_core::ufw::crc16_xmodem;
use std::fs::{File, OpenOptions};
use std::io::{Error, Result};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

const UBOOT_MEM_WRITE: u16 = 0xFB06;
const UBOOT_JUMP: u16 = 0xFB08;
const LDR_ERASE_SECTOR: u16 = 0xFB01;
const LDR_WRITE_FLASH: u16 = 0xFB04;
const LDR_READ_FLASH: u16 = 0xFD05;
const LDR_READ_ID: u16 = 0xFC0B;
const LDR_USB_BUFF_SIZE: u16 = 0xFC14;

/// BR23 loader load address and argument (target SPI NOR, default clock and SPI mode).
const BR23_LOADER_ADDR: u32 = 0x12000;
const BR23_LOADER_ARG: u16 = 0x0001;
const LOADER_BLOCK: usize = 512;

#[repr(C)]
struct SgIoHdr {
    interface_id: i32,
    dxfer_direction: i32,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: *mut u8,
    cmdp: *const u8,
    sbp: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    usr_ptr: *mut libc::c_void,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: i32,
    duration: u32,
    info: u32,
}

const SG_IO: libc::c_ulong = 0x2285;
const SG_DXFER_TO_DEV: i32 = -2;
const SG_DXFER_FROM_DEV: i32 = -3;

enum Xfer<'a> {
    Out(&'a [u8]),
    In(&'a mut [u8]),
}

fn sg_exec(dev: &File, cdb: &[u8], xfer: Xfer) -> Result<()> {
    let mut sense = [0u8; 32];
    let (dir, ptr, len) = match xfer {
        Xfer::Out(d) => (SG_DXFER_TO_DEV, d.as_ptr().cast_mut(), d.len()),
        Xfer::In(d) => (SG_DXFER_FROM_DEV, d.as_mut_ptr(), d.len()),
    };
    let mut h = SgIoHdr {
        interface_id: i32::from(b'S'),
        dxfer_direction: dir,
        cmd_len: cdb.len() as u8,
        mx_sb_len: sense.len() as u8,
        iovec_count: 0,
        dxfer_len: len as u32,
        dxferp: ptr,
        cmdp: cdb.as_ptr(),
        sbp: sense.as_mut_ptr(),
        timeout: 5000,
        flags: 0,
        pack_id: 0,
        usr_ptr: std::ptr::null_mut(),
        status: 0,
        masked_status: 0,
        msg_status: 0,
        sb_len_wr: 0,
        host_status: 0,
        driver_status: 0,
        resid: 0,
        duration: 0,
        info: 0,
    };
    // SAFETY: h points at live buffers (cdb, sense, data) for the whole synchronous ioctl.
    if unsafe { libc::ioctl(dev.as_raw_fd(), SG_IO, &mut h) } < 0 {
        return Err(Error::last_os_error());
    }
    if h.info & 1 != 0 {
        return Err(Error::other(format!(
            "SCSI transfer failed: host 0x{:02X}, driver 0x{:02X}, sense {}",
            h.host_status,
            h.driver_status,
            hex::encode(&sense[..usize::from(h.sb_len_wr).min(sense.len())])
        )));
    }
    Ok(())
}

fn cdb(cmd: u16, args: &[u8]) -> [u8; 16] {
    let mut c = [0xFFu8; 16];
    c[..2].copy_from_slice(&cmd.to_be_bytes());
    c[2..2 + args.len()].copy_from_slice(args);
    c
}

fn addr_len(addr: u32, len: usize) -> Vec<u8> {
    let mut a = addr.to_be_bytes().to_vec();
    a.extend_from_slice(&(len as u16).to_be_bytes());
    a
}

/// Address, length, 0, CRC16 LE: the argument block for memory and flash writes.
fn write_args(addr: u32, data: &[u8]) -> Vec<u8> {
    let mut a = addr_len(addr, data.len());
    a.push(0);
    a.extend_from_slice(&crc16_xmodem(data).to_le_bytes());
    a
}

/// Finds the first `/dev/sgN` whose SCSI vendor is `BR23` (JieLi UBOOT or its loader).
pub fn find_device() -> Result<PathBuf> {
    for e in std::fs::read_dir("/sys/class/scsi_generic")? {
        let e = e?;
        let vendor = std::fs::read_to_string(e.path().join("device/vendor")).unwrap_or_default();
        if vendor.trim() == "BR23" {
            return Ok(Path::new("/dev").join(e.file_name()));
        }
    }
    Err(Error::new(
        std::io::ErrorKind::NotFound,
        "no BR23 UBOOT device: hold the pad in Mask-ROM (lsusb shows 4c4a:2342) and run `sudo modprobe sg`",
    ))
}

pub struct Rescue {
    dev: File,
    io_max: usize,
}

impl Rescue {
    /// Opens the device. In `UBOOT` mode the loader must be supplied; once it runs (until
    /// the pad is unplugged) later opens skip the upload.
    pub fn open(path: &Path, loader: Option<&Path>) -> Result<Self> {
        let dev = OpenOptions::new().read(true).write(true).open(path)?;
        let mut inq = [0u8; 36];
        sg_exec(&dev, &[0x12, 0, 0, 0, inq.len() as u8, 0], Xfer::In(&mut inq))?;
        let product = String::from_utf8_lossy(&inq[16..32]).trim().to_string();
        if product.starts_with("UBOOT") {
            let loader = loader.ok_or_else(|| {
                Error::other("device is in UBOOT mode: pass --loader <br23loader.bin> (from kagaimiq/jl-uboot-tool)")
            })?;
            let blob = std::fs::read(loader)?;
            let mut at = BR23_LOADER_ADDR;
            for block in blob.chunks(LOADER_BLOCK) {
                sg_exec(&dev, &cdb(UBOOT_MEM_WRITE, &write_args(at, block)), Xfer::Out(block))?;
                at += block.len() as u32;
            }
            let mut args = BR23_LOADER_ADDR.to_be_bytes().to_vec();
            args.extend_from_slice(&BR23_LOADER_ARG.to_be_bytes());
            let mut resp = [0u8; 16];
            sg_exec(&dev, &cdb(UBOOT_JUMP, &args), Xfer::In(&mut resp))?;
            std::thread::sleep(Duration::from_millis(200));
        }
        let mut r = Rescue { dev, io_max: 512 };
        let buf = r.cmd(LDR_USB_BUFF_SIZE, &[])?;
        let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if (256..=0x1000).contains(&n) {
            r.io_max = n;
        }
        Ok(r)
    }

    fn cmd(&mut self, cmd: u16, args: &[u8]) -> Result<[u8; 14]> {
        let mut resp = [0u8; 16];
        sg_exec(&self.dev, &cdb(cmd, args), Xfer::In(&mut resp))?;
        if resp[..2] != cmd.to_be_bytes() {
            return Err(Error::other(format!("loader answered 0x{:02X}{:02X} to 0x{cmd:04X}", resp[0], resp[1])));
        }
        Ok(resp[2..].try_into().expect("14 bytes"))
    }

    /// JEDEC ID of the SPI flash.
    pub fn flash_id(&mut self) -> Result<u32> {
        let r = self.cmd(LDR_READ_ID, &[])?;
        Ok(u32::from_be_bytes([0, r[0], r[1], r[2]]))
    }

    pub fn read(&mut self, addr: u32, len: usize, progress: &mut dyn FnMut(usize)) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        for (i, chunk) in out.chunks_mut(self.io_max).enumerate() {
            let at = addr + (i * self.io_max) as u32;
            sg_exec(&self.dev, &cdb(LDR_READ_FLASH, &addr_len(at, chunk.len())), Xfer::In(chunk))?;
            progress(i * self.io_max + chunk.len());
        }
        Ok(out)
    }

    /// Reads `len` bytes from 0 twice; errors unless both reads match.
    pub fn read_verified(&mut self, len: usize, progress: &mut dyn FnMut(usize)) -> Result<Vec<u8>> {
        let a = self.read(0, len, &mut |n| progress(n))?;
        let b = self.read(0, len, &mut |n| progress(len + n))?;
        if a != b {
            return Err(Error::other("two full reads differ: USB link unreliable, nothing written"));
        }
        Ok(a)
    }

    /// Erases, writes and reads back each changed sector of `plan`.
    pub fn apply(&mut self, plan: &RescuePlan, progress: &mut dyn FnMut(usize, u32)) -> Result<()> {
        for (i, &s) in plan.sectors.iter().enumerate() {
            progress(i, s);
            let want = &plan.after[s as usize..(s + SECTOR) as usize];
            self.cmd(LDR_ERASE_SECTOR, &s.to_be_bytes())?;
            for (j, chunk) in want.chunks(self.io_max).enumerate() {
                let at = s + (j * self.io_max) as u32;
                sg_exec(&self.dev, &cdb(LDR_WRITE_FLASH, &write_args(at, chunk)), Xfer::Out(chunk))?;
            }
            if self.read(s, SECTOR as usize, &mut |_| {})? != want {
                return Err(Error::other(format!("readback of sector 0x{s:X} does not match; stop and re-run")));
            }
        }
        Ok(())
    }
}
