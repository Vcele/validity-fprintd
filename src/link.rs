//! Low-level connection: USB transport + secure channel + flash/register primitives.
//!
//! Usable before the sensor is paired or has firmware, which the setup commands need;
//! [`crate::sensor::Sensor`] builds the scanning API on top of it.

use log::{debug, info};

use crate::blobs;
use crate::bytes::{check_status, status, Reader, Writer};
use crate::error::{proto, Error, Result};
use crate::tls::Tls;
use crate::usb::Usb;

/// Status for "nothing to commit" from the cleanup command.
const STATUS_NOTHING_TO_COMMIT: u16 = 0x0491;
/// Flash chunk size used by the Windows driver for reads and writes.
pub const FLASH_CHUNK: usize = 0x1000;

#[derive(Debug, Clone, Copy)]
pub struct FirmwareInfo {
    pub major: u16,
    pub minor: u16,
    pub modules: u16,
    pub buildtime: u32,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // decoded for diagnostics
pub struct Partition {
    pub id: u8,
    pub typ: u8,
    pub access: u16,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct FlashInfo {
    pub jedec: (u16, u16),
    pub blocks: u16,
    pub blocksize: u16,
    pub partitions: Vec<Partition>,
}

impl FlashInfo {
    pub fn size(&self) -> u32 {
        self.blocks as u32 * self.blocksize as u32
    }
}

pub struct Link {
    pub usb: Usb,
    pub tls: Tls,
}

impl Link {
    /// Resets the USB device and runs the plain-text init sequence.
    pub fn connect(trace: bool) -> Result<Self> {
        let t = std::time::Instant::now();
        let tls = Tls::from_dmi()?;
        let mut usb = Usb::open(true)?;
        usb.trace = trace;
        debug!("USB open + reset: {:?}", t.elapsed());

        check_status(&usb.cmd(&[0x01])?)?;
        check_status(&usb.cmd(&[0x19])?)?;
        let fwext = usb.cmd(&[0x43, 0x02])?;
        check_status(&usb.cmd(blobs::INIT_HARDCODED)?)?;
        if status(&fwext)? != 0 {
            info!("firmware extension not running, sending clean-slate init");
            usb.cmd(blobs::INIT_HARDCODED_CLEAN_SLATE)?;
        }
        debug!("plain init done: {:?}", t.elapsed());
        Ok(Self { usb, tls })
    }

    /// Loads the paired keys from the cert partition and establishes the secure channel.
    pub fn open_tls(&mut self) -> Result<()> {
        let t = std::time::Instant::now();
        let cert = self.read_flash(1, 0, FLASH_CHUNK as u32)?;
        debug!("cert partition read: {:?}", t.elapsed());
        self.tls.parse_tls_flash(&cert)?;
        debug!("cert partition verified: {:?}", t.elapsed());
        let r = self.tls.handshake(&mut self.usb);
        debug!("handshake done: {:?}", t.elapsed());
        r
    }

    pub fn cmd(&mut self, c: &[u8]) -> Result<Vec<u8>> {
        self.tls.cmd(&mut self.usb, c)
    }

    /// Runs a command, checks its status and returns the payload after the status word.
    pub fn cmd_ok(&mut self, c: &[u8]) -> Result<Vec<u8>> {
        let mut rsp = self.cmd(c)?;
        check_status(&rsp)?;
        rsp.drain(..2);
        Ok(rsp)
    }

    pub fn reboot(&mut self) -> Result<()> {
        self.cmd_ok(&[0x05, 0x02, 0x00]).map(|_| ())
    }

    pub fn write_enable(&mut self) -> Result<()> {
        self.cmd_ok(blobs::DB_WRITE_ENABLE).map(|_| ())
    }

    pub fn call_cleanups(&mut self) -> Result<()> {
        match status(&self.cmd(&[0x1a])?)? {
            0 | STATUS_NOTHING_TO_COMMIT => Ok(()),
            s => Err(Error::Status(s)),
        }
    }

    /// Runs `f` with flash/database writes enabled, always committing afterwards.
    pub fn with_write<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.write_enable()?;
        let r = f(self);
        let c = self.call_cleanups();
        let v = r?;
        c?;
        Ok(v)
    }

    pub fn flash_info(&mut self) -> Result<FlashInfo> {
        let rsp = self.cmd_ok(&[0x3e])?;
        let mut r = Reader::new(&rsp);
        let jedec = (r.u16()?, r.u16()?);
        let blocks = r.u16()?;
        let _ = r.u16()?;
        let blocksize = r.u16()?;
        let _ = r.u16()?;
        let count = r.u16()?;
        let mut partitions = Vec::new();
        for _ in 0..count {
            partitions.push(Partition {
                id: r.u8()?,
                typ: r.u8()?,
                access: r.u16()?,
                offset: r.u32()?,
                size: r.u32()?,
            });
        }
        Ok(FlashInfo {
            jedec,
            blocks,
            blocksize,
            partitions,
        })
    }

    pub fn fw_info(&mut self, partition: u8) -> Result<Option<FirmwareInfo>> {
        let rsp = self.cmd(&[0x43, partition])?;
        if rsp == [0xb0, 0x04] {
            return Ok(None);
        }
        check_status(&rsp)?;
        let mut r = Reader::new(&rsp[2..]);
        Ok(Some(FirmwareInfo {
            major: r.u16()?,
            minor: r.u16()?,
            modules: r.u16()?,
            buildtime: r.u32()?,
        }))
    }

    pub fn read_flash(&mut self, partition: u8, addr: u32, size: u32) -> Result<Vec<u8>> {
        let cmd = Writer::new()
            .u8(0x40)
            .u8(partition)
            .u8(1)
            .u16(0)
            .u32(addr)
            .u32(size)
            .build();
        let rsp = self.cmd_ok(&cmd)?;
        let mut r = Reader::new(&rsp);
        let sz = r.u32()? as usize;
        r.u16()?;
        Ok(r.take(sz)?.to_vec())
    }

    pub fn read_flash_all(&mut self, partition: u8, start: u32, size: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(size);
        let mut addr = start;
        while out.len() < size {
            out.extend(self.read_flash(partition, addr, FLASH_CHUNK as u32)?);
            addr += FLASH_CHUNK as u32;
        }
        out.truncate(size);
        Ok(out)
    }

    pub fn write_flash(&mut self, partition: u8, addr: u32, data: &[u8]) -> Result<()> {
        let cmd = Writer::new()
            .u8(0x41)
            .u8(partition)
            .u8(1)
            .u16(0)
            .u32(addr)
            .u32(data.len() as u32)
            .bytes(data)
            .build();
        self.with_write(|l| l.cmd_ok(&cmd)).map(|_| ())
    }

    pub fn write_flash_all(&mut self, partition: u8, start: u32, data: &[u8]) -> Result<()> {
        for (i, chunk) in data.chunks(FLASH_CHUNK).enumerate() {
            self.write_flash(partition, start + (i * FLASH_CHUNK) as u32, chunk)?;
        }
        Ok(())
    }

    pub fn erase_flash(&mut self, partition: u8) -> Result<()> {
        self.with_write(|l| l.cmd_ok(&[0x3f, partition]))
            .map(|_| ())
    }

    pub fn write_fw_signature(&mut self, partition: u8, signature: &[u8]) -> Result<()> {
        let cmd = Writer::new()
            .u8(0x42)
            .u8(partition)
            .u8(0)
            .u16(signature.len() as u16)
            .bytes(signature)
            .build();
        self.cmd_ok(&cmd).map(|_| ())
    }

    pub fn read_hw_reg32(&mut self, addr: u32) -> Result<u32> {
        let rsp = self.cmd_ok(&Writer::new().u8(7).u32(addr).u8(4).build())?;
        Reader::new(&rsp).u32()
    }

    pub fn write_hw_reg32(&mut self, addr: u32, value: u32) -> Result<()> {
        self.cmd_ok(&Writer::new().u8(8).u32(addr).u32(value).u8(4).build())
            .map(|_| ())
    }

    /// Returns (major, minor) of the sensor hardware (command 0x75).
    pub fn identify_sensor(&mut self) -> Result<(u16, u16)> {
        let rsp = self.cmd_ok(&[0x75])?;
        let mut r = Reader::new(&rsp);
        if r.u32()? != 0 {
            return Err(proto!("unexpected identify_sensor reply"));
        }
        let minor = r.u16()?;
        let major = r.u16()?;
        Ok((major, minor))
    }
}
