//! Raw USB transport. The sensor exposes:
//!   0x01 bulk out  – commands
//!   0x81 bulk in   – command replies
//!   0x82 bulk in   – raw image data (calibration)
//!   0x83 interrupt – scan/match events

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use log::{debug, trace};
use rusb::{Context, DeviceHandle, UsbContext};

use crate::error::{Error, Result};

pub const VID: u16 = 0x06cb;
pub const PID: u16 = 0x009a;

const EP_OUT: u8 = 0x01;
const EP_IN: u8 = 0x81;
const EP_IMAGE: u8 = 0x82;
const EP_INT: u8 = 0x83;

const CMD_TIMEOUT: Duration = Duration::from_secs(15);
/// Granularity at which interrupt waits check for cancellation.
const INT_POLL: Duration = Duration::from_millis(100);

pub struct Usb {
    handle: DeviceHandle<Context>,
    buf: Vec<u8>,
    pub trace: bool,
}

impl Usb {
    pub fn open(reset: bool) -> Result<Self> {
        let ctx = Context::new()?;
        let handle = ctx
            .open_device_with_vid_pid(VID, PID)
            .ok_or(Error::Usb(rusb::Error::NoDevice))?;

        if reset {
            // Drops any stale TLS session / half-finished capture on the sensor side.
            debug!("resetting USB device");
            handle.reset()?;
        }

        let _ = handle.set_auto_detach_kernel_driver(true);
        if handle.active_configuration()? != 1 {
            handle.set_active_configuration(1)?;
        }
        handle.claim_interface(0)?;

        Ok(Self {
            handle,
            buf: vec![0; 100 * 1024],
            trace: false,
        })
    }

    /// Sends one command and returns the reply.
    pub fn cmd(&mut self, out: &[u8]) -> Result<Vec<u8>> {
        if self.trace {
            trace!(">cmd> {}", hex::encode(out));
        }
        let n = self.handle.write_bulk(EP_OUT, out, CMD_TIMEOUT)?;
        if n != out.len() {
            return Err(Error::Proto(format!(
                "short write: {n} of {} bytes",
                out.len()
            )));
        }
        let n = self.handle.read_bulk(EP_IN, &mut self.buf, CMD_TIMEOUT)?;
        let rsp = self.buf[..n].to_vec();
        if self.trace {
            trace!("<cmd< {}", hex::encode(&rsp));
        }
        Ok(rsp)
    }

    /// Reads a bulk image transfer (used during calibration).
    pub fn read_image(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 1024 * 1024];
        let n = self
            .handle
            .read_bulk(EP_IMAGE, &mut buf, Duration::from_secs(10))?;
        buf.truncate(n);
        trace!("<img< {n} bytes");
        Ok(buf)
    }

    /// Waits for the next interrupt message. Checks `cancel` every 100ms; `timeout` of `None` waits forever.
    pub fn wait_int(&mut self, cancel: &AtomicBool, timeout: Option<Duration>) -> Result<Vec<u8>> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut buf = [0u8; 1024];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            match self.handle.read_interrupt(EP_INT, &mut buf, INT_POLL) {
                Ok(n) => {
                    let msg = buf[..n].to_vec();
                    if self.trace {
                        trace!("<int< {}", hex::encode(&msg));
                    }
                    return Ok(msg);
                }
                Err(rusb::Error::Timeout) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(Error::Timeout);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Discards any interrupts left over from a previous operation.
    pub fn drain_int(&mut self) {
        let mut buf = [0u8; 1024];
        while let Ok(n) = self
            .handle
            .read_interrupt(EP_INT, &mut buf, Duration::from_millis(1))
        {
            debug!("dropping stale interrupt {}", hex::encode(&buf[..n]));
        }
    }
}

impl Drop for Usb {
    fn drop(&mut self) {
        let _ = self.handle.release_interface(0);
    }
}
