//! validity-fprintd: native Rust driver and fprintd-compatible daemon for the
//! Synaptics/Validity 06cb:009a ("Metallica MIS") fingerprint sensor.

mod blobs;
mod bytes;
mod daemon;
mod db;
mod error;
mod fingers;
mod led;
mod link;
mod prog;
mod sensor;
mod setup;
mod tls;
mod usb;
mod worker;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use log::info;

use crate::db::Sid;
use crate::prog::CaptureMode;
use crate::sensor::{EnrollEvent, OpenOptions, Sensor};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Calibration data produced when the sensor was paired (python-validity's calib-data.bin).
    #[arg(
        long,
        global = true,
        env = "VALIDITY_CALIB_DATA",
        default_value = "/var/lib/validity-fprintd/calib-data.bin"
    )]
    calib_data: PathBuf,

    /// Log every USB transfer and TLS record (needs RUST_LOG=trace).
    #[arg(long, global = true)]
    trace: bool,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the fprintd-compatible D-Bus service.
    Daemon {
        /// Map a user to the SID their prints were enrolled under, e.g. alice=S-1-5-21-...-1000.
        #[arg(long = "sid", value_name = "USER=SID")]
        sid_map: Vec<String>,
    },
    /// Show sensor, firmware and database information.
    Info,
    /// Dump the on-chip template database.
    List,
    /// Wait for a finger and identify it against the on-chip database.
    Identify {
        /// Only compare against this local user's templates (what verification does).
        #[arg(long)]
        user: Option<String>,
        /// Number of touches to measure.
        #[arg(long, default_value_t = 1)]
        repeat: u32,
    },
    /// Re-calibrate the sensor. Keep fingers off it! Without --write it only compares the result
    /// with the current calibration data.
    Calibrate {
        /// Store the result: flash partition 6 and the --calib-data file.
        #[arg(long)]
        write: bool,
    },
    /// Pair an unpaired / factory-reset sensor with this computer.
    Pair {
        /// Required: pairing creates new keys and an empty fingerprint database.
        #[arg(long)]
        erase_all_fingerprints: bool,
    },
    /// Upload the firmware extension (6_07f_lenovo_mis_qm.xpfwext from Lenovo's nz3gf07w.exe).
    UploadFirmware { file: PathBuf },
    /// Wipe pairing, firmware extension and all fingerprints.
    FactoryReset {
        #[arg(long)]
        erase_all_fingerprints: bool,
    },
    /// Enroll a finger for a local user directly (without D-Bus).
    Enroll {
        user: String,
        #[arg(default_value = "right-index-finger")]
        finger: String,
    },
    /// Delete a database record (user or finger) by id, as shown by `list`.
    Delete { dbid: u16 },
    /// Measure session setup and command round-trip latency.
    Bench,
    /// Light the LED: `white`, `red`, `off`, or `raw:<hex>` (a raw 0x39 LED script).
    Led {
        pattern: String,
        /// Blink instead of a steady light.
        #[arg(long)]
        blink: bool,
        /// How long to keep it on.
        #[arg(long, default_value_t = 5)]
        secs: u32,
    },
}

fn open(cli: &Cli) -> Result<Sensor> {
    let calib_data = match std::fs::read(&cli.calib_data) {
        Ok(d) => Some(d),
        Err(e) => {
            log::warn!("cannot read {}: {e}", cli.calib_data.display());
            None
        }
    };
    Ok(Sensor::open(&OpenOptions {
        calib_data,
        trace: cli.trace,
    })?)
}

fn parse_sid_map(entries: &[String]) -> Result<HashMap<String, Sid>> {
    entries
        .iter()
        .map(|e| {
            let (user, sid) = e
                .split_once('=')
                .with_context(|| format!("expected USER=SID, got {e}"))?;
            Ok((user.to_owned(), Sid::parse(sid)?))
        })
        .collect()
}

fn print_db(s: &mut Sensor) -> Result<()> {
    let users = s.users()?;
    if users.is_empty() {
        println!("database is empty");
    }
    for u in users {
        let ident = u
            .identity
            .map(|i| i.to_string())
            .unwrap_or_else(|| "?".into());
        let local = ident
            .rsplit('-')
            .next()
            .and_then(|uid| uid.parse::<u32>().ok())
            .filter(|uid| Sid::for_uid(*uid).to_string() == ident)
            .and_then(|uid| nix::unistd::User::from_uid(uid.into()).ok().flatten())
            .map(|u| format!(" (local user {})", u.name))
            .unwrap_or_default();
        println!("user record {:3}: {ident}{local}", u.dbid);
        let subtypes: Vec<u16> = u.fingers.iter().map(|f| f.subtype).collect();
        let names = fingers::names_for(&subtypes);
        for f in &u.fingers {
            let name = names
                .iter()
                .find(|(st, _)| *st == f.subtype)
                .map(|(_, n)| *n)
                .unwrap_or("?");
            println!(
                "    finger record {:3}: subtype {:#04x} -> {name}",
                f.dbid, f.subtype
            );
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp(None)
        .init();
    let cli = Cli::parse();
    let cancel = AtomicBool::new(false);

    match &cli.cmd {
        Command::Daemon { sid_map } => {
            let calib_data = std::fs::read(&cli.calib_data).ok();
            if calib_data.is_none() {
                log::warn!("no calibration data at {}", cli.calib_data.display());
            }
            let worker = worker::Worker::spawn(OpenOptions {
                calib_data,
                trace: cli.trace,
            });
            let cfg = daemon::Config {
                sid_map: parse_sid_map(sid_map)?,
            };
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
                .block_on(daemon::run(worker, cfg))?;
        }
        Command::Info => {
            let mut s = open(&cli)?;
            let i = s.info.clone();
            println!(
                "sensor:   {} (hw {:#x}/{:#x})",
                i.name, i.hw_major, i.hw_minor
            );
            println!(
                "rom:      {}.{} build {} product {:#x}",
                i.rom.major, i.rom.minor, i.rom.build, i.rom.product
            );
            if let Some(fw) = i.fw {
                println!(
                    "fwext:    {}.{} ({} modules, built {})",
                    fw.major, fw.minor, fw.modules, fw.buildtime
                );
            }
            println!(
                "calib:    clean slate on flash {}",
                if s.check_clean_slate()? {
                    "ok"
                } else {
                    "MISSING/INVALID"
                }
            );
            print_db(&mut s)?;
        }
        Command::List => print_db(&mut open(&cli)?)?,
        Command::Identify { user, repeat } => {
            let mut s = open(&cli)?;
            let restrict = match user {
                Some(name) => {
                    let pw = nix::unistd::User::from_name(name)?
                        .with_context(|| format!("unknown user {name}"))?;
                    let rec = s
                        .lookup_user(&Sid::for_uid(pw.uid.as_raw()))?
                        .with_context(|| format!("{name} has no prints"))?;
                    Some(rec.dbid)
                }
                None => None,
            };
            let mut done = 0;
            while done < *repeat {
                println!("place your finger on the sensor...");
                let t = Instant::now();
                if let Some(retry) = s.capture(CaptureMode::Identify, &cancel, &mut |e| {
                    log::debug!("{e:?}")
                })? {
                    println!("bad scan ({retry:?}), try again");
                    continue;
                }
                let t_scan = t.elapsed();
                let m = s.match_finger(&cancel, restrict)?;
                println!("capture {t_scan:?}, match {:?}", t.elapsed() - t_scan);
                done += 1;
                match m {
                    Some(m) => {
                        s.led_ok()?;
                        let user = s.get_user(m.user_dbid as u16)?;
                        let ident = user
                            .and_then(|u| u.identity)
                            .map(|i| i.to_string())
                            .unwrap_or_default();
                        println!(
                            "match: user record {} ({ident}), finger subtype {:#x}",
                            m.user_dbid, m.subtype
                        );
                    }
                    None => {
                        s.led_fail()?;
                        println!("no match");
                    }
                }
                // Give the finger time to lift before the next round.
                std::thread::sleep(std::time::Duration::from_millis(1000));
            }
        }
        Command::Calibrate { write } => {
            let mut s = open(&cli)?;
            let old = s.calib_data().to_vec();
            println!("calibrating — keep fingers off the sensor");
            let (calib, slate) = s.calibrate()?;
            if old.len() == calib.len() {
                // Compare the signed per-pixel offsets (each line has an 8-byte header).
                let diffs: Vec<i32> = old
                    .chunks(120)
                    .zip(calib.chunks(120))
                    .flat_map(|(a, b)| {
                        a[8..]
                            .iter()
                            .zip(&b[8..])
                            .map(|(&x, &y)| (x as i8 as i32 - y as i8 as i32).abs())
                    })
                    .collect();
                let mean = diffs.iter().sum::<i32>() as f64 / diffs.len() as f64;
                println!(
                    "compared with current calibration: mean |diff| {mean:.2}, max {}",
                    diffs.iter().max().unwrap()
                );
            }
            if *write {
                s.persist_clean_slate(&slate)?;
                std::fs::write(&cli.calib_data, &calib)
                    .with_context(|| format!("writing {}", cli.calib_data.display()))?;
                println!(
                    "calibration stored on the sensor and in {}",
                    cli.calib_data.display()
                );
            } else {
                println!("dry run: nothing written (use --write to store it)");
            }
        }
        Command::Pair {
            erase_all_fingerprints,
        } => {
            if !erase_all_fingerprints {
                bail!("pairing erases every enrolled fingerprint; pass --erase-all-fingerprints");
            }
            setup::pair(&mut link::Link::connect(cli.trace)?)?;
            println!("paired. Next: upload-firmware (if needed), then calibrate --write");
        }
        Command::UploadFirmware { file } => {
            let fw = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
            let mut l = link::Link::connect(cli.trace)?;
            l.open_tls()?;
            setup::upload_firmware(&mut l, &fw)?;
        }
        Command::FactoryReset {
            erase_all_fingerprints,
        } => {
            if !erase_all_fingerprints {
                bail!("factory reset erases the pairing and every fingerprint; pass --erase-all-fingerprints");
            }
            setup::factory_reset(&mut link::Link::connect(cli.trace)?)?;
        }
        Command::Enroll { user, finger } => {
            let subtype = fingers::subtype(finger)
                .with_context(|| format!("unknown finger name {finger}"))?;
            let pw = nix::unistd::User::from_name(user)?
                .with_context(|| format!("unknown user {user}"))?;
            let sid = Sid::for_uid(pw.uid.as_raw());
            let mut s = open(&cli)?;
            println!("enrolling {finger} for {user} ({sid}); touch the sensor repeatedly");
            let rec = s.enroll(
                &sid,
                subtype,
                true,
                &cancel,
                &mut |e| match e {
                    EnrollEvent::StagePassed(n) => println!("  stage {n} ok"),
                    EnrollEvent::Retry(r) => println!("  retry ({r:?})"),
                },
                &mut |_| {},
            )?;
            println!("enrolled as record {rec}");
        }
        Command::Delete { dbid } => {
            let mut s = open(&cli)?;
            s.del_record(*dbid)?;
            print_db(&mut s)?;
        }
        Command::Led {
            pattern,
            blink,
            secs,
        } => {
            let mut s = open(&cli)?;
            let ms = secs * 1000;
            let script = match pattern.as_str() {
                "off" => blobs::LED_OFF.to_vec(),
                "white" | "red" => {
                    let ch = if pattern == "white" {
                        led::WHITE
                    } else {
                        led::RED
                    };
                    if *blink {
                        led::windows_pulse(ch, 500, 50, ms, 0, 100)
                    } else {
                        led::windows_pulse(ch, 1000, 100, ms, 0, 100)
                    }
                }
                raw => hex::decode(
                    raw.strip_prefix("raw:")
                        .with_context(|| format!("unknown pattern {raw}"))?,
                )
                .context("bad hex")?,
            };
            s.led(&script)?;
            std::thread::sleep(std::time::Duration::from_millis(ms as u64));
            s.led(&blobs::LED_OFF)?;
        }
        Command::Bench => {
            let t = Instant::now();
            let mut s = open(&cli)?;
            let t_open = t.elapsed();
            let n = 50;
            let t = Instant::now();
            for _ in 0..n {
                s.cmd_ok(&[0x01])?;
            }
            let rtt = t.elapsed() / n;
            info!("session setup {t_open:?}, encrypted command round-trip {rtt:?}");
            println!("open: {t_open:?}\nround-trip: {rtt:?}");
            if rtt.as_millis() > 100 {
                bail!("unexpectedly slow round-trip");
            }
        }
    }
    Ok(())
}
