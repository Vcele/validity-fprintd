# validity-fprintd

A native Rust driver and fprintd-compatible daemon for the **Synaptics / Validity `06cb:009a`**
("Metallica MIS Touch") fingerprint sensor found in the ThinkPad T480, T480s, X1 Carbon 6th gen
and similar 2018 models.

It replaces fprintd + libfprint-tod + the vfs0090 TOD driver (or python-validity + open-fprintd)
with a single binary that speaks the sensor protocol itself and serves fprintd's D-Bus API, so
PAM (`pam_fprintd`), GNOME and KDE fingerprint settings, and the `fprintd-*` tools work unchanged.

## Why

- **Fast**: the encrypted session to the sensor is opened once and kept. The libfprint driver
  did a USB reset, flash read and TLS handshake (~1 s) on every verification; here a
  verification only costs the scan and the sensor's own on-chip match (~0.9 s).
- **Complete**: enroll, verify, identify, list and delete fingers on the chip, duplicate-finger
  detection on enrollment, plus calibration, pairing, firmware upload and factory reset — no
  python-validity needed.
- **Correct for your sensor**: the capture program is built at runtime from the sensor's own
  factory calibration (the TOD driver compiled in its author's values).
- **Secure**: verifies every record MAC, uses an ephemeral ECDH key and random IVs, checks the
  sensor's firmware-signed key, and matches only the claiming user's prints.
- Survives suspend/resume and unplugging, releases the device when a client disappears, and uses
  polkit exactly like fprintd.

Templates never leave the sensor (match-on-chip); the daemon stores nothing on the host.

## Requirements

- A `06cb:009a` sensor (`lsusb | grep 06cb:009a`). Other Validity sensors (138a:0090/0097,
  06cb:009d) are not supported (yet).
- Linux with libusb, systemd and D-Bus; root for the daemon (it reads the DMI serial the pairing
  is bound to).
- Lenovo's Windows driver package `nz3gf07w.exe`: the build extracts the vendor data it needs
  from it (see [Vendor data](#vendor-data)). The Nix package downloads it automatically.

## Installation

### NixOS (flake)

```nix
{
  inputs.validity-fprintd.url = "github:Vcele/validity-fprintd";

  outputs = { nixpkgs, validity-fprintd, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        validity-fprintd.nixosModules.default
        {
          nixpkgs.config.allowUnfree = true; # the binary embeds Synaptics data blobs
          services.validity-fprintd.enable = true;
          # Optional: calibration data from an earlier python-validity setup.
          # services.validity-fprintd.calibDataFile = ./calib-data.bin;
          security.pam.services.sudo.fprintAuth = true;
        }
      ];
    };
  };
}
```

The module sets `services.fprintd.package` to this daemon, so every existing fprintd
integration (PAM `fprintAuth`, D-Bus activation, polkit) applies. Don't combine it with
`services.fprintd.tod` or python-validity.

### Other distributions

Untested so far — reports welcome.

```sh
tools/fetch-driver.sh          # downloads nz3gf07w.exe, extracts vendor/synaWudfBioUsb.dll
cargo build --release
sudo install -Dm755 target/release/validity-fprintd /usr/local/bin/validity-fprintd
```

Keep the distribution's `fprintd` package installed (for `pam_fprintd.so`, the D-Bus policy and
the polkit actions) but run this daemon instead of it:

```sh
sudo systemctl edit fprintd.service
# [Service]
# ExecStart=
# ExecStart=/usr/local/bin/validity-fprintd daemon
sudo systemctl restart fprintd
```

Remove libfprint TOD drivers and python-validity / open-fprintd first.

## First-time setup

A sensor that was used with python-validity, the libfprint TOD driver or Windows is already
paired; the daemon works immediately and keeps the enrolled fingers (users are mapped to
`S-1-5-21-111111111-1111111111-1111111111-<uid>`, python-validity's convention; use
`services.validity-fprintd.sidMap` / `--sid user=SID` for other identities).

For a new, reset or Windows-paired sensor (stop the daemon first):

```sh
sudo validity-fprintd factory-reset --erase-all-fingerprints   # only if paired elsewhere
sudo validity-fprintd pair --erase-all-fingerprints
sudo validity-fprintd upload-firmware 6_07f_lenovo_mis_qm.xpfwext   # from nz3gf07w.exe
sudo validity-fprintd calibrate --write          # keep fingers off the sensor
```

Pairing binds the sensor to this machine's DMI product name and serial. Note that the Windows
driver erases the sensor's fingerprint database when the machine GUID stored on the sensor does
not match its own, so dual-booting with the Synaptics Windows driver is likely to cost you your
enrolled fingers.

## Usage

Enroll and manage fingers with your desktop's settings or the standard tools:

```sh
fprintd-enroll -f right-index-finger
fprintd-verify
fprintd-list $USER
fprintd-delete $USER
```

Diagnostics (stop the daemon first, run as root):

| Command | Purpose |
|---|---|
| `validity-fprintd info` | sensor, ROM, firmware, calibration state, enrolled fingers |
| `validity-fprintd identify [--user NAME] [--repeat N]` | scan and match, with timings |
| `validity-fprintd enroll USER [FINGER]` | enroll without D-Bus |
| `validity-fprintd delete ID` | delete a database record |
| `validity-fprintd calibrate [--write]` | recalibrate (dry run by default) |
| `validity-fprintd bench` | session setup and command latency |
| `validity-fprintd led white\|red\|off [--blink]` | LED test |

`RUST_LOG=debug` (or `trace` with `--trace`) shows the protocol exchange.

## Vendor data

The sensor only accepts a few encrypted command packets (init, database write-enable, reset)
and a signed flash partition table that Synaptics created; their key lives in the sensor ROM,
so every driver — Windows included — replays the same bytes. The capture program and a
certificate also come from the Windows driver.

None of this is in the repository: `build.rs` extracts it from `synaWudfBioUsb.dll` in Lenovo's
`nz3gf07w.exe` at build time and verifies every piece by SHA-256. Set `VALIDITY_DRIVER_DLL` to
use a DLL from elsewhere. The resulting binary contains this vendor data.

## How it works

See [PROTOCOL.md](PROTOCOL.md) for the protocol: USB transport, the TLS-like secure channel and
pairing, the complete command table recovered from the Windows driver, capture programs,
on-chip matching and enrollment, the template database, flash layout, LED scripts and
calibration.

Source layout: `usb.rs` (transport), `tls.rs` (secure channel), `link.rs` (session + flash
primitives), `prog.rs` (capture programs), `sensor.rs` (scan / match / enroll / calibrate /
database), `setup.rs` (pairing, firmware, reset), `led.rs`, `worker.rs` (sensor thread),
`daemon.rs` (fprintd D-Bus service).

## Credits

- [python-validity](https://github.com/uunicorn/python-validity) by uunicorn — the original
  reverse engineering of this sensor family; most of the protocol handling here is a port of it.
- [libfprint-tod-vfs0090](https://gitlab.freedesktop.org/3v1n0/libfprint-tod-vfs0090) by Marco
  Trevisan and [bingch's 009a fork](https://gitlab.com/bingch/libfprint-tod-vfs0090).
- [fprintd](https://gitlab.freedesktop.org/libfprint/fprintd) for the D-Bus interface and PAM module.

This project is not affiliated with Synaptics or Lenovo.

## License

MIT — see [LICENSE](LICENSE), which also carries python-validity's notice for the ported parts.
