# Synaptics/Validity 06cb:009a protocol notes

Sensor: "Metallica MIS Touch", 57K0 FM-3367-00x (hardware 0x190 / 0x4a or 0x5a, sensor type 0x199),
ROM 6.7 build 164, firmware extension 1.2 (`6_07f_lenovo_mis_qm.xpfwext`), Winbond W25Q80B flash.

Sources, in order of authority:

1. The Windows driver `synaWudfBioUsb.dll` from Lenovo package `nz3gf07w.exe`
   (x64, built 2020-04-07 from Synaptics `usdk5` 5.3.3542.26, not stripped). Decompiled with Ghidra 12.
2. python-validity (uunicorn), which reverse-engineered the same DLL; most framing below was
   first documented there.
3. libfprint-tod-vfs0090 (bingch) — a replay of fixed byte sequences, useful only as a cross-check.
4. Live experiments on a T480s sensor (LED format, timings).

Everything here is implemented in `src/`; file references point at the implementation.

## Transport (`usb.rs`)

| Endpoint | Type | Use |
|---|---|---|
| 0x01 | bulk out | commands |
| 0x81 | bulk in | command replies (≤ 100 KiB) |
| 0x82 | bulk in | raw image data (calibration only) |
| 0x83 | interrupt in | 5-byte scan / match events |

Every reply starts with a little-endian u16 status (0 = OK). All integers are little-endian unless noted.

## Session setup (`link.rs`), measured

| Step | Time |
|---|---|
| USB reset, claim interface 0 | 245 ms |
| Plain init: `01`, `19`, `43 02`, vendor blob `06 …` (581 B); if `43 02` failed also the "clean slate" blob | 256 ms |
| `3e` flash info → must list partitions (else unpaired) | <1 ms |
| `40` read partition 1 (cert store, 4 KiB) | 4 ms |
| TLS handshake | 336 ms |
| `43 02`, `75`, `01`, `6f` factory bits, `4b` user storage | ~110 ms |

The libfprint driver repeated all of this for every verification; the daemon does it once and
afterwards only pays ~0.8 ms per encrypted command round trip.

## Secure channel (`tls.rs`)

TLS 1.2-like, cipher suite 0xC005 (ECDH-ECDSA, AES-256-CBC) but with HMAC-SHA256, record
header `type 03 03 len_be16`.

- **Host binding.** `hw_key = product_name \0 product_serial \0` (DMI).
  `psk_enc = PRF(password, "GWK" ‖ hw_key, 32)`, `psk_val = PRF(psk_enc, "GWK_SIGN" ‖ gwk_sign, 32)`.
  `password`/`gwk_sign` are constants from the DLL. Changing the DMI serial (mainboard swap)
  unpairs the sensor.
- **Cert partition** (flash partition 1): blocks `u16 id, u16 len, sha256(body), body`, terminated by id 0xffff.
  - 3: host certificate (returned by the sensor at pairing)
  - 4: `02 ‖ IV ‖ AES-CBC(psk_enc, x‖y‖d little-endian, PKCS#7) ‖ HMAC(psk_val)` — host private key
  - 5: fixed vendor certificate (`crt_hardcoded`)
  - 6: sensor ECDH public key (x at +0x08, y at +0x4c, LE), followed by `u32 len` + DER ECDSA signature by a
    firmware key hardcoded in the DLL (verified by us; the libfprint driver did not)
  - 0, 1, 2: zero padding blocks
- **Handshake.** `44 00 00 00` + ClientHello (random, 7-byte zero session id, suites c005/003d/008d,
  extensions truncated_hmac + ec_point_formats, extensions length written as *len − 2*) → ServerHello,
  CertificateRequest (0x0140, no CAs), ServerHelloDone. Then `44 00 00 00` + Certificate
  (`00 len 00 len ac 16 cert` — lengths are the cert's, a vendor quirk) + ClientKeyExchange
  (ephemeral P-256 point) + CertificateVerify (ECDSA over the running SHA-256 handshake hash) +
  ChangeCipherSpec + encrypted Finished. The client Finished is *not* added to the handshake hash.
- **Keys.** `master = PRF(ecdh_x, "master secret" ‖ cr ‖ sr, 48)`,
  `block = PRF(master, "key expansion" ‖ cr ‖ sr, 0x120)`: sign `[0:32]`, validate `[32:64]`,
  encrypt `[64:96]`, decrypt `[96:128]`.
- **Records.** `IV ‖ AES-256-CBC(data ‖ HMAC-SHA256(hdr(type,len) ‖ data) ‖ pad)`, TLS padding
  (`n` bytes of value `n−1`). Application data is type 0x17 with no extra prefix.

## Command table

Extracted from the DLL: each command has one builder `FUN_18008xxxx` that allocates the buffer via
`FUN_180087ed0(opcode, size)` and sends it with a maximum reply size. Builders are reached through a
dispatch table at `0x180116950`, indexed by the first u32 of a request structure (e.g. request 36 =
identify). "Reply" is the buffer size the DLL allocates (an upper bound).

| Op | Request | Reply | Meaning |
|---|---|---|---|
| 01 | `01` | 38 | ROM info: u32 timestamp, u32 build, u8 major, u8 minor, -, u8 product, … |
| 02 | `02 u16 bytes_per_line u16 req_lines chunks…` | 2 | load and start capture program (`prog.rs`) |
| 04 | `04` | 2 | stop capture program |
| 05 | `05 02 00` | 2 | reboot sensor |
| 06 | vendor blob | 2 | encrypted init (plain text, before TLS) |
| 07 | `07 u32 addr u8 4` | 6 | read hardware register |
| 08 | `08 u32 addr u32 value u8 4` | 2 | write hardware register |
| 0d | 72 bytes of u32 parameters | 38 | unknown (not used on Linux) |
| 10 | `10` + 0x61 zero bytes | 2 | part of factory reset |
| 17 | `17` | 7 | unknown |
| 19 | `19` | 68 | init query (plain text) |
| 1a | `1a` | 2 | commit / clean up after writes (0x0491 = nothing to commit) |
| 39 | LED script (125 B) | 2 | LED, see below |
| 3e | `3e` | 136 | flash info: jedec ids, blocks, block size, partition table |
| 3f | `3f u8 partition` | 2 | erase partition |
| 40 | `40 u8 part 01 u16 0 u32 addr u32 size` | size+8 | read flash |
| 41 | `41 u8 part 01 u16 0 u32 addr u32 len data` | 6 | write flash (needs write-enable) |
| 42 | `42 u8 part 00 u16 len signature` | 2 | install firmware signature |
| 43 | `43 u8 part` | 252 | firmware info; `b0 04` = none |
| 44 | `44 00 00 00` + TLS records | – | handshake transport |
| 45 | `45` | 66 | database info (sizes, record count, roots) |
| 46 | `46 u16 dbid` | 214 | record children |
| 47 | `47 u16 parent u16 type u16 storage u16 len data` | 4 | create record → u16 id (needs write-enable) |
| 48 | `48 u16 dbid` | 2 | delete record |
| 49 | `49 u16 dbid` | 48 K | record value |
| 4a | `4a u16 dbid u16 storage u16 len identity` | 458 | get user by id or identity (0x04b3 = not found) |
| 4b | `4b u16 dbid u16 len name\0` | 218 | get user storage (`StgWindsor`) |
| 4c, 4d, 4e | data blobs | 4 / 516 / 2 | unknown, unused |
| 4f | `4f 00000000` + tagged blocks | 298 | partition flash (pairing) |
| 50 | `50` | 926 | fetch sensor's new signed ECDH key (pairing) |
| 51 | `51 u8 u16 tag u8` | var | program status; `51 00 20 00 00` = capture result |
| 52, 57, 5f, 61, 6a, 6c, 6e, 72, 73, 78 | | | unknown, not needed for on-chip matching |
| 5e | `5e u8 mode u8 flags u16 storage u16 user u16 1 u32 len data` | 6 | identify; see below |
| 60 | `60 u32 0` | 162 | match result: `u16 len` then tag/len/value (1 = user id, 3 = finger subtype, 4 = hash) |
| 62 | `62 u32 0` | 2 | release match result |
| 68 | `68 u32 key u32 0` | 6 | start enrollment update → new key |
| 69 | `69 u32 1/0` | 2 | begin / end enrollment session |
| 6b | `6b template…` | 48 K | append capture to template (needs write-enable) |
| 6f | `6f u16 tag u16 0 u32 0` | var | factory bits (tag 0x0e00: calibration values in subtag 3) |
| 75 | `75` | 10 | sensor id: u32 0, u16 minor, u16 major |

`DB_WRITE_ENABLE` is an opaque 3.6 KiB vendor blob that must precede flash/database writes; it is
followed by `1a` to commit.

## Interrupts (endpoint 0x83)

| Bytes | Meaning |
|---|---|
| `00 …` | capture program started, waiting for finger |
| `02 00 40 …` | finger down |
| `03 xx yy …`, `yy & 4` | capture finished; `51 00 20 00 00` tells whether the image is usable |
| `03 60/61 07 …` | finger lifted too early |
| `03 20 07 …` | moved too fast |
| `03 43 04 …` | low quality / not centered |
| `03 00 …` (after `5e`) | match found |
| `04 00 …` / `05 00 b3 04 db` | no match / identify error |

## Verify and identify (`sensor.rs`)

1. LED solid, `02` capture program (identify variant), wait `00`, `02`, `03` (bit 4), `51 00 20 00 00`, `04`.
2. `5e 02 ff storage user 0001 00000000`, wait for interrupt, `60` result, `62` release.

The Windows driver (`CeivMode::IdentifyUserStorageOnFlash` → `FUN_180055bb0`) passes the storage and
the *user record* when it knows who is verifying, so only that user's templates are compared; with
`0/0` the whole database is searched. `5e` with all fields zero aborts a pending identify. On this
sensor the on-chip match takes ~0.9 s whether 4 or 5 templates are searched; a miss takes ~1.3 s.

## Enrollment

`69 01`, then per touch: capture (enroll variant), `68 key 0` + interrupt, `6b template` + interrupt,
`6b template` again → tagged items (0 = template, 1 = header, 3 = template id once complete), `69 00`.
When tag 3 appears: `69 00` again, create the user record (`47` type 5, identity = SID blob padded to
0x4c bytes) if needed, then the finger record (`47` type 0xb, payload `subtype 3 len 0x20 {1 template}
{2 tid} 0x20 zeros`), wait for an interrupt.

**Duplicate check** (`CEocMocEIV::EnrollmentUpdate` / `EnrollmentCheckForDuplicate`): when enabled,
the Windows driver spends the *first* touch on an identify against the whole database and refuses
enrollment if it matches; the matched identity (0x4c bytes) and subtype are reported to the caller.

## Database

Storage `StgWindsor` → users (type 5, identity = Windows SID; python-validity / this daemon use
`S-1-5-21-111111111-1111111111-1111111111-<uid>`) → fingers (type 6, subtype = WinBio finger
position 1–10, or 0xf5–0xfe for "unspecified"). The Windows driver erases the database when the
machine GUID stored on the sensor differs from the system's ("Erasing sensors's database as system's
Machine GUID do not match").

## Flash layout (written at pairing)

| Id | Type | Access | Offset | Size | Contents |
|---|---|---|---|---|---|
| 1 | 4 | 7 | 0x01000 | 4 KiB | cert store (readable without TLS) |
| 2 | 1 | 2 | 0x02000 | 248 KiB | firmware extension (write only, decrypted on the fly) |
| 5 | 5 | 3 | 0x40000 | 32 KiB | unknown |
| 6 | 6 | 3 | 0x48000 | 32 KiB | calibration "clean slate": `02 50 len sha256 0×32 image` |
| 4 | 3 | 5 | 0x50000 | 512 KiB | template database |

## LED (`led.rs`)

`39 u32 total_ms`, then six 20-byte steps:

```
u16 ms, u16 0, u8 flags, u8 level, i8 delta, u8 tick, 3 × (u8 level_b, u8 level_a, 00, 00)
```

From the Windows generator `FUN_180081fa0(dev, channel, period, duty%, total, ramp, low%, high%)`
and serializer `FUN_1800870d0`:

- `flags`: 1 = active step, 0 = unused, 2 = used for steps 4–5; step 0 gets `| 6` (7) — this
  (re)latches the channel range.
- `level` is the current brightness; every `tick` units (~1 ms) `delta` is added, clamped to the
  channel's `level_a → level_b` range. This is a hardware ramp.
- Channel levels are only transmitted for step 0 (the serializer's loop counter is never reset);
  sending them in later steps makes the LED stutter, so this appears intentional.
- On ROM 6.7 channel index 1 = white, 2 = red, (0 unused); both at once = off.

Measured: a ramp only works as **step 0 of a freshly sent script**, in either direction. Ramps in
later steps (the generator's "breathing" fade-out in step 2) switch off instantly instead. So each
fade is sent as its own command (`led.rs`: `fade_in`, `fade_out`, `flash_in`).

The Windows LED state table (`.rdata` `0x180110640`, 16-byte entries `u32 period, u8 duty, u32 total,
u8 ramp, u8 low%, u8 high%`) never uses ramps: waiting = white 53% for 160 s, success = white 53%
0.5 s, failure = red 55% blinking 75/75 ms for 1 s.

## Calibration

Three iterations of `02` (calibrate variant, `req_lines = 3·224+1`) + image from endpoint 0x82;
each image skips frame 0, averages interleaved line pairs and is scaled `(x−0x80)·10/34` and
accumulated per pixel. A fourth capture is the clean-slate image stored on partition 6. The
host keeps the accumulated data (`calib-data.bin`, 112 lines × 120 bytes) for building capture
programs.

## Pairing, firmware, reset (`setup.rs`)

- **Pair**: vendor reset blob, `4f` with flash geometry, partition table + vendor signature, host
  certificate (host public key signed with a key derived from `password`), vendor cert; `01`; `50`
  → signed sensor ECDH key; build cert partition, handshake, erase partitions 1, 2, 5, 6, 4, write
  partition 1, reboot.
- **Firmware**: `08 0x8000205c ← 7`, check `07 0x80002080 ∈ {2,3}`, write the `.xpfwext` body after the
  first 0x1a byte to partition 2 (minus the last 256 bytes), `42` with those 256 bytes, reboot.
- **Factory reset**: vendor reset blob, `10` + 0x61 zeros, reboot.
