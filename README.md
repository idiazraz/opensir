# OpenSir

[![CI](https://github.com/idiazraz/opensir/actions/workflows/release.yml/badge.svg)](https://github.com/idiazraz/opensir/actions/workflows/release.yml) [![CodeQL](https://github.com/idiazraz/opensir/actions/workflows/codeql.yml/badge.svg)](https://github.com/idiazraz/opensir/actions/workflows/codeql.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/idiazraz/opensir/badge)](https://scorecard.dev/viewer/?uri=github.com/idiazraz/opensir) [![License](https://img.shields.io/github/license/idiazraz/opensir)](LICENSE) [![Release](https://img.shields.io/github/v/release/idiazraz/opensir?include_prereleases&sort=semver)](https://github.com/idiazraz/opensir/releases)

**Free, open-source, cross-platform GameSir G7 Pro utility suite (macOS · Windows · Linux).**

No paywalls, no hardware-locked license keys, no Windows Developer Mode hacks, no sideloaded UWP apps.

## Clean-Room & Legal Policy

OpenSir is a 100% clean-room MIT-licensed project:
- **Zero copyrighted binaries:** No GameSir DLLs, UWP packages, or official firmware `.bin`/`.ufw` files are distributed in this repository.
- **Bring-Your-Own-Firmware (BYOF):** Users supply their own official firmware files locally on their machine.
- **Deterministic local patch manifests:** Customizations (4-stage Dock RGB, 18 official GameSir Nexus color themes, JieLi bootloader key-group re-keying, and Xbox 360 RGH mode metadata) are defined as transparent JSON patch manifests applied locally.

## Features

1. **Cross-Platform USB & HID Scanner (`opensir scan` / `opensir inspect-usb`)**
   - Detects GameSir devices (`VID 0x3537`), distinguishes Dongle vs. Controller, identifies firmware edition/version (`bcdDevice`), USB mode (Xbox GIP `0xFF/0x47/0xD0`, XInput/HID, Factory HID, JieLi Uboot), conflicting background software (Steam, GameSir Nexus/Connect), and `usbipd` driver bindings.
2. **Guided Firmware Flasher (BYOF + Dry-Run Safety)**
   - Enforces safe two-step ordering (2.4G Dongle first -> Controller second) and blocks multi-device collisions (including shared ZZZ `PID 0x105D`).
   - Supports optional Windows runtime bridging to the user's already-installed official Microsoft Store GameSir Nexus `JL_Upgrade_Gip.dll` (no Developer Mode or sideloading required), plus cross-platform native USB GIP scaffolding with explicit safety gates.
3. **JieLi AC695x `.ufw` Inspector & Re-Keyer (`opensir ufw inspect` / `rekey`)**
   - Clean-room `.ufw` `0x400`-byte ciphered header parser, XMODEM CRC-16 verifier, and key-group re-keyer (`0x4317` <-> `0x86E1` for newer `1.5.3` / `1.5.5` factory dongle batches).
4. **4-Stage Dock RGB & 18-Theme Local Patcher (`opensir patch apply`)**
   - Full 24-bit `#RRGGBB` customization across all 4 charging stages (`<=25%`, `26–50%` hardware-validated `#00GGBB`, `51–75%`, `>75%`), presets, Off/Stealth, Match Theme, and all 18 official Nexus color themes.
5. **2.4G Wireless Re-Pair (`opensir repair`)**
   - Native USB reset preparation on macOS/Linux (and optional `usbipd-win` helper on Windows), factory HID probing, timestamped address backups, and unstick utility.
6. **5-Language Tauri v2 Desktop App + CLI + Sanitized Diagnostics `.zip`**
   - Built-in English, Russian, Spanish (Mexico), Portuguese (Brazil), and Italian translations.

## Quick Start

### CLI
```bash
cargo run -p opensir-cli -- themes
cargo run -p opensir-cli -- scan
cargo run -p opensir-cli -- inspect-usb --all
cargo run -p opensir-cli -- diagnostics
```

### Desktop GUI (Tauri v2)
```bash
cd app-tauri
npm install
npm run tauri dev
```

## Supported devices

The devices GameSir Nexus 2.5.26 supports: G7, G7 SE, G7 SE Plus, G7 Mini, G7 Pro, KALEID (K1), K1 Flux, K2X, T3 Pro, T7, T7 Pro, T7 Pro W, Turbo Drive.

Only the **G7 Pro** has been tested on real hardware. The rest use the same code paths but are untested: flashing them requires `--allow-untested`, and you should take a backup first.

Settings protocol: [docs/protocol.md](docs/protocol.md).

## Rescue (Mask-ROM recovery)

If a bad flash leaves the controller in Mask-ROM (`lsusb` shows `4c4a:2342`, "BR23UBOOT1.00"), OpenSir can back up and repair the flash over USB mass storage. This works on Linux only. On macOS the system storage driver holds the device, so boot a Linux live USB instead.

You need the BR23 loader blob from [kagaimiq/jl-uboot-tool](https://github.com/kagaimiq/jl-uboot-tool) (`data/loaderblobs/usb/br23loader.bin`). OpenSir does not ship it.

```bash
sudo modprobe sg
sudo opensir rescue --loader br23loader.bin backup pad-backup.bin
sudo opensir rescue --loader br23loader.bin write 0x76000 flash3.bin --from 0x66000 --len 0x4000
```

`write` always reads the whole flash twice and saves a backup first. It then writes only the 4 KB sectors that change and reads each one back. It refuses to write when the change would:

- touch a bank that currently boots;
- break the flash header;
- reach `0xFC000` or above (settings, Bluetooth pairing, calibration);
- leave a bootable flash unbootable.

Without `--yes` it is a dry run.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) — especially if you have a physical G7 Pro on Windows/macOS/Linux and want to submit verified USB descriptor dumps or clean-room patch offsets!

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
