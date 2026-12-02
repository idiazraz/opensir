# OpenSir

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) — especially if you have a physical G7 Pro on Windows/macOS/Linux and want to submit verified USB descriptor dumps or clean-room patch offsets!
