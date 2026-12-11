# Contributing to OpenSir

Thank you for helping keep GameSir G7 Pro tooling free, safe, and open-source!

## Ground Rules (Strict)

1. **No copyrighted binaries:** Never submit PRs containing GameSir `.dll`, `.exe`, `.appx`, `.bin`, `.ufw`, or extracted proprietary assets.
2. **No third-party paid tool rips:** Do not submit binaries, decrypted payloads, or decompiled code taken from proprietary third-party utilities.
3. **Clean-room evidence only:** Firmware patch manifests and USB protocol constants must be backed by hardware descriptor captures (`opensir inspect-usb --all`), official public firmware comparisons, or documented JieLi public specs.

## How to Submit Hardware Verification Dumps

Plug in **one** device at a time (Dongle or Controller) and run:
```bash
cargo run -p opensir-cli -- inspect-usb --all --json > usb_dump.json
```
Or click **Export Diagnostics (.zip)** in the GUI (serial numbers are redacted by default).

## Running the checks

```bash
cargo test --workspace
cargo clippy --workspace
```

## License

By contributing you agree your work is released under this repository's licence (MIT).
