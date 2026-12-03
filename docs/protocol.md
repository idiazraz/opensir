# Controller settings protocol

How a GameSir controller's settings (profiles, remaps, vibration, sticks, report rate) are read and written over USB.
Learned from our own USB captures of a G7 Pro in Xbox (GIP) mode, plus the button order and profile layout used by GameSir Nexus 2.5.26.
Implemented in `crates/opensir-core/src/config.rs`.

Status: verified on the G7 Pro (firmware 6.38, ZZZ edition). Other GameSir devices are assumed to use the same protocol; this is untested.

## Transport

Settings travel as GIP messages with command `0x0F` on the controller's Xbox-mode interface (bulk/interrupt OUT endpoint `0x02`).
Every host message is `0f 00 <seq> <len> <body>`, where `seq` increments per message and `len` is the body length.

In PC HID mode (USB ID `3537:1022`) Nexus sends no settings at all. Switch the pad to Xbox mode first.

## Commands

| Body | Meaning |
|---|---|
| `03 <profile> <offset hi> <offset lo> <n> <n bytes>`, zero padded to 60 bytes | Write bytes into a profile |
| `21` | Commit. Sent after every write |
| `04 <profile> <offset hi> <offset lo> <n>` | Read `n` bytes (Nexus uses `n` = `0x37`) |
| `f2 00` | Keep-alive, sent repeatedly while the app is open |

Read replies come back inside the controller's `0x10` stream: `10 00 <seq> 3c 05 <profile> <offset hi> <offset lo> <n> <n bytes>`.
Other `0x10` frames (first payload byte `e0`) are live input and sensor data.

Profiles `1`..`5` are 480 bytes (`0x1E0`) each. Profile `0x20` holds device-wide settings (layout not yet mapped).

## Profile layout

| Offset | Size | Setting | Values |
|---|---|---|---|
| `0x20` | 1 | Left grip vibration | level × 25 (0 off … 4 = `0x64`) |
| `0x21` | 1 | Right grip vibration | same |
| `0x22` | 1 | Left trigger vibration | same |
| `0x23` | 1 | Right trigger vibration | same |
| `0x30` | 1 | Report rate | `1` = 500 Hz, `2` = 1000 Hz (`0` = 250 Hz, inferred) |
| `0x40` + 7 × (button − 1) | 7 | Button mapping entry | +2 type (`0` default, `1` button), +3 target button |
| `0x13C` | 32 | Left stick block | +3 inner deadzone (the number shown in the UI) |
| `0x15C` | 32 | Right stick block | same layout |
| `0x19D`, `0x1BE` | ~32 | Probably the trigger blocks | not mapped yet |

## Button numbers

Used both to find a button's mapping entry and as the remap target.

| # | Button | # | Button | # | Button |
|---|---|---|---|---|---|
| 1 | D-pad up | 12 | Y | 23 | Left stick left |
| 2 | D-pad down | 13 | Home | 24 | Left stick right |
| 3 | D-pad left | 14 | View | 25 | Right stick up |
| 4 | D-pad right | 15 | Menu | 26 | Right stick down |
| 5 | LB | 16 | Share | 27 | Right stick left |
| 6 | RB | 17 | L4 | 28 | Right stick right |
| 7 | L3 | 18 | R4 | 29 | Left touchpad |
| 8 | R3 | 19 | LT | 30 | Right touchpad |
| 9 | A | 20 | RT | 31 | L5 |
| 10 | B | 21 | Left stick up | 32 | R5 |
| 11 | X | 22 | Left stick down | | |

Captured and confirmed: A = 9 (entry `0x78`), B = 10, X = 11. Keyboard, mouse, macro and shift targets follow after 32; their numbers are not confirmed.

## Example

Remap A to B on profile 1, then commit:

```
0f 00 e6 3c  03 01 00 7a 02 01 0a  (00 × 53)
0f 00 e7 01  21
```
