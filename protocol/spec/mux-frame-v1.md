# UnioDeck Wire Multiplexing Frame Specification (v1.1)

## 1. Fixed 16-Byte Little-Endian Frame Header

Every frame carried over USB (`hdc fport` local Unix socket) and Wi-Fi (`Noise_IK` ordered byte stream) starts with an 8-byte aligned 16-byte little-endian header:

```text
Offset  Size  Type     Field        Description
0       1     uint8    magic        Always 0x55 ('U')
1       1     uint8    version      Protocol major version (0x01)
2       1     uint8    channel_id   Logical stream channel (0x00..0x06)
3       1     uint8    flags        Bitmask (see Section 2)
4       4     uint32   payload_len  Little-endian payload byte count (0..4194304)
8       8     uint64   pts_us       Little-endian strictly monotonic device CLOCK_MONOTONIC us
```

Hard bounds:
* `MAX_FRAME_PAYLOAD = 4 * 1024 * 1024` (4 MiB) for media channels (`CH_VIDEO_*`, `CH_AUDIO`).
* `MAX_CONTROL_PAYLOAD = 16 * 1024` (16 KiB) for `CH_CONTROL` (keeps C11 `nanopb` decoding strictly static with zero heap fragmentation).
* Any frame with invalid `magic`, unsupported `version`, unknown `channel_id`, unknown `flags` bits, or `payload_len` exceeding its channel cap MUST be rejected immediately before allocation.

## 2. Flags Bitmask

* `0x01` (`FLAG_KEYFRAME`): Video IDR / keyframe access unit (carries inline SPS/PPS for H.264/H.265).
* `0x02` (`FLAG_PRIVACY_BLANK`): Source Privacy Blanker metadata marker (`payload_len == 0`, continuous `pts_us`; no pixels transmitted).
* `0x04` (`FLAG_EOS`): Logical end-of-stream marker.
* Bits `0x08..0x80`: Reserved (`0` in v1.1; reject non-zero reserved flags). Single-layer large payload streaming uses `UiTreeChunk` (`8192 B` chunks up to `2 MiB` host reassembly); no mux-level fragmentation or unimplemented compression flags exist in v1.1.

## 3. Logical Channels & Priority Order

Sender multiplexers MUST dequeue in strict priority order to prevent head-of-line starvation on single TCP:
`CH_CONTROL (0x00) > CH_INPUT (0x04) > CH_TELEMETRY (0x06) > CH_AUDIO (0x03) > CH_VIDEO_PRIMARY (0x01) > CH_VIDEO_SECONDARY (0x02) > CH_LOGS (0x05)`.

Both endpoints enable `TCP_NODELAY` and cap `SO_SNDBUF` to `64..128 KiB`. On write backpressure (`EAGAIN`), the device drops remaining P-frames in the current GOP until the next IDR and drops oldest non-error (`level < ERROR`) log entries from its bounded queue.

* `0x00` `CH_CONTROL`: Protobuf-encoded `uniodeck.proto.v1.ControlEnvelope` (`control.proto`, `<= 16 KiB`).
* `0x01` `CH_VIDEO_PRIMARY`: Primary display compressed access unit (H.264 Annex-B baseline, optional H.265 Annex-B, or Tier 2A MJPEG).
* `0x02` `CH_VIDEO_SECONDARY`: Secondary external display compressed access unit (same codec rules).
* `0x03` `CH_AUDIO`: 48 kHz 16-bit signed little-endian stereo PCM (`PCM_S16LE_48K`, 20 ms frame = 3840 bytes; 4 bytes per stereo sample frame).
* `0x04` `CH_INPUT`: Fixed 24-byte little-endian binary input event (Host -> Device; see Section 4).
* `0x05` `CH_LOGS`: Single structured log entry per frame (`12-byte little-endian subheader + UTF-8 payload`; see Section 5).
* `0x06` `CH_TELEMETRY`: Fixed 32-byte little-endian telemetry snapshot (authoritative source for `dpms_on` and `brightness`; see Section 6).

Note: Display connectors (`DSI-1`, `DP-1`) and `Recovery` PIN-gated dirty-rect protocol are adapter-specific and live strictly inside external device adapters.

## 4. `CH_INPUT` Fixed 24-Byte Little-Endian Record

```text
Offset  Size  Type     Field
0       1     uint8    event_kind (1=TOUCH_DOWN, 2=TOUCH_MOVE, 3=TOUCH_UP, 4=KEY_DOWN, 5=KEY_UP, 6=SCROLL, 7=ABORT_ALL_TOUCH)
1       1     uint8    display_id (0=PRIMARY_DISPLAY, 1=SECONDARY_DISPLAY)
2       2     uint16   pointer_or_slot (0..9)
4       4     int32    x_or_keycode (Touch: physical display px in natural orientation 0..width-1; Key: Linux input keycode)
8       4     int32    y_or_scancode (Touch: physical display px in natural orientation 0..height-1)
12      4     int32    pressure_or_delta_x
16      4     int32    delta_y
20      4     uint32   modifiers (bit0=SHIFT, bit1=CTRL, bit2=ALT, bit3=META)
```

## 5. `CH_LOGS` Payload Format (12-Byte Subheader + UTF-8 Text)

```text
Offset  Size  Type     Field
0       1     uint8    source_id (1=HILOG, 2=KMSG, 3=AVC, 4=PSTORE, 5=UEFILOG, 6=RECOVERY, 7=AGENT, 8=ADAPTER_DIAG)
1       1     uint8    level (1=DEBUG, 2=INFO, 3=WARN, 4=ERROR, 5=FATAL)
2       2     uint16   reserved (0)
4       8     uint64   wall_ts_ms (little-endian UTC epoch milliseconds)
12      N     bytes    utf8_line (single log line without trailing NUL, N <= 65524)
```

Note: `pts_us` is carried in the outer 16-byte mux header and serves as the single monotonic timebase across all streams.

## 6. `CH_TELEMETRY` Fixed 32-Byte Little-Endian Snapshot

```text
Offset  Size  Type     Field
0       4     uint32   battery_mv
4       4     int32    current_ua (negative = discharging, positive = charging)
8       2     int16    temp_decidegc (tenths of degree Celsius)
10      1     uint8    soc_pct (0..100)
11      1     uint8    dpms_flags (bit0=primary_dpms_on, bit1=secondary_dpms_on)
12      2     uint16   brightness_primary (0..4095)
14      2     uint16   fps_x10_primary
16      2     uint16   fps_x10_secondary
18      2     uint16   reserved0 (0)
20      4     uint32   pd_mv
24      4     uint32   pd_ma
28      4     uint32   dropped_frames_total
```

When `dpms_flags` or `brightness_primary` changes on the device, an immediate `CH_TELEMETRY` frame MUST be emitted in addition to periodic 1 Hz sampling.
