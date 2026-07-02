# btsnoop-adb

Stream live Bluetooth HCI packets from an Android device directly into Wireshark — no intermediate files, one command.

```
adb shell su -c "cat btsnoop_hci.log"  →  btsnoop parser  →  libpcap stream  →  wireshark -k -i -
```

## Prerequisites

| Requirement | Notes |
|---|---|
| Android device with root | `adb shell su -c …` must work, **or** run `adb root` and pass `--no-su` |
| Bluetooth HCI snoop log **enabled** | Settings → Developer Options → *Enable Bluetooth HCI snoop log* |
| `adb` on PATH | [Android Platform Tools](https://developer.android.com/tools/releases/platform-tools) |
| Wireshark installed | Auto-detected at `/Applications/Wireshark.app` (macOS) or on PATH |

## Install

### Pre-built binaries

Download the latest binary for your platform from [Releases](../../releases/latest):

| Platform | File |
|---|---|
| macOS Apple Silicon | `btsnoop-adb-aarch64-apple-darwin` |
| macOS Intel | `btsnoop-adb-x86_64-apple-darwin` |
| Linux x86-64 | `btsnoop-adb-x86_64-unknown-linux-musl` |
| Windows x86-64 | `btsnoop-adb-x86_64-pc-windows-msvc.exe` |

### Build from source

```bash
cargo build --release
# binary at: target/release/btsnoop-adb
```

## Usage

```bash
# Open live Wireshark capture (default)
btsnoop-adb

# Specific device serial
btsnoop-adb -d emulator-5554

# adb already running as root (skip su)
btsnoop-adb --no-su

# Save to pcap file for offline analysis
btsnoop-adb --pcap-out capture.pcap

# Verbose: print one line per packet to stderr
btsnoop-adb --verbose

# All options
btsnoop-adb --help
```

## How it works

1. **Path probe** — runs `adb shell su -c 'dd if=<path> bs=8 count=1'` and checks for the `btsnoop\0` magic at two known Android locations
2. **Streaming read** — spawns `adb shell su -c 'cat <path>'` with stdout piped into Rust
3. **btsnoop parsing** — validates the 16-byte file header, iterates 24-byte record headers + variable-length HCI data, and converts Android's year-0 epoch timestamps to Unix time
4. **pcap conversion** — writes a `LINKTYPE_BLUETOOTH_HCI_H4` (type 187) libpcap stream; the HCI type byte (CMD/ACL/SCO/EVT) already present in btsnoop data is passed through verbatim
5. **Output** — pipes the pcap stream to `wireshark -k -i -` or a file

## Format notes

Android's btsnoop format (RFC 1761 variant):

- Big-endian, 8-byte magic `"btsnoop\0"`, datalink type `1002` (H4 UART)
- Timestamp epoch: **microseconds since January 1st, year 0 AD** → subtract `0x00dcddb30f2f8000` to get Unix µs
- HCI packet type byte (0x01 CMD / 0x02 ACL / 0x03 SCO / 0x04 EVT) is the first byte of the payload

## License

MIT
