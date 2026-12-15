# Forensics CTF Triage Playbook (Offline / No-AI)

> **Scope:** Authorized CTF challenges and local challenge artifacts only. Respect event rules (no platform attacks, no AI assistance). Never extract or execute untrusted artifacts on a host filesystem before read-only triage. Store all challenge files, notes, and flags inside gitignored `private/competitions/`.

---

## 1. First 5 Minutes: Read-Only Artifact & Magic-Byte Triage

Work strictly on a **read-only copy** inside `private/competitions/<event>/<challenge>/`.

```bash
# 1. Run GC-ToolKit read-only forensic triage (magic bytes, SHA-256/MD5, bounded strings, Zip Slip check)
python3 tools/ctf-automation/forensic_parser.py \
  private/competitions/<event>/<challenge>/artifacts/<artifact-file>

# 2. Cross-check OS file identification and leading/trailing bytes
file <artifact-file>
ls -la <artifact-file>
xxd -l 64 <artifact-file>
tail -c 128 <artifact-file> | xxd
```

### Magic-Byte Quick Reference

`tools/ctf-automation/forensic_parser.py` identifies these leading signatures without executing the file:

| Format | Leading Magic Bytes (Hex) | ASCII / Notes |
| :--- | :--- | :--- |
| **ELF** | `7f 45 4c 46` | `\x7fELF` |
| **Mach-O** | `fe ed fa ce/cf`, `ce/cf fa ed fe`, `ca fe ba be/bf` | 32/64-bit & Universal/Fat |
| **PE / MZ** | `4d 5a` (`MZ`) + `50 45 00 00` (`PE\0\0`) at `e_lfanew` (`0x3c`) | Windows PE/COFF |
| **PNG** | `89 50 4e 47 0d 0a 1a 0a` | Ends with `IEND` (`49 45 4e 44 ae 42 60 82`) |
| **JPEG** | `ff d8 ff` | Ends with EOI `ff d9` |
| **PDF** | `25 50 44 46 2d` (`%PDF-`) | Trailing `%%EOF`; inspect `/JS`, `/EmbeddedFile`, `/ObjStm` |
| **ZIP** | `50 4b 03 04`, `50 4b 05 06`, `50 4b 07 08` | Also `.docx`, `.xlsx`, `.jar`, `.apk` |
| **GZIP** | `1f 8b` | Compressed stream / `.tar.gz` |
| **SQLite3** | `53 51 4c 69 74 65 20 66 6f 72 6d 61 74 20 33 00` | `SQLite format 3\0` |

- **Extension mismatch or trailing data:** Verify whether data was appended after `IEND` (PNG), `ff d9` (JPEG), `%%EOF` (PDF), or ZIP End-of-Central-Directory.
- **Strings & encodings:** Use `forensic_parser.py --min-len 6 --json` or `strings -n 6 <file>` / `strings -el <file>` (UTF-16LE for Windows artifacts), then check Base64/Hex/XOR anomalies.

---

## 2. Safe Archive Inspection (Zip Slip & Compression Checks)

Never run `unzip` or `tar -xf` blindly on a challenge archive. `forensic_parser.py` (`inspect_zip_safety`) inspects ZIP central-directory headers **without calling `extract()` or `extractall()`** and flags:
- `parent_directory_traversal` (`..` segments)
- `absolute_path` (leading `/` or `\`) and `windows_drive_path` (`C:...`)
- `null_byte_in_name` and `backslash_separator`
- `symlink_entry` (Unix `S_ISLNK` mode in `external_attr`)
- `high_compression_ratio` (`>= 100.0x` when uncompressed size `>= 10 MiB`)

```bash
# Inspect archive entries safely before extracting anything
python3 tools/ctf-automation/forensic_parser.py --json <archive.zip>
unzip -Z -l <archive.zip>
tar -tvf <archive.tar.gz>
```

Extract only verified safe entries into an isolated subdirectory inside `private/competitions/` using explicit destination boundaries.

---

## 3. Disk Images, Filesystems & File Carving

```bash
# Partition layout & filesystem metadata
fdisk -l disk.img
mmls disk.img                          # SleuthKit partition offsets
fls -r -o <sector_offset> disk.img     # List active & deleted entries
icat -o <sector_offset> disk.img <inode> > recovered_file

# Read-only loopback mount (Linux isolated VM/container only)
mkdir -p ./mnt && mount -o ro,loop,noexec,nosuid,nodev,offset=$((<sector>*512)) disk.img ./mnt

# Embedded payload scanning & carving
binwalk <artifact>
binwalk -e --directory=./carved <artifact>
```

- **Deleted / hidden filesystem artifacts:** Check unallocated space, `.Trash`, `$MFT` / `$Recycle.Bin`, ext4 journal, and Alternate Data Streams (`zone.identifier` / NTFS `:stream`).
- **Image & media forensics:**
  - `pngcheck -v image.png` (corrupted IHDR dimensions/CRC, extra chunks, IDAT ordering)
  - `exiftool image.jpg` (comments, software tags, thumbnail blobs, GPS/timestamps)
  - `zsteg image.png` / `python3` bit-plane inspection (LSB RGB/RGBA checks)

---

## 4. PCAP, HTTP & TLS Keylog Triage

```bash
# 1. Protocol hierarchy, endpoints, and TCP/UDP conversations
tshark -r capture.pcap -q -z io,phs
tshark -r capture.pcap -q -z conv,tcp
tshark -r capture.pcap -Y "http || dns || tls" | head -n 80

# 2. Follow a specific TCP stream and export transferred HTTP objects
tshark -r capture.pcap -q -z follow,tcp,ascii,0
mkdir -p ./http_objects && tshark -r capture.pcap --export-objects http,./http_objects

# 3. Decrypt TLS when a challenge provides SSLKEYLOGFILE / Pre-Master-Secret
tshark -r capture.pcap -o "tls.keylog_file:sslkeylog.txt" -Y "http || http2" -V

# 4. Inspect covert channels (DNS queries, ICMP data, USB HID keystrokes)
tshark -r capture.pcap -Y "dns.qry.name" -T fields -e dns.qry.name
tshark -r capture.pcap -Y "usb.capdata || usbhid.data" -T fields -e usbhid.data
```

---

## 5. Memory Dump Basics

```bash
# Identify OS build/banner first (Volatility 3)
vol -f mem.raw windows.info            # or: vol -f mem.raw banners.Banners (Linux)

# Process tree, command lines, environment, and sockets
vol -f mem.raw windows.pstree
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.envars
vol -f mem.raw windows.netscan

# Locate & dump suspicious files or process memory
vol -f mem.raw windows.filescan | grep -iE "flag|secret|key|txt|zip"
vol -f mem.raw windows.dumpfiles --virtaddr <addr>
vol -f mem.raw windows.memmap --pid <pid> --dump
```

- **Linux memory dumps:** Use `linux.pslist`, `linux.bash`, `linux.lsof`, `linux.elfs`, and check `/tmp` or deleted file descriptors.
- **Quick fallback when symbols are missing:** Run bounded `strings` + `grep` for flag format prefixes, `BEGIN .* KEY`, or environment variables (`FLAG=`).

---

## 6. Timeboxing & Pivot Discipline
- **10 min:** Complete `forensic_parser.py`, `file`, checksums, headers/trailers, and protocol hierarchy (`io,phs` for PCAPs).
- **25 min:** Isolate the anomalous layer (appended stream, deleted inode, HTTP upload, USB HID, or target PID).
- **45–60 min cap:** Record exact offsets, hashes, stream IDs, and hypotheses in `private/competitions/` notes, then rotate if blocked.
