# Reversing & Pwn CTF Triage Playbook (Offline / No-AI)

> **Scope:** Authorized CTF challenges and isolated local containers/VMs only. Never execute untrusted challenge artifacts directly on your host OS before static inspection. Keep all artifacts and notes in `private/competitions/`.

---

## 1. First 5 Minutes: Safe Static Artifact Inspection

Run read-only triage before executing anything:

```bash
# 1. File type, architecture, linkage, and stripping status
file ./challenge

# 2. Safe hash + strings + archive check via GC-ToolKit
python3 tools/ctf-automation/forensic_parser.py private/competitions/<event>/<challenge>/artifacts/<file>

# 3. Binary security mitigations (ELF)
checksec --file=./challenge
# Fallback if checksec is absent:
readelf -lW ./challenge | grep -E "GNU_STACK|GNU_RELRO"
readelf -h ./challenge | grep Type

# 4. Shared library dependencies and printable strings
ldd ./challenge
strings -n 6 ./challenge | head -n 80
```

### Quick Identification Guide
- **Packed / Obfuscated:** Very few imports, high-entropy sections, section names like `UPX0`/`UPX1` (`upx -d` if UPX), or PyInstaller/Nuitka/Go/Rust signatures.
- **High-Level Bytecode:**
  - `.pyc` / PyInstaller (`pyinstxtractor` + `dis` / `pycdc`)
  - `.jar` / `.class` (`jadx` / `cfr`)
  - `.wasm` (`wasm2wat` / `wasm-decompile`)
  - `.NET` (`ilspycmd` / `dnSpy`)
- **Non-x86 Architectures:** Check `file` output (`ARM`, `AArch64`, `MIPS`, `RISC-V`) and run via `qemu-<arch> -L <sysroot>` when needed.

---

## 2. Reversing Workflow (Static + Dynamic)

### Static Analysis (Ghidra / Binary Ninja / radare2 / objdump)
1. **Locate Entry & Main Logic:**
   - Start at `main` (or `entry` -> `__libc_start_main` first argument if stripped).
   - Rename functions and variables early as soon as their roles are clear.
2. **Trace Cross-References (XREFs):**
   - Follow strings like `"Correct"`, `"Flag"`, `"Invalid"`, `"Enter key"`, or I/O functions (`fgets`, `read`, `scanf`, `memcmp`, `strcmp`).
3. **Spot Known Cryptographic / Hash Constants:**
   - **AES:** S-box (`0x63, 0x7c, 0x77, 0x7b...`) or `aesenc` instructions.
   - **SHA-256:** IV constants (`0x6a09e667, 0xbb67ae85...`).
   - **TEA / XTEA:** Delta `0x9e3779b9` (or `0x61c88647`).
   - **CRC32:** Polynomial `0xedb88320`.
   - **RC4:** 256-byte state swap loop (`i = 0..255`).
4. **Analyze Verification Logic:**
   - Check whether the transform is **invertible** (XOR, byte permutation, modular arithmetic, Feistel) or a **constraint system** (linear equations / bit-twiddling -> model offline with `z3` in Python).
   - For custom VMs, locate the fetch-decode-execute switch table and dump the bytecode array first.

### Dynamic Analysis (Isolated Environment)
```bash
# Trace library calls (strcmp, memcmp, malloc, ptrace) and syscalls
ltrace ./challenge
strace ./challenge

# Inspect stripped binary disassembly quickly
objdump -d -M intel ./challenge | less

# GDB (pwndbg / gef) essentials:
#   b *main           # break at main (or PIE offset via `start` / `vmmap`)
#   ni / si           # step over / step into
#   x/16gx $rsp       # inspect stack qwords
#   telescope $rsp 20 # dereference stack pointers (pwndbg)
#   vmmap             # check memory permissions and ASLR/PIE base
```
- **Anti-debug tip:** If `ptrace(PTRACE_TRACEME, ...)` exits early, inspect the branch condition in GDB or patch the check in a local copy for analysis.
- **Matching remote libc:** Check `Dockerfile` or provided `libc.so.6` + `ld-linux-x86-64.so.2` (`./libc.so.6` prints exact version). Align local debugging with `pwninit` or `patchelf --set-interpreter ... --set-rpath ...` on a copy of the binary.

---

## 3. Binary Exploitation (Pwn) Mitigations & Bug-Class Matrix

### Mitigation Impact Reference
| Mitigation | Disabled Behavior | Enabled Impact on Triage |
| :--- | :--- | :--- |
| **NX** | Stack/heap may be executable | Code cannot execute directly from data pages; look for existing code paths / ROP / `mprotect` |
| **Stack Canary** | Saved return address unprotected | Overflows crossing saved frame require leaking the canary (e.g., format string / OOB read) or targeting non-stack pointers / earlier locals |
| **PIE** | Fixed binary code/GOT addresses | Code and `.data`/`.bss` addresses are randomized; locate an info-leak first to compute the binary base |
| **RELRO** | GOT entries are writable | **Partial RELRO:** GOT remains writable. **Full RELRO:** GOT is read-only after startup; look at stack, heap hooks/structs, or exit/FILE structures |
| **ASLR / Seccomp** | Fixed libs / unrestricted syscalls | Inspect `seccomp-tools dump ./challenge` before assuming `execve("/bin/sh")` is permitted; check if only `open`/`read`/`write` are allowed |

### High-Yield Bug Classes to Audit First
1. **Stack Bounds & Input Functions:**
   - Unbounded reads (`gets`, `scanf("%s")`, `strcpy`, `sprintf`, `read(fd, buf, N)` where `N > sizeof(buf)`).
   - Off-by-one (`<=` vs `<`, `strlen` + null-byte overflow into saved `rbp` or adjacent length/pointer).
   - Watch 16-byte stack alignment (`movaps` in glibc `x86_64` functions).
2. **Format String Bugs:**
   - User-controlled format argument in `printf(buf)`, `fprintf(fp, buf)`, `snprintf(..., buf)` -> inspect stack/register positional arguments (`%p`) for leaks and verify write constraints.
3. **Integer Signedness & Arithmetic Wraparound:**
   - Signed `int` length checked only for `len < MAX` (negative values bypass upper check, then cast to `size_t` in `read`/`memcpy`).
   - Multiplication overflow in `malloc(count * elem_size)` leading to undersized allocation.
4. **Heap Management Bugs (Glibc):**
   - **Use-After-Free (UAF):** Pointer retained after `free()` without setting to `NULL`.
   - **Double Free:** Missing state flag allows freeing the same chunk twice.
   - **Heap Overflow / Uninitialized Memory:** Missing null-terminator or uninitialized chunk reusing stale libc/heap pointers (`malloc` without zeroing vs `calloc`).
   - Always check exact glibc version (`tcache` key checks, pointer mangling `PROTECT_PTR` in glibc >= 2.32, removal of `__malloc_hook`/`__free_hook` in glibc >= 2.34).

---

## 4. Clean Local/Remote Python Harness Skeleton

Keep local debugging and remote verification cleanly separated via CLI flags:

```python
#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pwn import context, process, remote

context.binary = "./challenge"
context.log_level = "info"


def connect(args: argparse.Namespace):
    if args.remote:
        host, port = args.remote.split(":")
        return remote(host, int(port))
    return process(context.binary.path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote", help="host:port for authorized CTF target")
    args = parser.parse_args()

    io = connect(args)
    try:
        # Interaction steps go here after verifying offsets locally
        io.interactive()
    finally:
        io.close()


if __name__ == "__main__":
    main()
```

---

## 5. Timeboxing & Pivot Discipline
- **10 min:** Complete `file`, `checksec`, `strings`, and identify language/mitigations/seccomp rules.
- **25 min:** Confirm exact vulnerability or flag-checking algorithm in disassembly + GDB.
- **45–60 min cap:** If an offset, glibc behavior, or obfuscation layer blocks progress, record exact addresses, libc version, and failure mode in local notes, then rotate.
