#!/usr/bin/env python3
"""Verify all 8 OHOS ARM64 ELF hard gates for uniodeck-agent."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_SYMS = {"chmod", "fchmod", "bcmp", "abort", "system", "popen"}


def run_cmd(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr}")
    return proc.stdout


def parse_dyn_syms(path: Path) -> tuple[set[str], set[str]]:
    """Return (undefined_syms, defined_syms) from llvm-readelf --dyn-syms."""
    out = run_cmd(["llvm-readelf", "--dyn-syms", "-W", str(path)])
    undef: set[str] = set()
    defined: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        if not parts[0].endswith(":"):
            continue
        ndx = parts[6]
        name = parts[7].split("@")[0]
        if not name:
            continue
        if ndx == "UND":
            undef.add(name)
        else:
            defined.add(name)
    return undef, defined


def parse_all_sym_names(path: Path) -> set[str]:
    out = run_cmd(["llvm-readelf", "--syms", "-W", str(path)])
    names: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[0].endswith(":"):
            name = parts[7].split("@")[0]
            if name:
                names.add(name)
    return names


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify OHOS ARM64 ELF hard gates")
    parser.add_argument("--r1", required=True, type=Path)
    parser.add_argument("--r2", required=True, type=Path)
    parser.add_argument("--sdk-libc", required=True, type=Path)
    parser.add_argument("--donor-musl", required=True, type=Path)
    parser.add_argument("--shared", action="store_true", help="Verify AArch64 ET_DYN shared library gates")
    parser.add_argument("--require-export", action="append", default=[], help="Required exported dynamic symbol")
    parser.add_argument("--only-needed", action="append", default=[], help="Exact allowed DT_NEEDED list")
    args = parser.parse_args()

    errors: list[str] = []

    b1 = args.r1.read_bytes()
    b2 = args.r2.read_bytes()
    h1 = hashlib.sha256(b1).hexdigest()
    h2 = hashlib.sha256(b2).hexdigest()

    # Gate 1: Deterministic R1 == R2
    r1_eq_r2 = b1 == b2
    if not r1_eq_r2:
        errors.append(f"R1 != R2: {h1} vs {h2}")

    # Gate 2: miss_sdk == 0 & miss_donor == 0
    undef, defined = parse_dyn_syms(args.r1)
    _, sdk_def = parse_dyn_syms(args.sdk_libc)
    _, donor_def = parse_dyn_syms(args.donor_musl)

    miss_sdk = sorted(undef - sdk_def)
    miss_donor = sorted(undef - donor_def)
    if miss_sdk:
        errors.append(f"miss_sdk != 0: {miss_sdk}")
    if miss_donor:
        errors.append(f"miss_donor != 0: {miss_donor}")

    # Optional shared library header, exports, and strict DT_NEEDED checks
    ehdr = run_cmd(["llvm-readelf", "-h", str(args.r1)])
    if "AArch64" not in ehdr:
        errors.append("ELF machine is not AArch64")
    if args.shared and not re.search(r"Type:\s+DYN\b", ehdr):
        errors.append("Shared library ELF type is not ET_DYN")
    for exp_sym in args.require_export:
        if exp_sym not in defined:
            errors.append(f"Missing required exported symbol: {exp_sym}")

    # Gate 3: forb == []
    all_syms = undef | parse_all_sym_names(args.r1)
    forb_found = sorted(FORBIDDEN_SYMS & all_syms)
    if forb_found:
        errors.append(f"forb != []: {forb_found}")

    # Gate 4: BTI + PAC notes and instructions
    notes = run_cmd(["llvm-readelf", "-n", str(args.r1)])
    has_bti_note = "BTI" in notes
    has_pac_note = "PAC" in notes
    if not (has_bti_note and has_pac_note):
        errors.append(f"missing BTI/PAC GNU property note: BTI={has_bti_note} PAC={has_pac_note}")

    text_dis = run_cmd(["llvm-objdump", "-d", "-j", ".text", str(args.r1)])
    bti_cnt = len(re.findall(r"\bbti\b", text_dis))
    pacibsp_cnt = len(re.findall(r"\bpacibsp\b", text_dis))
    paciasp_cnt = len(re.findall(r"\bpaciasp\b", text_dis))
    if bti_cnt == 0 or pacibsp_cnt == 0 or paciasp_cnt != 0:
        errors.append(
            f"unexpected BTI/PAC instructions: bti={bti_cnt} pacibsp={pacibsp_cnt} paciasp={paciasp_cnt}"
        )

    # Gate 5 & 7a: Zero TEXTREL, RELRO + BIND_NOW, strict DT_NEEDED, zero DT_AARCH64_PAC_PLT
    dyn = run_cmd(["llvm-readelf", "-d", str(args.r1)])
    has_textrel = "TEXTREL" in dyn
    has_pac_plt = ("AARCH64_PAC_PLT" in dyn) or ("0x0000000070000003" in dyn.lower())
    has_bind_now = ("BIND_NOW" in dyn) or ("(NOW)" in dyn) or bool(re.search(r"FLAGS.*\bNOW\b", dyn))
    needed_libs = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn)
    if has_textrel:
        errors.append("TEXTREL found in dynamic section")
    if has_pac_plt:
        errors.append("DT_AARCH64_PAC_PLT found in dynamic section")
    if args.shared and not has_bind_now:
        errors.append("BIND_NOW missing in shared library dynamic section")
    if args.only_needed and sorted(needed_libs) != sorted(args.only_needed):
        errors.append(f"DT_NEEDED mismatch: got {needed_libs}, expected {args.only_needed}")

    # Gate 6: Zero RWE segments, GNU_RELRO present, GNU_STACK non-executable
    phdrs = run_cmd(["llvm-readelf", "-l", "-W", str(args.r1)])
    has_rwe = any(" RWE " in line or line.endswith(" RWE") for line in phdrs.splitlines())
    has_relro = "GNU_RELRO" in phdrs
    has_exec_stack = any(
        "GNU_STACK" in line and (" RWE " in line or " RWX " in line or " E " in line)
        for line in phdrs.splitlines()
    )
    if has_rwe:
        errors.append("RWE program header segment found")
    if args.shared and not has_relro:
        errors.append("GNU_RELRO segment missing")
    if has_exec_stack:
        errors.append("Executable GNU_STACK found")

    # Gate 7b: .plt autia1716 == 0 and braa == 0
    plt_dis = run_cmd(["llvm-objdump", "-d", "-j", ".plt", str(args.r1)])
    autia_cnt = len(re.findall(r"\bautia1716\b", plt_dis))
    braa_cnt = len(re.findall(r"\bbraa\b", plt_dis))
    if autia_cnt != 0 or braa_cnt != 0:
        errors.append(f".plt contains PAC-PLT instructions: autia1716={autia_cnt} braa={braa_cnt}")

    # Gate 8: BIN_HOME == 0 (no host home directory paths in binary)
    home_bytes = os.path.expanduser("~").encode("utf-8")
    bin_home_cnt = b1.count(home_bytes) + b1.count(b"/home/")
    if bin_home_cnt != 0:
        errors.append(f"BIN_HOME != 0 ({bin_home_cnt} occurrences)")

    # Extra safety check: zero direct kernel display/audio device node references
    raw_disp_node = b"/dev/" + b"dri/card0"
    raw_snd_node = b"/dev/" + b"snd"
    raw_node_hits = b1.count(raw_disp_node) + b1.count(raw_snd_node)
    if raw_node_hits != 0:
        errors.append(f"forbidden raw device node path found in ELF ({raw_node_hits})")

    # Extra safety check (Security #12): production binary must exclude test UID bypasses
    test_bypass_hits = b1.count(b"UNIODECK_ALLOW_CALLER_UID") + b1.count(b"--allow-caller-uid")
    if test_bypass_hits != 0:
        errors.append(f"test-only UID bypass literal leaked into production ELF ({test_bypass_hits})")

    print(
        f"ELF_GATE size={len(b1)} sha256={h1[:16]} "
        f"R1==R2:{r1_eq_r2} needed={needed_libs} miss_sdk={len(miss_sdk)} miss_donor={len(miss_donor)} "
        f"forb={forb_found} BTI={has_bti_note}(insns={bti_cnt}) "
        f"PAC={has_pac_note}(pacibsp={pacibsp_cnt},paciasp={paciasp_cnt}) "
        f"TEXTREL={has_textrel} RELRO={has_relro} BIND_NOW={has_bind_now} RWE={has_rwe} "
        f"PAC_PLT={has_pac_plt} plt_autia1716={autia_cnt} plt_braa={braa_cnt} "
        f"BIN_HOME={bin_home_cnt} raw_dev_nodes={raw_node_hits}"
    )

    if errors:
        for e in errors:
            print(f"ELF_GATE_ERROR: {e}", file=sys.stderr)
        return 1
    print("ELF_GATE_PASS (8/8 hard gates green)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
