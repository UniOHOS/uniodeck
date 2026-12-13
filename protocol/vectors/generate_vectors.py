#!/usr/bin/env python3
"""Verify or regenerate UnioDeck cross-language golden binary vectors."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

VECTORS_DIR = Path(__file__).resolve().parent
REPO_ROOT = VECTORS_DIR.parent.parent
GOLDEN_JSON = VECTORS_DIR / "golden_frames.json"


def regenerate() -> None:
    cmd = [
        "cargo",
        "run",
        "--manifest-path",
        str(REPO_ROOT / "Cargo.toml"),
        "-p",
        "uniodeck-proto",
        "--example",
        "gen_golden_vectors",
    ]
    subprocess.run(cmd, check=True)


def verify() -> None:
    if not GOLDEN_JSON.is_file():
        raise SystemExit(f"missing {GOLDEN_JSON}")

    doc = json.loads(GOLDEN_JSON.read_text(encoding="utf-8"))
    expected_bins: dict[str, bytes] = {}

    for item in doc["valid_frames"]:
        expected_bins[item["bin_file"]] = bytes.fromhex(item["wire_hex"])

    for item in doc["invalid_frames"]:
        expected_bins[item["bin_file"]] = bytes.fromhex(item["wire_hex"])

    noise = doc["noise_ik"]
    expected_bins[noise["msg1_bin_file"]] = bytes.fromhex(noise["msg1_wire_hex"])
    expected_bins[noise["msg2_bin_file"]] = bytes.fromhex(noise["msg2_wire_hex"])
    expected_bins[noise["transport_i2r_bin_file"]] = bytes.fromhex(
        noise["transport_i2r_ciphertext_hex"]
    )
    expected_bins[noise["transport_r2i_bin_file"]] = bytes.fromhex(
        noise["transport_r2i_ciphertext_hex"]
    )
    expected_bins[noise["framed_i2r_bin_file"]] = bytes.fromhex(noise["framed_i2r_hex"])
    expected_bins[noise["framed_r2i_bin_file"]] = bytes.fromhex(noise["framed_r2i_hex"])

    actual_bin_names = sorted(p.name for p in VECTORS_DIR.glob("*.bin"))
    expected_bin_names = sorted(expected_bins.keys())
    if actual_bin_names != expected_bin_names:
        raise SystemExit(
            f"bin file mismatch:\n  actual={actual_bin_names}\n  expected={expected_bin_names}"
        )

    for name, expected in expected_bins.items():
        actual = (VECTORS_DIR / name).read_bytes()
        if actual != expected:
            raise SystemExit(
                f"byte mismatch in {name}: expected {len(expected)}B, got {len(actual)}B"
            )

    print(
        f"GOLDEN_VECTORS_VERIFY=PASS bins={len(expected_bins)} "
        f"valid={len(doc['valid_frames'])} invalid={len(doc['invalid_frames'])}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify or regenerate UnioDeck golden vectors")
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="Regenerate golden_frames.json and *.bin from uniodeck-proto",
    )
    args = parser.parse_args()
    if args.regenerate:
        regenerate()
    verify()
    return 0


if __name__ == "__main__":
    sys.exit(main())
