"""Render or verify the four packaged brand assets with resvg (0.51.0)."""
import argparse
import hashlib
import struct
import subprocess
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASTER = ROOT / 'integrations/antigravity-plugin/assets/logo.svg'
ICONS = ROOT / 'desktop-tauri/src-tauri/icons'
TARGETS = {
    512: ICONS / 'icon.png',
    128: ICONS / '128x128.png',
    64: ROOT / 'ui-web/src/assets/uniodeck-icon.png',
    32: ICONS / '32x32.png',
}


def optical_master(size):
    tree = ET.parse(MASTER)
    if size in (16, 32):
        # Snap the negative space to the small grid, opening the gap above the deck.
        window = tree.find(".//*[@id='window']")
        if size == 32:
            window.set('d', 'M416 160H608Q688 160 688 240V528Q688 608 608 608H416'
                       'Q336 608 336 528V240Q336 160 416 160Z M424 224H600Q624 224 624 248'
                       'V520Q624 544 600 544H424Q400 544 400 520V248Q400 224 424 224Z')
        else:
            window.set('fill', '#ffffff')
            window.set('d', 'M416 160H608Q704 160 704 256V528Q704 624 608 624H416'
                       'Q320 624 320 528V256Q320 160 416 160Z M400 240H624V544H400Z')
            deck = tree.find(".//*[@id='deck']")
            deck.set('fill', '#a4edff')
            deck.set('d', 'M224 620L512 736L800 620V712L512 828L224 712Z')
    return ET.tostring(tree.getroot())


def clean(data, size):
    out = bytearray(data[:8])
    if out != b'\x89PNG\r\n\x1a\n':
        raise ValueError('Bad PNG signature')
    offset = 8
    chunks = []
    while offset < len(data):
        length, kind = struct.unpack_from('>I4s', data, offset)
        end = offset + 8 + length
        if zlib.crc32(data[offset + 4:end]) != struct.unpack_from('>I', data, end)[0]:
            raise ValueError(f'Bad {kind} CRC')
        if kind == b'IHDR' and data[offset + 8:end] != struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0):
            raise ValueError('Expected non-interlaced RGBA8 at target size')
        if kind in (b'IHDR', b'IDAT', b'IEND'):
            chunks.append(kind)
            out.extend(data[offset:end + 4])
        elif kind[:1].isupper():
            raise ValueError(f'Unexpected critical chunk {kind}')
        offset = end + 4
        if kind == b'IEND':
            break
    if (len(chunks) < 3 or chunks != [b'IHDR'] + [b'IDAT'] * (len(chunks) - 2) + [b'IEND']
            or length or offset != len(data)):
        raise ValueError('Invalid PNG structure')
    return bytes(out)


def render(size):
    result = subprocess.run(['resvg', '--resources-dir', str(MASTER.parent), '-w', str(size), '-', '-c'], input=optical_master(size),
                            capture_output=True, check=True)
    if result.stderr:
        raise ValueError(result.stderr.decode())
    return clean(result.stdout, size)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='replace packaged assets')
    args = parser.parse_args()
    first = {n: render(n) for n in TARGETS}
    for n, path in TARGETS.items():
        png = render(n)
        if png != first[n]:
            raise ValueError(f'Unstable render at {n}px')
        if args.write:
            path.write_bytes(png)
        if path.read_bytes() != png:
            raise ValueError(f'Stale asset {path}')
        print(hashlib.sha256(png).hexdigest(), path.relative_to(ROOT))
