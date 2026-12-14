import { describe, expect, it } from 'vitest';
import { createIcon, iconNames, type IconName } from '../src/components/icons';

// Frozen separately from the runtime map to catch removals and renames.
const legacy = 'sliders camera archive refresh sun moon eye eye-off monitor zap volume-2 volume-1 volume-x aperture keyboard x chevron-left chevron-right chevron-down home layers power hand arrow-down-to-line arrow-up-right filter list alert-triangle wrap-text trash send clipboard-download clipboard-upload play pause rotate-ccw git-compare shield-check shield-alert clock check-circle check columns pip crop video-off panel-left panel-right ellipsis settings smartphone terminal bug hard-drive flask search bookmark download copy command minimize maximize wifi usb activity regex corner-down-left'.split(' ');
const active = new Set('smartphone terminal archive flask settings panel-left panel-right camera volume-2 volume-x aperture pip filter bookmark play pause shield-alert home send'.split(' '));

function number(value: string | null | undefined) {
  if (!value?.trim() || !Number.isFinite(+value)) throw new Error('Invalid coordinate ' + value);
  return +value;
}

// Axis extrema of a quadratic occur at its endpoints or where the derivative vanishes.
function extrema(a: number, b: number, c: number): number[] {
  const t = (a - b) / (a - 2 * b + c);
  return t > 0 && t < 1 ? [a * (1 - t) ** 2 + 2 * b * t * (1 - t) + c * t * t] : [];
}

function pathBounds(d: string) {
  const tokens = d.match(/[A-Za-z]|-?(?:\d*\.)?\d+/g) ?? [];
  expect(tokens.join('')).toBe(d.replace(/[\s,]/g, ''));
  const xs: number[] = [], ys: number[] = [];
  let x = NaN, y = NaN, startX = NaN, startY = NaN;
  const next = () => number(tokens.shift());
  while (tokens.length) {
    const op = tokens.shift()!;
    if (!['M', 'L', 'Q', 'H', 'V', 'Z'].includes(op)) throw new Error('Unsupported command ' + op);
    const bx = op === 'Q' ? next() : x, by = op === 'Q' ? next() : y;
    const nx = op === 'Z' ? startX : op === 'V' ? x : next();
    const ny = op === 'Z' ? startY : op === 'H' ? y : next();
    if (op === 'M') { startX = nx; startY = ny; }
    else if (op !== 'Z' && Math.hypot(nx - x, ny - y) < .1) throw new Error('Pseudo-dot in ' + d);
    if (op === 'Q') { xs.push(...extrema(x, bx, nx)); ys.push(...extrema(y, by, ny)); }
    xs.push(x = nx);
    ys.push(y = ny);
  }
  return [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)] as const;
}

function bounds(svg: SVGSVGElement) {
  expect(svg.getAttribute('viewBox')).toBe('0 0 24 24');
  expect(svg.getAttribute('aria-hidden')).toBe('true');
  expect(svg.getAttribute('stroke-linecap')).toBe('round');
  expect(svg.getAttribute('stroke-linejoin')).toBe('round');
  expect(svg.querySelector('[transform],[stroke-width],[stroke-linejoin],[stroke-linecap]')).toBeNull();
  const half = number(svg.getAttribute('stroke-width')) / 2;
  let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
  for (const el of svg.children) {
    const read = (key: string) => number(el.getAttribute(key));
    const pad = el.getAttribute('stroke') === 'none' ? 0 : half;
    let x: number, y: number, u: number, v: number;
    if (el.localName === 'path') [x, y, u, v] = pathBounds(el.getAttribute('d')!);
    else if (el.localName === 'circle') {
      const r = read('r');
      expect(r).toBeGreaterThan(0);
      x = read('cx') - r; y = read('cy') - r; u = x + 2 * r; v = y + 2 * r;
    } else {
      expect(el.localName).toBe('rect');
      x = read('x'); y = read('y'); u = x + read('width'); v = y + read('height');
      expect(read('rx')).toBeGreaterThan(0);
      expect(2 * read('rx')).toBeLessThanOrEqual(Math.min(u - x, v - y));
    }
    left = Math.min(left, x - pad); top = Math.min(top, y - pad);
    right = Math.max(right, u + pad); bottom = Math.max(bottom, v + pad);
  }
  expect(Math.min(left, top)).toBeGreaterThanOrEqual(2);
  expect(Math.max(right, bottom)).toBeLessThanOrEqual(22);
  expect(right - left).toBeGreaterThan(0);
  expect(bottom - top).toBeGreaterThan(0);
  return [left, top, right, bottom];
}

describe('optical grid', () => {
  it('keeps the complete catalog and real dots', () => {
    expect(iconNames).toHaveLength(67);
    expect([...iconNames].sort()).toEqual(legacy.sort());
    for (const name of ['keyboard', 'wifi', 'ellipsis'] as const) {
      expect(createIcon(name).querySelector('circle[stroke="none"]')).not.toBeNull();
    }
  });
  for (const name of iconNames) it(name, () => {
    for (const size of [12, 14, 15, 16, 18, 20, 24, 32]) {
      const shapes = new Set<string>();
      const normal = bounds(createIcon(name, size));
      for (const variant of ['outline', 'filled', 'duotone'] as const) {
        const svg = createIcon(name as IconName, size, { variant });
        shapes.add(svg.innerHTML);
        bounds(svg).forEach((n, i) => expect(n).toBeCloseTo(normal[i]!, 3));
        if (variant === 'duotone' && active.has(name)) expect(svg.querySelector('[fill-opacity]')).not.toBeNull();
      }
      if (active.has(name)) expect(shapes.size).toBe(3);
    }
  });
});
