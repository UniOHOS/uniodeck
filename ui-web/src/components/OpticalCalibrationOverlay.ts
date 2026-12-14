// Lightweight SVG 4-corner calibration overlay and convex quadrilateral validator
// for Host Optical Loopback. Strictly avoids navigator.mediaDevices.getUserMedia.

import type {
  OpticalCornerQuad,
  OpticalInspectionMetrics,
  OpticalVerdict,
} from '../api/client';
import { t, type TranslationKey } from '../i18n';

export type OpticalCornerKey = 'tl' | 'tr' | 'br' | 'bl';

export type QuadValidationReason =
  | 'ok'
  | 'out_of_bounds'
  | 'degenerate_edge'
  | 'non_convex_or_self_intersecting'
  | 'area_too_small';

export interface QuadValidationResult {
  valid: boolean;
  reason: QuadValidationReason;
  areaRatio: number;
}

export const DEFAULT_OPTICAL_QUAD: OpticalCornerQuad = {
  tl: { x: 0.16, y: 0.12 },
  tr: { x: 0.84, y: 0.12 },
  br: { x: 0.84, y: 0.88 },
  bl: { x: 0.16, y: 0.88 },
};

const SVG_NS = 'http://www.w3.org/2000/svg';
const CORNER_KEYS: readonly OpticalCornerKey[] = ['tl', 'tr', 'br', 'bl'];
const CORNER_LABELS: Readonly<Record<OpticalCornerKey, string>> = {
  tl: 'TL',
  tr: 'TR',
  br: 'BR',
  bl: 'BL',
};

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(1, Math.max(0, Number(value.toFixed(4))));
}

export function cloneOpticalQuad(quad: OpticalCornerQuad): OpticalCornerQuad {
  return {
    tl: { x: quad.tl.x, y: quad.tl.y },
    tr: { x: quad.tr.x, y: quad.tr.y },
    br: { x: quad.br.x, y: quad.br.y },
    bl: { x: quad.bl.x, y: quad.bl.y },
  };
}

/**
 * Validates that normalized quad corners (TL, TR, BR, BL) lie inside [0, 1],
 * form non-degenerate edges, are strictly convex without self-intersection,
 * and cover at least 2% of the frame area (aligned with Rust validation).
 */
export function validateOpticalQuad(quad: OpticalCornerQuad): QuadValidationResult {
  const pts = [quad.tl, quad.tr, quad.br, quad.bl];
  for (const p of pts) {
    if (!Number.isFinite(p.x) || !Number.isFinite(p.y)) {
      return { valid: false, reason: 'out_of_bounds', areaRatio: 0 };
    }
    if (p.x < 0 || p.x > 1 || p.y < 0 || p.y > 1) {
      return { valid: false, reason: 'out_of_bounds', areaRatio: 0 };
    }
  }

  for (let i = 0; i < 4; i++) {
    const a = pts[i]!;
    const b = pts[(i + 1) % 4]!;
    if (Math.hypot(b.x - a.x, b.y - a.y) < 0.02) {
      return { valid: false, reason: 'degenerate_edge', areaRatio: 0 };
    }
  }

  let sign = 0;
  for (let i = 0; i < 4; i++) {
    const a = pts[i]!;
    const b = pts[(i + 1) % 4]!;
    const c = pts[(i + 2) % 4]!;
    const cross = (b.x - a.x) * (c.y - b.y) - (b.y - a.y) * (c.x - b.x);
    if (Math.abs(cross) <= 1e-6) {
      return { valid: false, reason: 'non_convex_or_self_intersecting', areaRatio: 0 };
    }
    const s = cross > 0 ? 1 : -1;
    if (sign === 0) {
      sign = s;
    } else if (sign !== s) {
      return { valid: false, reason: 'non_convex_or_self_intersecting', areaRatio: 0 };
    }
  }

  let shoelace = 0;
  for (let i = 0; i < 4; i++) {
    const a = pts[i]!;
    const b = pts[(i + 1) % 4]!;
    shoelace += a.x * b.y - b.x * a.y;
  }
  const areaRatio = Math.abs(shoelace) * 0.5;
  if (areaRatio < 0.02) {
    return { valid: false, reason: 'area_too_small', areaRatio };
  }

  return { valid: true, reason: 'ok', areaRatio };
}

export interface OpticalVerdictMeta {
  badgeClass: string;
  labelKey: TranslationKey;
  anomaly: boolean;
}

export function resolveOpticalVerdictMeta(verdict: OpticalVerdict): OpticalVerdictMeta {
  switch (verdict) {
    case 'match':
      return {
        badgeClass: 'badge badge-ok',
        labelKey: 'stage.optical.verdict.match',
        anomaly: false,
      };
    case 'physical_frozen_or_te_stall':
      return {
        badgeClass: 'badge badge-danger',
        labelKey: 'stage.optical.verdict.frozen',
        anomaly: true,
      };
    case 'physical_black_screen':
      return {
        badgeClass: 'badge badge-danger',
        labelKey: 'stage.optical.verdict.black',
        anomaly: true,
      };
    case 'physical_artifact_or_mismatch':
      return {
        badgeClass: 'badge badge-warn',
        labelKey: 'stage.optical.verdict.artifact',
        anomaly: true,
      };
    case 'uncalibrated':
      return {
        badgeClass: 'badge badge-muted',
        labelKey: 'stage.optical.verdict.uncalibrated',
        anomaly: false,
      };
    case 'normal_screen_off':
    default:
      return {
        badgeClass: 'badge badge-info',
        labelKey: 'stage.optical.verdict.screenOff',
        anomaly: false,
      };
  }
}

export function formatOpticalMetricsText(metrics: OpticalInspectionMetrics | null | undefined): string {
  if (!metrics) {
    return t('stage.optical.metricsEmpty');
  }
  const ssim = Number.isFinite(metrics.norm_ssim) ? metrics.norm_ssim.toFixed(3) : '--';
  const edge = Number.isFinite(metrics.edge_ncc) ? metrics.edge_ncc.toFixed(3) : '--';
  const dhash = Number.isFinite(metrics.dhash_hamming) ? String(metrics.dhash_hamming) : '--';
  const luma = Number.isFinite(metrics.physical_mean_luma)
    ? metrics.physical_mean_luma.toFixed(1)
    : '--';
  const reproj =
    typeof metrics.reprojection_error_px === 'number' && Number.isFinite(metrics.reprojection_error_px)
      ? ` | Reproj ${metrics.reprojection_error_px.toFixed(2)}px`
      : '';
  return `SSIM ${ssim} | Edge-NCC ${edge} | dHash ${dhash}/64 | Luma ${luma}${reproj}`;
}

export interface OpticalCalibrationOverlayOptions {
  initialQuad?: OpticalCornerQuad;
  onChange?: (quad: OpticalCornerQuad, validation: QuadValidationResult) => void;
}

export class OpticalCalibrationOverlay {
  readonly element: HTMLDivElement;

  private readonly imgEl: HTMLImageElement;
  private readonly emptyEl: HTMLDivElement;
  private readonly svgEl: SVGSVGElement;
  private readonly polygonEl: SVGPolygonElement;
  private readonly gridLines: SVGLineElement[] = [];
  private readonly handleGroups = new Map<OpticalCornerKey, SVGGElement>();
  private readonly onChangeCallback?: (quad: OpticalCornerQuad, validation: QuadValidationResult) => void;
  private readonly handlePointerMove: (event: PointerEvent) => void;
  private readonly handlePointerUp: (event: PointerEvent) => void;
  private readonly resizeObserver: ResizeObserver | null;

  private quad: OpticalCornerQuad;
  private validation: QuadValidationResult;
  private draggingCorner: OpticalCornerKey | null = null;
  private draggingPointerId: number | null = null;
  private disabled = false;
  private viewW = 400;
  private viewH = 400;

  constructor(options: OpticalCalibrationOverlayOptions = {}) {
    this.quad = cloneOpticalQuad(options.initialQuad ?? DEFAULT_OPTICAL_QUAD);
    this.validation = validateOpticalQuad(this.quad);
    this.onChangeCallback = options.onChange;

    this.element = document.createElement('div');
    this.element.className = 'optical-calibration-stage';
    this.element.dataset['opticalOverlay'] = 'true';

    this.imgEl = document.createElement('img');
    this.imgEl.className = 'optical-calibration-raw-img';
    this.imgEl.hidden = true;
    this.imgEl.alt = 'Raw optical preview';

    this.emptyEl = document.createElement('div');
    this.emptyEl.className = 'optical-calibration-empty';

    this.svgEl = document.createElementNS(SVG_NS, 'svg');
    this.svgEl.setAttribute('viewBox', `0 0 ${this.viewW} ${this.viewH}`);
    this.svgEl.classList.add('optical-calibration-svg');

    this.polygonEl = document.createElementNS(SVG_NS, 'polygon');
    this.polygonEl.classList.add('optical-quad-polygon');
    this.polygonEl.dataset['opticalQuadPolygon'] = 'true';
    this.svgEl.appendChild(this.polygonEl);

    for (let i = 0; i < 4; i++) {
      const line = document.createElementNS(SVG_NS, 'line');
      line.classList.add('optical-grid-line');
      line.dataset['opticalGrid'] = 'true';
      this.gridLines.push(line);
      this.svgEl.appendChild(line);
    }

    for (const corner of CORNER_KEYS) {
      const group = document.createElementNS(SVG_NS, 'g');
      group.classList.add('optical-corner-handle');
      group.dataset['corner'] = corner;
      group.setAttribute('tabindex', '0');

      const ring = document.createElementNS(SVG_NS, 'circle');
      ring.setAttribute('r', '10');
      ring.classList.add('optical-corner-ring');

      const dot = document.createElementNS(SVG_NS, 'circle');
      dot.setAttribute('r', '3.5');
      dot.classList.add('optical-corner-dot');

      const label = document.createElementNS(SVG_NS, 'text');
      label.setAttribute('x', '0');
      label.setAttribute('y', '-15');
      label.setAttribute('text-anchor', 'middle');
      label.classList.add('optical-corner-label');
      label.textContent = CORNER_LABELS[corner];

      group.append(ring, dot, label);
      group.addEventListener('pointerdown', (event: PointerEvent) => {
        if (this.disabled) return;
        event.preventDefault();
        event.stopPropagation();
        this.draggingCorner = corner;
        this.draggingPointerId = Number.isFinite(event.pointerId) ? event.pointerId : null;
        try {
          if (typeof group.setPointerCapture === 'function' && this.draggingPointerId !== null) {
            group.setPointerCapture(this.draggingPointerId);
          }
        } catch {
          // Ignore unsupported synthetic pointer capture in unit tests.
        }
        group.classList.add('is-dragging');
      });

      this.handleGroups.set(corner, group);
      this.svgEl.appendChild(group);
    }

    this.handlePointerMove = (event: PointerEvent) => {
      if (!this.draggingCorner || this.disabled) return;
      if (
        this.draggingPointerId !== null &&
        Number.isFinite(event.pointerId) &&
        event.pointerId !== this.draggingPointerId
      ) {
        return;
      }
      const rect = this.svgEl.getBoundingClientRect();
      const width = rect.width > 0 ? rect.width : this.element.clientWidth || 400;
      const height = rect.height > 0 ? rect.height : this.element.clientHeight || 400;
      const nx = clamp01((event.clientX - rect.left) / width);
      const ny = clamp01((event.clientY - rect.top) / height);
      this.updateCornerNormalized(this.draggingCorner, nx, ny);
    };

    this.handlePointerUp = (event: PointerEvent) => {
      if (!this.draggingCorner) return;
      if (
        this.draggingPointerId !== null &&
        Number.isFinite(event.pointerId) &&
        event.pointerId !== this.draggingPointerId
      ) {
        return;
      }
      const prevGroup = this.handleGroups.get(this.draggingCorner);
      prevGroup?.classList.remove('is-dragging');
      this.draggingCorner = null;
      this.draggingPointerId = null;
    };

    window.addEventListener('pointermove', this.handlePointerMove);
    window.addEventListener('pointerup', this.handlePointerUp);
    window.addEventListener('pointercancel', this.handlePointerUp);

    this.element.append(this.emptyEl, this.imgEl, this.svgEl);
    if (typeof ResizeObserver === 'function') {
      this.resizeObserver = new ResizeObserver(() => {
        this.syncViewportSize();
      });
      this.resizeObserver.observe(this.element);
    } else {
      this.resizeObserver = null;
    }
    this.renderSvg();
  }

  setEmptyText(text: string): void {
    this.emptyEl.textContent = text;
  }

  setImageUrl(url: string | null): void {
    if (url) {
      this.imgEl.src = url;
      this.imgEl.hidden = false;
      this.emptyEl.hidden = true;
    } else {
      this.imgEl.removeAttribute('src');
      this.imgEl.hidden = true;
      this.emptyEl.hidden = false;
    }
  }

  setQuad(quad: OpticalCornerQuad): QuadValidationResult {
    this.quad = cloneOpticalQuad(quad);
    this.validation = validateOpticalQuad(this.quad);
    this.renderSvg();
    return this.validation;
  }

  updateCornerNormalized(corner: OpticalCornerKey, x: number, y: number): QuadValidationResult {
    this.quad = cloneOpticalQuad(this.quad);
    this.quad[corner] = { x: clamp01(x), y: clamp01(y) };
    this.validation = validateOpticalQuad(this.quad);
    this.renderSvg();
    this.onChangeCallback?.(this.getQuad(), this.validation);
    return this.validation;
  }

  getQuad(): OpticalCornerQuad {
    return cloneOpticalQuad(this.quad);
  }

  getValidation(): QuadValidationResult {
    return this.validation;
  }

  setDisabled(disabled: boolean): void {
    this.disabled = disabled;
    this.element.classList.toggle('is-disabled', disabled);
  }

  dispose(): void {
    this.resizeObserver?.disconnect();
    window.removeEventListener('pointermove', this.handlePointerMove);
    window.removeEventListener('pointerup', this.handlePointerUp);
    window.removeEventListener('pointercancel', this.handlePointerUp);
    this.imgEl.removeAttribute('src');
  }

  private syncViewportSize(): void {
    const w = Math.round(this.element.clientWidth);
    const h = Math.round(this.element.clientHeight);
    if (w > 20 && h > 20 && (w !== this.viewW || h !== this.viewH)) {
      this.viewW = w;
      this.viewH = h;
      this.svgEl.setAttribute('viewBox', `0 0 ${this.viewW} ${this.viewH}`);
      this.renderSvg();
    }
  }

  private renderSvg(): void {
    const sx = (v: number) => (v * this.viewW).toFixed(1);
    const sy = (v: number) => (v * this.viewH).toFixed(1);

    const pointsAttr = CORNER_KEYS.map((k) => `${sx(this.quad[k].x)},${sy(this.quad[k].y)}`).join(' ');
    this.polygonEl.setAttribute('points', pointsAttr);
    this.polygonEl.classList.toggle('is-invalid', !this.validation.valid);
    this.svgEl.dataset['quadValid'] = String(this.validation.valid);

    // Bilinear 3x3 perspective guidance lines: 2 vertical (u=1/3,2/3), 2 horizontal (v=1/3,2/3).
    const lerp = (a: number, b: number, tVal: number) => a + (b - a) * tVal;
    const fractions = [1 / 3, 2 / 3];
    for (let i = 0; i < 2; i++) {
      const u = fractions[i]!;
      const topX = lerp(this.quad.tl.x, this.quad.tr.x, u);
      const topY = lerp(this.quad.tl.y, this.quad.tr.y, u);
      const botX = lerp(this.quad.bl.x, this.quad.br.x, u);
      const botY = lerp(this.quad.bl.y, this.quad.br.y, u);
      const vLine = this.gridLines[i]!;
      vLine.setAttribute('x1', sx(topX));
      vLine.setAttribute('y1', sy(topY));
      vLine.setAttribute('x2', sx(botX));
      vLine.setAttribute('y2', sy(botY));

      const leftX = lerp(this.quad.tl.x, this.quad.bl.x, u);
      const leftY = lerp(this.quad.tl.y, this.quad.bl.y, u);
      const rightX = lerp(this.quad.tr.x, this.quad.br.x, u);
      const rightY = lerp(this.quad.tr.y, this.quad.br.y, u);
      const hLine = this.gridLines[i + 2]!;
      hLine.setAttribute('x1', sx(leftX));
      hLine.setAttribute('y1', sy(leftY));
      hLine.setAttribute('x2', sx(rightX));
      hLine.setAttribute('y2', sy(rightY));
    }

    for (const corner of CORNER_KEYS) {
      const group = this.handleGroups.get(corner);
      if (group) {
        const pt = this.quad[corner];
        group.setAttribute('transform', `translate(${sx(pt.x)} ${sy(pt.y)})`);
        group.classList.toggle('is-invalid', !this.validation.valid);
      }
    }
  }
}
