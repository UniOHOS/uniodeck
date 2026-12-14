// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  UnioDeckClient,
  type DeviceSummary,
  type OpticalCornerQuad,
  type OpticalSnapshotResponse,
  type OpticalVerdict,
  type PhysicalCameraInfo,
} from '../src/api/client';
import { DualScreenStage } from '../src/components/DualScreenStage';
import {
  DEFAULT_OPTICAL_QUAD,
  OpticalCalibrationOverlay,
  validateOpticalQuad,
} from '../src/components/OpticalCalibrationOverlay';
import { SnapshotModal } from '../src/components/SnapshotModal';
import { setLocale, t } from '../src/i18n';
import { UnioDeckApp } from '../src/main';

function dispatchPointer(
  target: EventTarget,
  type: 'pointerdown' | 'pointermove' | 'pointerup',
  clientX: number,
  clientY: number,
): void {
  const Evt = typeof PointerEvent === 'function' ? PointerEvent : MouseEvent;
  target.dispatchEvent(
    new Evt(type, {
      bubbles: true,
      cancelable: true,
      clientX,
      clientY,
    }),
  );
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
  }
}

describe('Station 2 L3 Host Optical Loopback UI & Calibration', () => {
  const origCreateObjectUrl = URL.createObjectURL;
  const origRevokeObjectUrl = URL.revokeObjectURL;
  const createdUrls: string[] = [];
  const revokedUrls: string[] = [];

  beforeEach(() => {
    createdUrls.length = 0;
    revokedUrls.length = 0;
    let urlSeq = 0;
    URL.createObjectURL = vi.fn(() => {
      const next = `blob:uniodeck-test-${++urlSeq}`;
      createdUrls.push(next);
      return next;
    });
    URL.revokeObjectURL = vi.fn((url: string) => {
      revokedUrls.push(url);
    });
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      fillStyle: '',
      strokeStyle: '',
      lineWidth: 1,
      fillRect: vi.fn(),
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
      drawImage: vi.fn(),
    } as unknown as CanvasRenderingContext2D);
    setLocale('zh-CN');
  });

  afterEach(() => {
    URL.createObjectURL = origCreateObjectUrl;
    URL.revokeObjectURL = origRevokeObjectUrl;
    delete window.__UNIODECK_BOOTSTRAP__;
    vi.restoreAllMocks();
    document.body.replaceChildren();
  });

  it('defaults optical loopback OFF with 0 physical API requests and never calls getUserMedia', async () => {
    const getUserMediaSpy = vi.fn(() => {
      throw new Error('Must never call navigator.mediaDevices.getUserMedia');
    });
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: { getUserMedia: getUserMediaSpy },
    });

    const listSpy = vi.fn(async () => []);
    const snapSpy = vi.fn();
    const stage = new DualScreenStage({
      onOpticalListCameras: listSpy,
      onOpticalSnapshot: snapSpy,
    });
    stage.setOpticalDeviceContext('dev-01');

    const toggleBtn = stage.element.querySelector(
      '[data-action="toggle-optical-loopback"]',
    ) as HTMLButtonElement;
    const pane = stage.element.querySelector('[data-optical-pane]') as HTMLDivElement;
    const sidePane = stage.element.querySelector('[data-optical-side-pane]') as HTMLDivElement;
    const pipCard = stage.element.querySelector('[data-optical-pip-card]') as HTMLDivElement;

    expect(toggleBtn.getAttribute('aria-pressed')).toBe('false');
    expect(stage.isOpticalLoopbackEnabled).toBe(false);
    expect(pane.hidden).toBe(true);
    expect(sidePane.hidden).toBe(true);
    expect(pipCard.hidden).toBe(true);
    expect(listSpy).not.toHaveBeenCalled();
    expect(snapSpy).not.toHaveBeenCalled();

    // UnioDeckApp startup also triggers zero /api/v1/physical requests.
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    class DummyWs extends EventTarget {
      binaryType: BinaryType = 'arraybuffer';
      readyState = 1;
      send(): void {}
      close(): void {}
    }
    const fetchedUrls: string[] = [];
    const dev: DeviceSummary = {
      device_id: 'dev-01',
      alias: 'Demo',
      adapter: 'portable',
      substate: 'HMOS_ONLINE',
      transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
      lease_state: 'STANDALONE_IDLE',
    };
    try {
      window.__UNIODECK_BOOTSTRAP__ = {
        baseUrl: 'http://127.0.0.1:47291',
        token: 'a'.repeat(64),
        callerSessionId: 'test:ui',
        role: 'control',
      };
      globalThis.WebSocket = DummyWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const u = String(input);
        fetchedUrls.push(u);
        if (u.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, profile: 'offline-simulation-v2' }));
        }
        if (u.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [dev] }));
        }
        if (u.includes('/status')) {
          return new Response(JSON.stringify({ device: dev, device_id: dev.device_id }));
        }
        if (u.includes('/takeover')) {
          return new Response(JSON.stringify({ gate_state: 'STANDALONE_IDLE' }));
        }
        if (u.includes('/logs')) {
          return new Response(JSON.stringify({ entries: [] }));
        }
        return new Response(JSON.stringify({}));
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();
      await flushMicrotasks();

      expect(fetchedUrls.some((u) => u.includes('/physical'))).toBe(false);
      expect(getUserMediaSpy).not.toHaveBeenCalled();
      app.dispose();
    } finally {
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
      stage.dispose();
    }
  });

  it('validates 4-corner quads strictly against out-of-bounds, collinear, concave, butterfly, and tiny quads', () => {
    expect(validateOpticalQuad(DEFAULT_OPTICAL_QUAD).valid).toBe(true);

    expect(
      validateOpticalQuad({
        ...DEFAULT_OPTICAL_QUAD,
        tl: { x: -0.05, y: 0.1 },
      }),
    ).toMatchObject({ valid: false, reason: 'out_of_bounds' });

    expect(
      validateOpticalQuad({
        tl: { x: 0.1, y: 0.1 },
        tr: { x: 0.105, y: 0.105 },
        br: { x: 0.8, y: 0.8 },
        bl: { x: 0.1, y: 0.8 },
      }),
    ).toMatchObject({ valid: false, reason: 'degenerate_edge' });

    expect(
      validateOpticalQuad({
        tl: { x: 0.1, y: 0.1 },
        tr: { x: 0.5, y: 0.5 },
        br: { x: 0.9, y: 0.9 },
        bl: { x: 0.1, y: 0.9 },
      }),
    ).toMatchObject({ valid: false, reason: 'non_convex_or_self_intersecting' });

    // Concave dart (BR pushed inward)
    expect(
      validateOpticalQuad({
        tl: { x: 0.1, y: 0.1 },
        tr: { x: 0.9, y: 0.1 },
        br: { x: 0.35, y: 0.35 },
        bl: { x: 0.1, y: 0.9 },
      }),
    ).toMatchObject({ valid: false, reason: 'non_convex_or_self_intersecting' });

    // Butterfly self-intersecting quad (BR & BL swapped)
    expect(
      validateOpticalQuad({
        tl: { x: 0.1, y: 0.1 },
        tr: { x: 0.9, y: 0.1 },
        br: { x: 0.1, y: 0.9 },
        bl: { x: 0.9, y: 0.9 },
      }),
    ).toMatchObject({ valid: false, reason: 'non_convex_or_self_intersecting' });

    // Tiny < 2% quad
    expect(
      validateOpticalQuad({
        tl: { x: 0.4, y: 0.4 },
        tr: { x: 0.5, y: 0.4 },
        br: { x: 0.5, y: 0.5 },
        bl: { x: 0.4, y: 0.5 },
      }),
    ).toMatchObject({ valid: false, reason: 'area_too_small' });
  });

  it('handles empty cameras, refresh, SVG 4-corner drag guard, mode switches, and calibration save/reset', async () => {
    let cameras: PhysicalCameraInfo[] = [];
    let savedQuad: OpticalCornerQuad | null = null;
    const resetSpy = vi.fn(async () => {
      savedQuad = null;
    });

    const stage = new DualScreenStage({
      onOpticalListCameras: async () => cameras,
      onOpticalGetCalibration: async (deviceId, camId) => ({
        calibrated: savedQuad !== null,
        calibration: savedQuad
          ? {
              device_id: deviceId,
              camera_id: camId ?? 'cam-uvc-0',
              camera_fingerprint: 'uvc-fp-0',
              quad: savedQuad,
              target_width: 180,
              target_height: 360,
              area_ratio: 0.5,
              updated_at_ms: 100,
            }
          : null,
      }),
      onOpticalSaveCalibration: async (deviceId, req) => {
        savedQuad = req.quad;
        return {
          ok: true,
          calibrated: true,
          calibration: {
            device_id: deviceId,
            camera_id: req.camera_id ?? 'cam-uvc-0',
            camera_fingerprint: 'uvc-fp-0',
            quad: req.quad,
            target_width: 180,
            target_height: 360,
            area_ratio: 0.55,
            updated_at_ms: 200,
          },
        };
      },
      onOpticalResetCalibration: resetSpy,
      onOpticalSnapshot: async () => ({
        ok: true,
        available: true,
        calibrated: savedQuad !== null,
        camera_id: 'cam-uvc-0',
        raw_image_path: '/tmp-none/raw.png',
        rectified_image_path: '/tmp-none/rect.png',
        metrics: {
          norm_ssim: 0.961,
          edge_ncc: 0.935,
          dhash_hamming: 1,
          physical_mean_luma: 148.2,
          physical_frozen: false,
          temporal_mad: 4.5,
          temporal_dhash_hamming: 6,
          temporal_ssim: 0.81,
          reprojection_error_px: 0.12,
        },
        verdict: savedQuad ? 'match' : 'uncalibrated',
        physical_anomaly_detected: false,
        reason: savedQuad ? 'calibrated match' : 'needs calibration',
      }),
      onOpticalFetchFrameBlob: async () => new Blob([new Uint8Array([1, 2, 3])], { type: 'image/png' }),
    });
    stage.setOpticalDeviceContext('dev-uvc-1');
    document.body.appendChild(stage.element);

    // 1. Toggle on with 0 cameras -> empty notice shown cleanly.
    const toggleBtn = stage.element.querySelector(
      '[data-action="toggle-optical-loopback"]',
    ) as HTMLButtonElement;
    toggleBtn.click();
    await flushMicrotasks();

    const emptyNotice = stage.element.querySelector('[data-optical-empty-notice]') as HTMLDivElement;
    expect(emptyNotice.hidden).toBe(false);
    expect(emptyNotice.textContent).toContain('未检测到宿主机 USB 摄像头，插入免驱 UVC 摄像头后点击刷新');

    // 2. Plug camera in and click refresh -> selects camera and loads preview.
    cameras = [
      {
        camera_id: 'cam-uvc-0',
        fingerprint: 'uvc-fp-0',
        name: 'Logi C920 UVC',
        backend: 'v4l2_ffmpeg',
        device_path: '/dev/video0',
        available: true,
      },
    ];
    (stage.element.querySelector('[data-action="optical-refresh-cameras"]') as HTMLButtonElement).click();
    await flushMicrotasks();

    expect(emptyNotice.hidden).toBe(true);
    const camSelect = stage.element.querySelector('[data-optical-camera-select]') as HTMLSelectElement;
    expect(camSelect.options.length).toBe(1);
    expect(camSelect.value).toBe('cam-uvc-0');

    // 3. Switch view modes: side-by-side -> pip -> calibrate.
    const sidePane = stage.element.querySelector('[data-optical-side-pane]') as HTMLDivElement;
    const pipCard = stage.element.querySelector('[data-optical-pip-card]') as HTMLDivElement;
    const overlayEl = stage.element.querySelector('[data-optical-overlay]') as HTMLDivElement;

    expect(sidePane.hidden).toBe(false);
    expect(pipCard.hidden).toBe(true);
    expect(overlayEl.hidden).toBe(true);

    (stage.element.querySelector('[data-optical-mode="pip"]') as HTMLButtonElement).click();
    await flushMicrotasks();
    expect(sidePane.hidden).toBe(true);
    expect(pipCard.hidden).toBe(false);

    (stage.element.querySelector('[data-optical-mode="calibrate"]') as HTMLButtonElement).click();
    await flushMicrotasks();
    expect(sidePane.hidden).toBe(false);
    expect(pipCard.hidden).toBe(true);
    expect(overlayEl.hidden).toBe(false);

    // 4. Drag SVG corner BR to make quad invalid concave/inverted -> Save button disabled immediately!
    const svgEl = overlayEl.querySelector('svg') as SVGSVGElement;
    Object.defineProperty(svgEl, 'getBoundingClientRect', {
      value: () => ({ left: 0, top: 0, width: 400, height: 400, right: 400, bottom: 400 }),
    });
    const brHandle = overlayEl.querySelector('[data-corner="br"]') as SVGGElement;
    const saveBtn = stage.element.querySelector(
      '[data-action="optical-save-calibration"]',
    ) as HTMLButtonElement;
    const quadStatus = stage.element.querySelector('[data-optical-quad-status]') as HTMLDivElement;
    const polygon = overlayEl.querySelector('[data-optical-quad-polygon]') as SVGPolygonElement;
    expect(overlayEl.querySelectorAll('[data-optical-grid]').length).toBe(4);
    expect(saveBtn.disabled).toBe(false);

    dispatchPointer(brHandle, 'pointerdown', 336, 352);
    dispatchPointer(window, 'pointermove', 120, 120); // (0.3, 0.3) makes quad concave
    dispatchPointer(window, 'pointerup', 120, 120);

    expect(saveBtn.disabled).toBe(true);
    expect(polygon.classList.contains('is-invalid')).toBe(true);
    expect(quadStatus.textContent).toContain('凹四边形');

    // Drag BR back to valid convex oblique corner (0.82, 0.89) -> Save re-enabled!
    dispatchPointer(brHandle, 'pointerdown', 120, 120);
    dispatchPointer(window, 'pointermove', 328, 356);
    dispatchPointer(window, 'pointerup', 328, 356);

    expect(saveBtn.disabled).toBe(false);
    expect(polygon.classList.contains('is-invalid')).toBe(false);

    saveBtn.click();
    await flushMicrotasks();
    expect(savedQuad).not.toBeNull();
    expect(savedQuad!.br.x).toBeCloseTo(0.82, 2);
    expect(savedQuad!.br.y).toBeCloseTo(0.89, 2);

    const metricsEl = stage.element.querySelector('[data-optical-metrics]') as HTMLSpanElement;
    expect(metricsEl.textContent).toContain('SSIM 0.961 | Edge-NCC 0.935 | dHash 1/64');

    // Reset calibration triggers DELETE callback cleanly.
    (stage.element.querySelector('[data-action="optical-reset-calibration"]') as HTMLButtonElement).click();
    await flushMicrotasks();
    expect(resetSpy).toHaveBeenCalledTimes(1);
    expect(savedQuad).toBeNull();

    stage.dispose();
    expect(revokedUrls.length).toBeGreaterThan(0);
  });

  it('renders all 6 optical verdict badges and SnapshotModal comparison + bilingual zh-CN/en without U+00B7', async () => {
    const verdicts: Array<{ verdict: OpticalVerdict; zh: string; en: string }> = [
      { verdict: 'match', zh: '正常匹配', en: 'Match' },
      { verdict: 'physical_frozen_or_te_stall', zh: '物理冻结', en: 'Physical Frozen' },
      { verdict: 'physical_black_screen', zh: '物理黑屏', en: 'Physical Black' },
      { verdict: 'physical_artifact_or_mismatch', zh: '物理花屏错位', en: 'Artifact / Mismatch' },
      { verdict: 'uncalibrated', zh: '未标定', en: 'Uncalibrated' },
      { verdict: 'normal_screen_off', zh: '正常息屏', en: 'Screen Off' },
    ];

    let activeVerdict: OpticalVerdict = 'match';
    const makeSnap = (): OpticalSnapshotResponse => ({
      ok: true,
      available: true,
      calibrated: activeVerdict !== 'uncalibrated',
      camera_id: 'cam-0',
      raw_image_path: '/state/captures/raw.png',
      rectified_image_path: '/state/captures/rect.png',
      metrics: {
        norm_ssim: 0.942,
        edge_ncc: 0.905,
        dhash_hamming: 2,
        physical_mean_luma: 120.5,
        physical_frozen: activeVerdict === 'physical_frozen_or_te_stall',
        temporal_mad: 0.3,
        temporal_dhash_hamming: 0,
        temporal_ssim: 0.999,
        reprojection_error_px: 0.19,
      },
      verdict: activeVerdict,
      physical_anomaly_detected:
        activeVerdict === 'physical_frozen_or_te_stall' ||
        activeVerdict === 'physical_black_screen' ||
        activeVerdict === 'physical_artifact_or_mismatch',
      reason: `verdict=${activeVerdict}`,
    });

    const stage = new DualScreenStage({
      onOpticalListCameras: async () => [
        {
          camera_id: 'cam-0',
          fingerprint: 'fp-0',
          name: 'Cam0',
          backend: 'memory_fixture',
          device_path: 'fixture://0',
          available: true,
        },
      ],
      onOpticalSnapshot: async () => makeSnap(),
      onOpticalFetchFrameBlob: async () => new Blob([new Uint8Array([9])], { type: 'image/png' }),
    });
    stage.setOpticalDeviceContext('dev-v');
    stage.setOpticalEnabled(true);
    await flushMicrotasks();

    for (const item of verdicts) {
      activeVerdict = item.verdict;
      await stage.verifyOpticalNow();

      setLocale('zh-CN');
      const badge = stage.element.querySelector('[data-optical-verdict]') as HTMLSpanElement;
      expect(badge.dataset['opticalVerdict']).toBe(item.verdict);
      expect(badge.textContent).toContain('光学核验 ' + item.zh + ' / 单帧接收 ');
      expect(badge.textContent).toMatch(/\d{2}:\d{2}:\d{2}$/);
      expect(stage.element.textContent).not.toContain('\u00b7');

      setLocale('en');
      expect(badge.textContent).toContain('Optical check ' + item.en + ' / frame received ');
      expect(badge.textContent).toMatch(/\d{2}:\d{2}:\d{2}$/);
      expect(stage.element.textContent).not.toContain('\u00b7');
    }

    // SnapshotModal: default off, side-by-side optical compare toggle loads verdict + metrics and cleans URLs.
    setLocale('zh-CN');
    activeVerdict = 'physical_artifact_or_mismatch';
    const modalFetchSpy = vi.fn(async () => ({
      snapshot: makeSnap(),
      frameBlob: new Blob([new Uint8Array([7, 8])], { type: 'image/png' }),
    }));
    const modal = new SnapshotModal({ onFetchOpticalComparison: modalFetchSpy });
    document.body.appendChild(modal.element);

    modal.showSnapshot({
      blob: new Blob([new Uint8Array([1])], { type: 'image/png' }),
      capture: {
        image_path: '/state/captures/cap.png',
        image_url: '/api/v1/devices/dev-v/capture/cap.png',
        width: 180,
        height: 360,
        privacy_blanked: false,
        ui_tree_path: null,
        visual_anomaly: null,
      },
      deviceId: 'dev-v',
    });

    const modalToggle = modal.element.querySelector(
      '[data-action="snapshot-toggle-optical"]',
    ) as HTMLButtonElement;
    const modalOptPane = modal.element.querySelector('[data-snapshot-optical-pane]') as HTMLDivElement;
    expect(modalToggle.getAttribute('aria-pressed')).toBe('false');
    expect(modalOptPane.hidden).toBe(true);
    expect(modalFetchSpy).not.toHaveBeenCalled();

    modalToggle.click();
    await flushMicrotasks();

    expect(modalFetchSpy).toHaveBeenCalledTimes(1);
    expect(modalOptPane.hidden).toBe(false);
    const modalVerdict = modal.element.querySelector('[data-snapshot-optical-verdict]') as HTMLSpanElement;
    const modalMetrics = modal.element.querySelector('[data-snapshot-optical-metrics]') as HTMLDivElement;
    expect(modalVerdict.dataset['snapshotOpticalVerdict']).toBe('physical_artifact_or_mismatch');
    expect(modalVerdict.textContent).toBe(t('stage.optical.verdict.artifact'));
    expect(modalMetrics.textContent).toContain('SSIM 0.942 | Edge-NCC 0.905 | dHash 2/64');
    expect(modal.element.textContent).not.toContain('\u00b7');

    modal.close();
    expect(modal.activeObjectUrl).toBeNull();
    modal.dispose();
    stage.dispose();
  });

  it('routes UnioDeckClient optical methods with Bearer auth and DELETE method cleanly', async () => {
    const calls: Array<{ method: string; url: string; auth?: string }> = [];
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'tok-abc',
      callerSessionId: 'kettu:l3',
      fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
        const headers = (init?.headers ?? {}) as Record<string, string>;
        calls.push({
          method: init?.method ?? 'GET',
          url: String(input),
          auth: headers['Authorization'],
        });
        if (String(input).includes('/physical/frame')) {
          return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true, cameras: [], calibrated: false, calibration: null, removed: 1 }), {
          status: 200,
        });
      }) as unknown as typeof fetch,
    });

    await client.listPhysicalCameras();
    await client.getPhysicalCalibration('dev-1', 'cam-0');
    await client.savePhysicalCalibration('dev-1', { camera_id: 'cam-0', quad: DEFAULT_OPTICAL_QUAD });
    await client.deletePhysicalCalibration('dev-1', 'cam-0');
    await client.capturePhysicalSnapshot('dev-1', { camera_id: 'cam-0', compare_virtual: true, display_id: 0 });
    await client.fetchPhysicalFrameBlob('dev-1', { cameraId: 'cam-0', rectified: true });

    expect(calls.map((c) => c.method)).toEqual(['GET', 'GET', 'POST', 'DELETE', 'POST', 'GET']);
    expect(calls.every((c) => c.auth === 'Bearer tok-abc')).toBe(true);
    expect(calls[5]?.url).toContain('/api/v1/devices/dev-1/physical/frame?camera_id=cam-0&rectified=true');
    expect(calls[5]?.url).not.toContain('tok-abc');
  });

  it('Overlay handles independent instance disposal cleanly', () => {
    const overlay = new OpticalCalibrationOverlay();
    overlay.updateCornerNormalized('tl', 0.2, 0.2);
    expect(overlay.getQuad().tl).toEqual({ x: 0.2, y: 0.2 });
    overlay.dispose();
  });
});
