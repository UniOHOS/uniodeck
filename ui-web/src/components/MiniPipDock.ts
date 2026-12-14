// Floating draggable & collapsible Titanium Mini-PiP Dock for non-Mirror workspaces.
// Reparents the live VideoSurface element directly without restarting any decoder.

import { onLocaleChange, t } from '../i18n';
import { createIcon } from './icons';

const PIP_AVOIDANCE_RIGHT_PX = 208;
const PIP_AVOIDANCE_BOTTOM_PX = 196;

export interface MiniPipLayoutState {
  visible: boolean;
  collapsed: boolean;
  occupiesBottomRight: boolean;
}

export interface MiniPipDockOptions {
  onReturnToMirror?: () => void;
  onLayoutChange?: (state: MiniPipLayoutState) => void;
}

export class MiniPipDock {
  readonly element: HTMLDivElement;

  private readonly cardEl: HTMLDivElement;
  private readonly headerEl: HTMLDivElement;
  private readonly titleEl: HTMLSpanElement;
  private readonly fpsEl: HTMLSpanElement;
  private readonly returnBtn: HTMLButtonElement;
  private readonly collapseBtn: HTMLButtonElement;
  private readonly surfaceSlotEl: HTMLDivElement;
  private readonly collapsedPillEl: HTMLButtonElement;
  private readonly collapsedLabelEl: HTMLSpanElement;

  private readonly options: MiniPipDockOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly onPointerMove: (event: PointerEvent) => void;
  private readonly onPointerUp: (event: PointerEvent) => void;
  private readonly onWindowResize: () => void;

  private visible = false;
  private collapsed = false;
  private dragging = false;
  private dragPointerId: number | null = null;
  private dragOffsetX = 0;
  private dragOffsetY = 0;
  private customPos: { left: number; top: number } | null = null;
  private bottomClearance = 0;
  private lastLayoutKey = '';
  private currentFps: number | null = null;

  constructor(options: MiniPipDockOptions = {}) {
    this.options = options;

    this.element = document.createElement('div');
    this.element.className = 'mini-pip-dock';
    this.element.dataset['miniPip'] = 'true';
    this.element.dataset['collapsed'] = 'false';
    this.element.dataset['liftedForDrawer'] = 'false';
    this.element.hidden = true;

    // Expanded Mini-PiP Card
    this.cardEl = document.createElement('div');
    this.cardEl.className = 'mini-pip-card';

    this.headerEl = document.createElement('div');
    this.headerEl.className = 'mini-pip-header';
    this.headerEl.dataset['pipDragHandle'] = 'true';

    const leftMeta = document.createElement('div');
    leftMeta.className = 'mini-pip-meta';
    const liveDot = document.createElement('span');
    liveDot.className = 'mini-pip-dot';
    liveDot.setAttribute('aria-hidden', 'true');
    this.titleEl = document.createElement('span');
    this.titleEl.className = 'mini-pip-title';
    this.fpsEl = document.createElement('span');
    this.fpsEl.className = 'mini-pip-fps';
    this.fpsEl.textContent = '— fps';
    leftMeta.append(liveDot, this.titleEl, this.fpsEl);

    const headerActions = document.createElement('div');
    headerActions.className = 'mini-pip-actions';

    this.returnBtn = document.createElement('button');
    this.returnBtn.type = 'button';
    this.returnBtn.className = 'mini-pip-btn';
    this.returnBtn.dataset['action'] = 'pip-return-mirror';
    this.returnBtn.appendChild(createIcon('maximize', 12));
    this.returnBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.options.onReturnToMirror?.();
    });

    this.collapseBtn = document.createElement('button');
    this.collapseBtn.type = 'button';
    this.collapseBtn.className = 'mini-pip-btn';
    this.collapseBtn.dataset['action'] = 'pip-collapse';
    this.collapseBtn.appendChild(createIcon('minimize', 12));
    this.collapseBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setCollapsed(true);
    });

    headerActions.append(this.returnBtn, this.collapseBtn);
    this.headerEl.append(leftMeta, headerActions);

    const frameWrap = document.createElement('div');
    frameWrap.className = 'mini-pip-phone-frame';
    this.surfaceSlotEl = document.createElement('div');
    this.surfaceSlotEl.className = 'mini-pip-surface-slot';
    this.surfaceSlotEl.addEventListener('dblclick', () => {
      this.options.onReturnToMirror?.();
    });
    frameWrap.appendChild(this.surfaceSlotEl);

    this.cardEl.append(this.headerEl, frameWrap);

    // Collapsed Floating Pill
    this.collapsedPillEl = document.createElement('button');
    this.collapsedPillEl.type = 'button';
    this.collapsedPillEl.className = 'mini-pip-collapsed-pill';
    this.collapsedPillEl.dataset['action'] = 'pip-expand';
    this.collapsedPillEl.hidden = true;
    const pillDot = document.createElement('span');
    pillDot.className = 'mini-pip-dot';
    pillDot.setAttribute('aria-hidden', 'true');
    this.collapsedLabelEl = document.createElement('span');
    this.collapsedLabelEl.className = 'mini-pip-collapsed-label';
    this.collapsedPillEl.append(pillDot, this.collapsedLabelEl, createIcon('maximize', 12));
    this.collapsedPillEl.addEventListener('click', () => {
      this.setCollapsed(false);
    });

    this.element.append(this.cardEl, this.collapsedPillEl);

    // Smooth bounded pointer dragging via header handle
    this.headerEl.addEventListener('pointerdown', (event: PointerEvent) => {
      if (this.element.inert || this.collapsed || !this.visible) return;
      if ((event.target as HTMLElement | null)?.closest('button')) {
        return;
      }
      event.preventDefault();
      const rect = this.element.getBoundingClientRect();
      this.dragging = true;
      this.dragPointerId = Number.isFinite(event.pointerId) ? event.pointerId : null;
      this.dragOffsetX = event.clientX - rect.left;
      this.dragOffsetY = event.clientY - rect.top;
      this.element.classList.add('is-dragging');
    });

    this.onPointerMove = (event: PointerEvent) => {
      if (!this.dragging) return;
      if (this.dragPointerId !== null && event.pointerId !== this.dragPointerId) return;
      this.applyClampedPosition(
        event.clientX - this.dragOffsetX,
        event.clientY - this.dragOffsetY,
      );
    };

    this.onPointerUp = (event: PointerEvent) => {
      if (!this.dragging) return;
      if (this.dragPointerId !== null && event.pointerId !== this.dragPointerId) return;
      this.endDrag();
    };

    this.onWindowResize = () => {
      if (!this.visible || this.collapsed) return;
      const pos = this.readCustomPos();
      if (pos) {
        this.applyClampedPosition(pos.left, pos.top);
      } else {
        this.notifyLayoutChange();
      }
    };

    window.addEventListener('pointermove', this.onPointerMove);
    window.addEventListener('pointerup', this.onPointerUp);
    window.addEventListener('pointercancel', this.onPointerUp);
    window.addEventListener('resize', this.onWindowResize);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get surfaceContainer(): HTMLDivElement {
    return this.surfaceSlotEl;
  }

  get isVisible(): boolean {
    return this.visible;
  }

  get isCollapsed(): boolean {
    return this.collapsed;
  }

  get occupiesBottomRight(): boolean {
    if (!this.visible || this.collapsed) {
      return false;
    }
    const pos = this.readCustomPos();
    if (!pos) {
      // When docked and lifted cleanly above an open detail drawer, Mini-PiP does not overlap the drawer.
      return this.bottomClearance === 0;
    }
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 800;
    const { width: w, height: h } = this.element.getBoundingClientRect();
    const pipRight = pos.left + w;
    const pipBottom = pos.top + h;

    // Prefer real DOM intersection with the open detail drawer's right-avoidance zone when available.
    const drawer = document.querySelector<HTMLElement>('[data-log-detail-drawer="true"]');
    if (drawer && !drawer.hidden) {
      const dr = drawer.getBoundingClientRect();
      if (dr.width > 0 && dr.height > 0) {
        const horizOverlap = pipRight > dr.right - PIP_AVOIDANCE_RIGHT_PX && pos.left < dr.right;
        const vertOverlap = pipBottom > dr.top - 10 && pos.top < dr.bottom;
        return horizOverlap && vertOverlap;
      }
    }
    return pipRight > vw - PIP_AVOIDANCE_RIGHT_PX && pipBottom > vh - PIP_AVOIDANCE_BOTTOM_PX;
  }

  get isLiftedForDrawer(): boolean {
    return this.visible && !this.collapsed && this.readCustomPos() === null && this.bottomClearance > 0;
  }

  setBottomClearance(px: number): void {
    const next = Number.isFinite(px) && px > 0 ? Math.round(px) : 0;
    if (next === this.bottomClearance) {
      return;
    }
    this.bottomClearance = next;
    if (this.visible && this.customPos) this.applyClampedPosition(this.customPos.left, this.customPos.top);
    this.syncDockedBottomOffset();
    this.notifyLayoutChange();
  }

  setSuspended(suspended: boolean): void {
    this.element.inert = suspended;
    this.element.classList.toggle('is-under-sheet', suspended);
    if (suspended) this.endDrag();
  }

  private endDrag(): void {
    this.dragging = false;
    this.dragPointerId = null;
    this.element.classList.remove('is-dragging');
  }

  setVisible(visible: boolean): void {
    this.visible = Boolean(visible);
    this.element.hidden = !this.visible;
    if (!this.visible) {
      this.dragging = false;
      this.element.classList.remove('is-dragging');
    } else if (!this.collapsed) {
      const pos = this.readCustomPos();
      if (pos) {
        // Re-clamp custom drag coordinates in case viewport shrank while hidden on Mirror workspace.
        this.applyClampedPosition(pos.left, pos.top);
        return;
      }
      this.syncDockedBottomOffset();
    }
    this.notifyLayoutChange();
  }

  setCollapsed(collapsed: boolean): void {
    this.collapsed = Boolean(collapsed);
    this.element.dataset['collapsed'] = String(this.collapsed);
    this.cardEl.hidden = this.collapsed;
    this.collapsedPillEl.hidden = !this.collapsed;
    if (this.collapsed) {
      this.endDrag();
      // Snap collapsed pill cleanly back to bottom-right anchor
      this.customPos = null;
      delete this.element.dataset['dragged'];
      this.element.style.left = '';
      this.element.style.top = '';
      this.element.style.right = '';
      this.element.style.bottom = '';
      this.element.dataset['liftedForDrawer'] = 'false';
    } else {
      this.syncDockedBottomOffset();
    }
    this.notifyLayoutChange();
  }

  updateFps(fps: number | null): void {
    if (fps !== null && (!Number.isFinite(fps) || fps < 0)) return;
    this.currentFps = fps;
    const text = fps !== null ? `${Math.round(fps)} fps` : '— fps';
    this.fpsEl.textContent = text;
    this.syncCollapsedLabel();
  }

  dispose(): void {
    this.unsubscribeLocale();
    window.removeEventListener('pointermove', this.onPointerMove);
    window.removeEventListener('pointerup', this.onPointerUp);
    window.removeEventListener('pointercancel', this.onPointerUp);
    window.removeEventListener('resize', this.onWindowResize);
  }

  private readCustomPos(): { left: number; top: number } | null {
    if (this.element.style.left && this.element.style.top) {
      const left = Number.parseFloat(this.element.style.left);
      const top = Number.parseFloat(this.element.style.top);
      if (Number.isFinite(left) && Number.isFinite(top)) {
        return { left, top };
      }
    }
    return this.customPos;
  }

  private notifyLayoutChange(): void {
    const state: MiniPipLayoutState = {
      visible: this.visible,
      collapsed: this.collapsed,
      occupiesBottomRight: this.occupiesBottomRight,
    };
    const key = `${state.visible}|${state.collapsed}|${state.occupiesBottomRight}`;
    if (key === this.lastLayoutKey) {
      return;
    }
    this.lastLayoutKey = key;
    this.options.onLayoutChange?.(state);
  }

  private syncDockedBottomOffset(): void {
    if (this.readCustomPos() !== null || this.collapsed) {
      this.element.dataset['liftedForDrawer'] = 'false';
      return;
    }
    if (this.bottomClearance > 0) {
      this.element.style.bottom = `${this.bottomClearance}px`;
      this.element.dataset['liftedForDrawer'] = 'true';
    } else {
      this.element.style.bottom = '';
      this.element.dataset['liftedForDrawer'] = 'false';
    }
  }

  private applyClampedPosition(rawLeft: number, rawTop: number): void {
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 800;
    const { width: w, height: h } = this.element.getBoundingClientRect();
    const maxLeft = Math.max(12, vw - w - 12);
    const maxTop = Math.max(56, vh - h - Math.max(12, this.bottomClearance));
    const nextLeft = Math.round(Math.max(12, Math.min(maxLeft, rawLeft)));
    const nextTop = Math.round(Math.max(56, Math.min(maxTop, rawTop)));
    this.customPos = { left: nextLeft, top: nextTop };
    this.element.dataset['dragged'] = 'true';
    this.element.dataset['liftedForDrawer'] = 'false';
    this.element.style.left = `${nextLeft}px`;
    this.element.style.top = `${nextTop}px`;
    this.element.style.right = 'auto';
    this.element.style.bottom = 'auto';
    this.notifyLayoutChange();
  }

  private applyLocale(): void {
    this.titleEl.textContent = t('nav.pipTitle');
    this.fpsEl.title = t('telemetry.desktop') + ' / ' + t('telemetry.frameHint');
    this.returnBtn.title = t('nav.pipReturn');
    this.returnBtn.setAttribute('aria-label', t('nav.pipReturn'));
    this.collapseBtn.title = t('nav.pipCollapse');
    this.collapseBtn.setAttribute('aria-label', t('nav.pipCollapse'));
    this.collapsedPillEl.title = t('nav.pipExpand');
    this.syncCollapsedLabel();
  }

  private syncCollapsedLabel(): void {
    const fpsStr = this.currentFps !== null ? ` ${Math.round(this.currentFps)} fps` : '';
    this.collapsedLabelEl.textContent = `${t('nav.pipTitle')}${fpsStr}`;
  }
}
