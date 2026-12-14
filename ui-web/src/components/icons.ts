// Absolute paths keep the optical grid inspectable. Never fill a group's strokes globally.
const SVG_NS = 'http://www.w3.org/2000/svg';
export type IconVariant = 'outline' | 'filled' | 'duotone';
export interface IconOptions {
  variant?: IconVariant;
  opticalSize?: 'small' | 'regular' | 'large';
  secondaryOpacity?: number;
}

type Ink = 'line' | 'solid' | 'tone' | number;
interface Shape {
  tag: 'path' | 'circle' | 'rect';
  attrs: Record<string, string | number>;
  ink: Ink;
}
const path = (d: string, ink: Ink = 'line'): Shape => ({ tag: 'path', attrs: { d }, ink });
const circle = (cx: number, cy: number, r: number, ink: Ink = 'line'): Shape =>
  ({ tag: 'circle', attrs: { cx, cy, r }, ink });
const rect = (x: number, y: number, width: number, height: number, rx: number, ink: Ink = 'line'): Shape =>
  ({ tag: 'rect', attrs: { x, y, width, height, rx }, ink });
const dot = (x: number, y: number, r = 1.15) => circle(x, y, r, 'solid');
const ring = circle(12, 12, 8.8);
const frame = rect(3.3, 5, 17.4, 14, 2.8);
const phone = rect(6, 3, 12, 18, 3);
const speaker = 'M3.3 9H7L12 5V19L7 15H3.3Z';
const sound = path('M15.5 9Q18.2 12 15.5 15');
const loud = path('M18.4 6.1Q23.4 12 18.4 17.9');
const mute = path('M16 9.6L20.8 14.4M16 14.4L20.8 9.6');
const camera = 'M6 7H8L9.7 4.5H14.3L16 7H18Q21 7 21 10V16.5Q21 19.5 18 19.5H6Q3 19.5 3 16.5V10Q3 7 6 7Z';
const box = 'M5 9V17Q5 20 8 20H16Q19 20 19 17V9';
const lid = rect(3.3, 4.5, 17.4, 4.5, 1.4);
const roof = 'M3.8 10.5L10.7 4.6Q12 3.5 13.3 4.6L20.2 10.5';
const walls = 'M5.8 8.9V18Q5.8 20 7.8 20H16.2Q18.2 20 18.2 18V8.9';
const deck = 'M4 8.3L11 4.5Q12 4 13 4.5L20 8.3Q21 9 20 9.7L13 13.5Q12 14 11 13.5L4 9.7Q3 9 4 8.3Z';
const layer = path('M4 15L11 18.8Q12 19.3 13 18.8L20 15');
const plane = 'M4.3 9.7L19.3 3.8Q20.7 3.3 20.2 4.8L14.4 19.8Q13.9 21 13.2 19.8L10.1 13.8L4.2 10.9Q3 10.3 4.3 9.7Z';
const clip = [rect(8.5, 3.2, 7, 4, 1.5), path('M8.5 5.2H7Q5 5.2 5 7.2V18.6Q5 20.6 7 20.6H17Q19 20.6 19 18.6V7.2Q19 5.2 17 5.2H15.5')];
const play = 'M6.5 5.6Q6.5 3.4 8.5 4.5L19.5 10.9Q21.3 12 19.5 13.1L8.5 19.5Q6.5 20.6 6.5 18.4Z';
const pause = (ink: Ink) => [rect(5.8, 5, 4.2, 14, 1.3, ink), rect(14, 5, 4.2, 14, 1.3, ink)];
const shield = 'M12 3.3L20 6V11Q20 17.6 12 21Q4 17.6 4 11V6Z';
const alert = [path('M12 8V12'), dot(12, 15.2)];
const flask = 'M9.4 3.4V9L4.6 17.5Q3 20.5 6.6 20.5H17.4Q21 20.5 19.4 17.5L14.6 9V3.4';
const rim = path('M8 3.4H16');
const liquid = 'M7 13.5Q9 12 12 13.4Q15 14.8 17 13.5L19.4 17.5Q21 20.5 17.4 20.5H6.6Q3 20.5 4.6 17.5Z';
const ribbon = 'M5.8 20.5V6.5Q5.8 3.5 8.8 3.5H15.2Q18.2 3.5 18.2 6.5V20.5L12 16.6Z';
const down = path('M12 3.6V14M7.5 9.5L12 14L16.5 9.5');
const panel = (left: boolean, ink: Ink) => [frame, rect(left ? 3.4 : 14.5, 5.1, 6.1, 13.8, 1.9, ink),
  path(left ? 'M9.5 5V19' : 'M14.5 5V19')];
const pip = (ink: Ink) => [frame, rect(11.4, 10.9, 6.5, 5.4, 1.3, ink)];
const lines = path('M4 6.5H20M7 12H17M10 17.5H14');
const ellipsis = (radius: number) => [6.3, 12, 17.7].map(x => dot(x, 12, radius));
const smallEllipsis = ellipsis(1.45);

function polar(angle: number, radius: number): string {
  const a = (angle - 90) * Math.PI / 180;
  return [Math.cos(a), Math.sin(a)].map(k => +(12 + radius * k).toFixed(4)).join(' ');
}
const teeth = Array.from({ length: 8 }, (_, i) => {
  const p = (a: number, r: number) => polar(45 * i + a, r);
  return 'L' + p(-10, 8.4) + 'Q' + p(-9, 9) + ' ' + p(-5, 9)
    + 'L' + p(5, 9) + 'Q' + p(9, 9) + ' ' + p(10, 8.4) + 'L' + p(13, 7.1)
    + 'Q' + p(22.5, 6.95) + ' ' + p(32, 7.1);
});
const gear = 'M' + polar(-13, 7.1) + teeth.join('') + 'Z';
const iris = circle(12, 12, 8.6);
function aperture(count: number, ink?: Ink) {
  const blades: Shape[] = [];
  for (let i = 0; i < count; i++) {
    const a = i * 360 / count;
    const b = (i + 1) * 360 / count;
    const guide = 'M' + polar(a, 3.5) + 'Q' + polar(a + 13, 5.6) + ' ' + polar(a + 40, 8.6);
    if (ink && (i % 2 === 0 || count === 3)) {
      const arc = (start: number, end: number, r: number) => {
        const step = (end - start) / 3;
        return [0, 1, 2].map(j => 'Q' + polar(start + step * (j + .5), r / Math.cos(step * Math.PI / 360))
          + ' ' + polar(start + step * (j + 1), r)).join('');
      };
      blades.push(path(guide + arc(a + 40, b + 40, 8.6) + 'Q' + polar(b + 13, 5.6) + ' '
        + polar(b, 3.5) + arc(b, a, 3.5) + 'Z', ink));
    }
    blades.push(path(guide));
  }
  return [iris, circle(12, 12, 3.5), ...blades];
}
const outlines = {
  sliders: [path('M4 6H7.1M10.9 6H20M4 12H13.1M16.9 12H20M4 18H8.1M11.9 18H20'),
    circle(9, 6, 1.9), circle(15, 12, 1.9), circle(10, 18, 1.9)],
  camera: [path(camera), circle(12, 12.8, 3.4)],
  archive: [lid, path(box), path('M10 13H14')],
  refresh: [path('M20 9Q18 3.8 12 3.8Q7.5 3.8 5 7M20 4.5V9H15.5M4 15Q6 20.2 12 20.2Q16.5 20.2 19 17M4 19.5V15H8.5')],
  sun: [circle(12, 12, 4.1), path('M12 3V5M12 19V21M3 12H5M19 12H21M5.6 5.6L7 7M17 17L18.4 18.4M5.6 18.4L7 17M17 7L18.4 5.6')],
  moon: [path('M19.9 15.8Q17.4 21 11.1 20.2Q3.6 19 3.9 11.2Q4.5 5.2 10 3.7Q8.5 9 11.8 12.7Q15 16 19.9 15.8Z')],
  eye: [path('M3 12Q12 -1 21 12Q12 25 3 12Z'), circle(12, 12, 3)],
  'eye-off': [path('M4 4L20 20M6.6 7.9Q4.5 9.4 3 12Q8.4 20.2 15 17.8M10 5.8Q16 4 21 12L18.6 15M9 11Q8.6 15.4 13 15')],
  monitor: [rect(3, 4.3, 18, 12.3, 2.5), path('M12 16.6V20M8 20H16')],
  zap: [path('M13.7 3.1L5 13.2H11.2L10.3 20.9L19 10.8H12.8Z')],
  'volume-2': [path(speaker), sound, loud],
  'volume-1': [path(speaker), sound],
  'volume-x': [path(speaker), mute],
  aperture: aperture(6),
  keyboard: [frame, ...[7, 10.3, 13.7, 17].map(x => dot(x, 9.3, 1)), path('M8 14.8H16')],
  x: [path('M5.7 5.7L18.3 18.3M5.7 18.3L18.3 5.7')],
  'chevron-left': [path('M15 5.5L8.5 12L15 18.5')],
  'chevron-right': [path('M9 5.5L15.5 12L9 18.5')],
  'chevron-down': [path('M5.5 9L12 15.5L18.5 9')],
  home: [path(roof + walls)],
  layers: [path(deck), layer],
  power: [path('M12 3.2V11.5M7 6.3Q4.1 8.6 4.1 12.4Q4.1 15.7 6.4 18Q8.7 20.3 12 20.3Q15.3 20.3 17.6 18Q19.9 15.7 19.9 12.4Q19.9 8.6 17 6.3')],
  hand: [path('M8 13V6.5Q8 3.2 11 5V10M11 5Q11 1.5 14.2 4V10M14.2 5.7Q17.2 3.6 17.2 7V11M17.2 8.5Q20.2 6.6 20.2 10V14Q20.2 21 13.6 21Q10 21 7.8 18.5L3.9 13.6Q2.6 10 6 11.2Z')],
  'arrow-down-to-line': [down, path('M4 19H20')],
  'arrow-up-right': [path('M5.3 18.7L18.7 5.3M7 5.3H18.7V17')],
  filter: [lines],
  list: [dot(4.5, 6), dot(4.5, 12), dot(4.5, 18), path('M9 6H20M9 12H20M9 18H20')],
  'alert-triangle': [path('M10.4 5Q12 2.2 13.6 5L20.5 17.5Q21.8 20 19 20H5Q2.2 20 3.5 17.5Z'), path('M12 9V12.6'), dot(12, 16)],
  'wrap-text': [path('M4 6H20M4 11H17Q21 11 21 14.5Q21 18 17 18H11M13.8 15.2L11 18L13.8 20.8M4 18H6.5')],
  trash: [path('M4 6.2H20M9 3.3H15M6 6.2L7 18.5Q7.2 20.5 9 20.5H15Q16.8 20.5 17 18.5L18 6.2M12 10.2V16.5')],
  send: [path(plane + 'M10.1 13.8L16.8 7.1')],
  'clipboard-download': [...clip, path('M12 10V17M9 14L12 17L15 14')],
  'clipboard-upload': [...clip, path('M12 17V10M9 13L12 10L15 13')],
  play: [path(play)],
  pause: pause('line'),
  'rotate-ccw': [path('M4 9Q6 3.8 12 3.8Q20.3 3.8 20.3 12Q20.3 20.2 12 20.2Q6.3 20.2 4.4 15M4 4V9H9')],
  'git-compare': [circle(6, 6, 2.5), circle(18, 18, 2.5), path('M6 8.5V15Q6 18 9 18H11M18 15.5V9Q18 6 15 6H13')],
  'shield-check': [path(shield), path('M8.7 11.6L11.2 14L15.5 9.6')],
  'shield-alert': [path(shield), ...alert],
  clock: [ring, path('M12 6.7V12L15.7 14.3')],
  'check-circle': [ring, path('M8 12L11 15L16.5 9.5')],
  check: [path('M4.5 12.5L9.7 17.7L19.7 6.8')],
  columns: [frame, path('M12 5V19')],
  pip: pip(.35),
  crop: [path('M7 3.4V15Q7 17 9 17H20.6M3.4 7H15Q17 7 17 9V20.6')],
  'video-off': [path('M4 4L20 20M5.8 6H5Q3 6 3 8V16Q3 18 5 18H16M10.7 6H13Q15 6 15 8V10L21 7V17L17.7 15.3')],
  'panel-left': [frame, path('M9.5 5V19')],
  'panel-right': [frame, path('M14.5 5V19')],
  ellipsis: ellipsis(1.25),
  settings: [path(gear), circle(12, 12, 3.1)],
  smartphone: [phone, path('M10.5 17.5H13.5')],
  terminal: [frame, path('M7 9L10 12L7 15M13.4 15H17')],
  bug: [rect(7, 6.5, 10, 14, 5), path('M9 7L7 4M15 7L17 4M7 13H3.3M17 13H20.7M7 10L4 8M17 10L20 8M7 16L4 18M17 16L20 18M12 14V20')],
  'hard-drive': [rect(3.2, 12, 17.6, 7.6, 2.3), path('M3.5 13.4L6 5.8Q6.4 4.5 8 4.5H16Q17.6 4.5 18 5.8L20.5 13.4'), dot(16.5, 15.8)],
  flask: [rim, path(flask), path('M7 13.5Q9 12 12 13.4Q15 14.8 17 13.5')],
  search: [circle(10.4, 10.4, 6.8), path('M15.2 15.2L20.5 20.5')],
  bookmark: [path(ribbon)],
  download: [down, path('M4 15V17Q4 20 7 20H17Q20 20 20 17V15')],
  copy: [rect(8, 8, 12.5, 12.5, 2.5), path('M4 15V6.5Q4 4 6.5 4H15')],
  command: [path('M9 9V6Q9 3.5 6.3 3.5Q3.5 3.5 3.5 6.3Q3.5 9 6 9H18Q20.5 9 20.5 6.3Q20.5 3.5 17.7 3.5Q15 3.5 15 6V18Q15 20.5 17.7 20.5Q20.5 20.5 20.5 17.7Q20.5 15 18 15H6Q3.5 15 3.5 17.7Q3.5 20.5 6.3 20.5Q9 20.5 9 18Z')],
  minimize: [path('M3.5 9H9V3.5M15 3.5V9H20.5M3.5 15H9V20.5M15 20.5V15H20.5')],
  maximize: [path('M4 9V4H9M15 4H20V9M4 15V20H9M15 20H20V15')],
  wifi: [path('M3.3 8.4Q12 1.2 20.7 8.4M6.3 12Q12 7 17.7 12M9.1 15.6Q12 12.8 14.9 15.6'), dot(12, 18.8, 1.35)],
  usb: [path('M12 17V3.5M9.5 6L12 3.5L14.5 6M6 11V13L12 16M18 9V11L12 14'), circle(12, 19, 2), dot(6, 10, 1.65), rect(16.4, 6.6, 3.2, 3.2, .5, 'solid')],
  activity: [path('M3.2 12H7.2L10 4.6L14 19.4L16.8 12H20.8')],
  regex: [circle(6.4, 16.9, 2), path('M15 4.5V14.5M10.7 7L19.3 12M10.7 12L19.3 7')],
  'corner-down-left': [path('M9 9L3.8 14.2L9 19.4M20.2 4.6V10.2Q20.2 14.2 16.2 14.2H3.8')],
};
export type IconName = keyof typeof outlines;
export const iconNames = Object.freeze(Object.keys(outlines) as IconName[]);

// Cutouts are even-odd subpaths, so symbols also work on translucent selections.
const display = 'M9 3H15Q18 3 18 6V18Q18 21 15 21H9Q6 21 6 18V6Q6 3 9 3Z'
  + 'M9 5.4H15Q16 5.4 16 6.4V16.4Q16 17.4 15 17.4H9Q8 17.4 8 16.4V6.4Q8 5.4 9 5.4Z';
const consoleFrame = 'M6 5H18Q20.7 5 20.7 8V16Q20.7 19 18 19H6Q3.3 19 3.3 16V8Q3.3 5 6 5Z'
  + 'M6 9L7.3 7.7L11.6 12L7.3 16.3L6 15L9 12ZM12.6 14H18V16H12.6Z';
const hole = 'M12 8.8Q15.2 8.8 15.2 12Q15.2 15.2 12 15.2Q8.8 15.2 8.8 12Q8.8 8.8 12 8.8Z';
const lens = 'M12 9.1Q15.7 9.1 15.7 12.8Q15.7 16.5 12 16.5Q8.3 16.5 8.3 12.8Q8.3 9.1 12 9.1Z';
const stop = 'M10.9 7.5H13.1V12.8H10.9ZM10.9 14.3H13.1V16.5H10.9Z';
const funnel = 'M5.2 6.5H18.8Q20 6.5 20 7.7V8.3Q20 8.8 19.5 9.2L14 13.4V16.5Q14 17.5 13 17.5'
  + 'H11Q10 17.5 10 16.5V13.4L4.5 9.2Q4 8.8 4 8.3V7.7Q4 6.5 5.2 6.5Z';
const funnelSlot = 'M7 8.2H17L15 10H9Z';
const active: Partial<Record<IconName, (ink: 'solid' | 'tone') => Shape[]>> = {
  smartphone: ink => [path(display, ink), phone],
  terminal: ink => ink === 'solid' ? [path(consoleFrame, ink), frame] : [path(consoleFrame, ink), ...outlines.terminal],
  archive: ink => [path(box + 'ZM9.5 12H14.5V14H9.5Z', ink), path(box), lid,
    rect(3.3, 4.5, 17.4, 4.5, 1.4, 'solid'), ...(ink === 'tone' ? [path('M10 13H14')] : [])],
  flask: ink => [path(liquid, ink), ...outlines.flask],
  settings: ink => [path(gear + hole, ink), ...outlines.settings],
  'panel-left': ink => panel(true, ink),
  'panel-right': ink => panel(false, ink),
  camera: ink => ink === 'solid' ? [path(camera + lens, ink), path(camera), dot(12, 12.8, 1.6)]
    : [circle(12, 12.8, 3.4, ink), ...outlines.camera],
  'volume-2': ink => [path(speaker, ink), ...outlines['volume-2']],
  'volume-x': ink => [path(speaker, ink), ...outlines['volume-x']],
  pip,
  filter: ink => [path(ink === 'solid' ? funnel + funnelSlot : funnel, ink), path(funnel)],
  bookmark: ink => [path(ribbon, ink), path(ribbon)],
  play: ink => [path(play, ink), path(play)],
  pause: ink => [...pause(ink), ...pause('line')],
  'shield-alert': ink => [path(shield + stop, ink), path(shield), ...(ink === 'tone' ? alert : [])],
  home: ink => [path(roof + 'L18.2 8.9V20H14V13H10V20H5.8V8.9Z', ink), ...outlines.home],
  send: ink => [path(plane + 'M9.4 13L16.2 6.8L17.1 7.7L11 14.4Z', ink), path(plane)],
};

export function createIcon(name: IconName, size = 14, options: IconOptions = {}): SVGSVGElement {
  const optical = options.opticalSize ?? (size <= 14 ? 'small' : size >= 24 ? 'large' : 'regular');
  const ink = options.variant === 'filled' ? 'solid' : options.variant === 'duotone' ? 'tone' : undefined;
  const opacity = options.secondaryOpacity ?? .26;
  const tone = Number.isFinite(opacity) ? Math.min(1, Math.max(0, opacity)) : .26;
  const shapes = name === 'aperture' ? aperture(optical === 'small' ? 3 : 6, ink)
    : name === 'ellipsis' && size <= 15 ? smallEllipsis
    : (ink && active[name]?.(ink)) ?? outlines[name];
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('fill-rule', 'evenodd');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', optical === 'small' ? '1.8' : optical === 'large' ? '1.5' : '1.6');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('ui-icon');
  svg.setAttribute('data-icon', name);
  svg.setAttribute('data-variant', options.variant ?? 'outline');
  for (const shape of shapes) {
    const el = document.createElementNS(SVG_NS, shape.tag);
    for (const [k, v] of Object.entries(shape.attrs)) el.setAttribute(k, String(v));
    if (shape.ink !== 'line') {
      el.setAttribute('stroke', 'none');
      el.setAttribute('fill', 'currentColor');
      if (shape.ink !== 'solid') el.setAttribute('fill-opacity', String(shape.ink === 'tone' ? tone : shape.ink));
    }
    svg.appendChild(el);
  }
  return svg;
}

export function updateIcon(parent: Element, name: IconName, size: number, variant: IconVariant): void {
  const old = parent.querySelector('svg.ui-icon');
  if (old?.getAttribute('data-variant') === variant && old.getAttribute('data-icon') === name) return;
  const icon = createIcon(name, size, { variant });
  if (old) old.replaceWith(icon);
  else parent.prepend(icon);
}

export function setButtonIconLabel(
  button: HTMLButtonElement,
  iconName: IconName,
  label: string,
  opts?: { size?: number; labelClass?: string; variant?: IconVariant },
): void {
  const icon = createIcon(iconName, opts?.size ?? 14, opts);
  if (opts?.labelClass) {
    const span = document.createElement('span');
    span.className = opts.labelClass;
    span.textContent = label;
    button.replaceChildren(icon, span);
    return;
  }
  button.replaceChildren(icon, document.createTextNode(label));
}
