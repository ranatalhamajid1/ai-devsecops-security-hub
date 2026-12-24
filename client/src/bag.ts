import type { Lane } from "../../server/scan/types.ts";

/** A bag is drawn in a box of this size, whatever size it ends up on screen. */
export const WIDE = 640;
export const HIGH = 460;
const INSIDE = { left: 52, top: 92, right: 588, bottom: 406 };

export type Kind = "code" | "style" | "lock" | "settings" | "picture" | "words" | "test" | "other";
export type Threat = { key: string; file: string; lane: Lane; ids: string[]; x: number; y: number; size: number };
type Item = { kind: Kind; x: number; y: number; size: number; turn: number };
export type Bag = { items: Item[]; threats: Threat[]; kinds: Map<Kind, number> };

export function kindOf(path: string): Kind {
  if (/(^|\/)(tests?|__tests__|specs?|e2e)\/|\.(test|spec)\.\w+$/i.test(path)) return "test";
  if (/(-lock\.(json|yaml)|\.lock|go\.sum|(^|\/)(package\.json|requirements[\w.-]*\.txt|go\.mod))$/i.test(path)) return "lock";
  if (/\.([cm]?[jt]sx?|py|php|rb|go|rs|java|kt|cs|c|h|cpp|swift|dart|vue|svelte|sql|prisma|sh)$/i.test(path)) return "code";
  if (/\.(css|scss|sass|less|html?|hbs|ejs|pug)$/i.test(path)) return "style";
  if (/\.(png|jpe?g|gif|webp|avif|svg|ico|mp4|webm|mp3|woff2?|ttf|otf|pdf)$/i.test(path)) return "picture";
  if (/\.(md|mdx|txt|rst)$|(^|\/)(LICENSE|README)/i.test(path)) return "words";
  if (/\.(ya?ml|json|toml|ini|conf|env[\w.]*|xml)$|(^|\/)(\.[\w.-]+|Dockerfile[\w.-]*|Makefile)$/i.test(path)) return "settings";
  return "other";
}

function dice(seed: string) {
  let state = 2166136261;
  for (const letter of seed) state = Math.imul(state ^ letter.charCodeAt(0), 16777619);
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

type Found = { id: string; lane: Lane; file: string };

/** Packs a repo's files into the bag. The same repo is always packed the same way. */
export function pack(files: [string, number][], findings: Found[], seed: string): Bag {
  const roll = dice(seed);
  const spot = (margin: number): [number, number] => [INSIDE.left + margin + roll() * (INSIDE.right - INSIDE.left - margin * 2), INSIDE.top + margin + roll() * (INSIDE.bottom - INSIDE.top - margin * 2)];
  const placed: { x: number; y: number; size: number }[] = [];
  const place = (size: number, margin: number, tries: number, among = placed) => {
    let best: [number, number] = spot(margin);
    let most = -Infinity;
    for (let i = 0; i < tries; i++) {
      const [x, y] = spot(margin);
      const room = among.reduce((least, other) => Math.min(least, Math.hypot(x - other.x, y - other.y) - other.size - size), 1000);
      if (room > most) [best, most] = [[x, y], room];
    }
    return best;
  };

  const groups = new Map<string, Found[]>();
  for (const finding of findings) {
    const key = `${finding.lane}:${finding.file}`;
    groups.set(key, [...(groups.get(key) ?? []), finding]);
  }
  const shown = [...groups].slice(0, 12);
  const size = shown.length > 8 ? 34 : shown.length > 5 ? 42 : 52;
  const threats = shown.map(([key, group]): Threat => {
    const [x, y] = place(size, size + 6, 120);
    placed.push({ x, y, size });
    return { key, file: group[0].file, lane: group[0].lane, ids: group.map(({ id }) => id), x, y, size };
  });

  const kinds = new Map<Kind, number>();
  for (const [path] of files) kinds.set(kindOf(path), (kinds.get(kindOf(path)) ?? 0) + 1);
  const packed = files.slice(0, 130);
  const weights = packed.map(([, bytes]) => (bytes + 60) ** 0.34);
  const room = (INSIDE.right - INSIDE.left) * (INSIDE.bottom - INSIDE.top) * 1.15;
  const scale = Math.sqrt(room / weights.reduce((sum, weight) => sum + weight ** 2 * 2.6, 1));
  const items = packed.map(([path], i): Item => {
    const size = Math.max(9, Math.min(78, weights[i] * scale));
    const [x, y] = place(size * 0.72, size * 0.86, 22, placed.slice(-90));
    placed.push({ x, y, size: size * 0.72 });
    const kind = kindOf(path);
    return { kind, x, y, size, turn: (Math.round(roll() * 3) * Math.PI) / 2 + (roll() - 0.5) * 0.7 };
  });
  return { items, threats, kinds };
}

// What a baggage X-ray shows: orange for paper and cloth, green for mixtures, blue for metal, near black where it's dense.
const orange = (a: number) => `rgba(236, 140, 28, ${a})`;
const green = (a: number) => `rgba(92, 164, 66, ${a})`;
const blue = (a: number) => `rgba(28, 98, 178, ${a})`;
const dense = (a: number) => `rgba(12, 26, 66, ${a})`;

type Pen = CanvasRenderingContext2D;
function box(c: Pen, x: number, y: number, w: number, h: number, r: number, fill?: string, stroke?: string, width = 0.05) {
  c.beginPath();
  c.roundRect(x, y, w, h, r);
  if (fill) (c.fillStyle = fill), c.fill();
  if (stroke) (c.strokeStyle = stroke), (c.lineWidth = width), c.stroke();
}
function ring(c: Pen, x: number, y: number, r: number, stroke: string, width: number, squash = 1) {
  c.beginPath();
  c.ellipse(x, y, r, r * squash, 0, 0, 7);
  c.strokeStyle = stroke;
  c.lineWidth = width;
  c.stroke();
}
function line(c: Pen, points: number[], stroke: string, width: number) {
  c.beginPath();
  for (let i = 0; i < points.length; i += 2) i ? c.lineTo(points[i], points[i + 1]) : c.moveTo(points[i], points[i + 1]);
  c.strokeStyle = stroke;
  c.lineWidth = width;
  c.stroke();
}
function shape(c: Pen, path: string, fill: string, stroke?: string, width = 0.05) {
  const outline = new Path2D(path);
  c.fillStyle = fill;
  c.fill(outline);
  if (stroke) (c.strokeStyle = stroke), (c.lineWidth = width), c.stroke(outline);
}

const OBJECTS: Record<Kind, (c: Pen) => void> = {
  // A book, with its pages.
  code(c) {
    box(c, -0.74, -1, 1.48, 2, 0.07, orange(0.3), orange(0.75), 0.05);
    box(c, -0.74, -1, 0.2, 2, 0.05, orange(0.42));
    for (let y = -0.72; y < 0.8; y += 0.24) line(c, [-0.36, y, y % 0.48 > 0.1 ? 0.5 : 0.3, y], orange(0.38), 0.07);
  },
  // A bottle.
  style(c) {
    shape(c, "M-.18-1h.36v.34q.32.1.32.44v1.02q0 .2-.2.2h-.6q-.2 0-.2-.2v-1.02q0-.34.32-.44z", green(0.24), green(0.85));
    shape(c, "M-.48.05h.96v.74q0 .18-.18.18h-.6q-.18 0-.18-.18z", green(0.34));
    box(c, -0.23, -1.06, 0.46, 0.22, 0.04, blue(0.5));
  },
  // A coil of cable, because these files tie everything else in.
  lock(c) {
    for (let r = 0.44; r < 0.96; r += 0.12) ring(c, 0, 0, r, blue(0.6), 0.055, 0.8);
    box(c, -0.12, -0.86, 0.24, 1.72, 0.05, dense(0.2));
    line(c, [0.62, 0.52, 0.98, 0.86], blue(0.7), 0.07);
    box(c, 0.86, 0.72, 0.28, 0.28, 0.05, dense(0.55));
  },
  // A phone.
  settings(c) {
    box(c, -0.54, -1, 1.08, 2, 0.16, blue(0.18), blue(0.8), 0.06);
    box(c, -0.38, -0.12, 0.76, 0.86, 0.05, dense(0.36));
    box(c, -0.38, -0.74, 0.34, 0.4, 0.03, blue(0.5));
    ring(c, 0.22, -0.6, 0.13, dense(0.6), 0.06);
  },
  // A camera.
  picture(c) {
    box(c, -1, -0.62, 2, 1.32, 0.14, green(0.26), green(0.75), 0.05);
    box(c, -0.42, -0.84, 0.72, 0.24, 0.05, green(0.4));
    for (const r of [0.48, 0.34, 0.18]) ring(c, 0.1, 0.04, r, blue(0.65), 0.08);
    box(c, -0.9, -0.44, 0.3, 0.8, 0.04, dense(0.32));
  },
  // A pen.
  words(c) {
    box(c, -0.1, -1, 0.2, 1.66, 0.08, orange(0.42), blue(0.6), 0.04);
    shape(c, "M-.1.66h.2l-.1.34z", dense(0.55));
    line(c, [0.15, -0.94, 0.15, -0.3], blue(0.8), 0.05);
  },
  // An umbrella, for the day it rains.
  test(c) {
    shape(c, "M0-1.02 .26.3Q0 .44-.26.3z", orange(0.32), orange(0.6), 0.03);
    for (const x of [-0.22, -0.08, 0.08, 0.22]) line(c, [0, -1, x, 0.32], blue(0.65), 0.03);
    line(c, [0, -1.1, 0, 0.82], dense(0.6), 0.06);
    ring(c, 0.13, 0.82, 0.13, dense(0.55), 0.06);
  },
  // Something folded.
  other(c) {
    shape(c, "M-.9-.5Q-.4-.76 0-.6T.9-.54Q1 0 .86.6.3.78-.1.62T-.88.6Q-1 0-.9-.5z", orange(0.2), orange(0.4), 0.03);
    line(c, [-0.8, -0.1, -0.2, 0.02, 0.4, -0.12, 0.84, -0.02], orange(0.36), 0.05);
  },
};

const THREATS: Record<Lane, (c: Pen) => void> = {
  // Keys on a ring.
  secret(c) {
    ring(c, 0, -0.62, 0.3, dense(0.9), 0.09);
    for (const turn of [0.5, -0.42]) {
      c.save();
      c.translate(0, -0.36);
      c.rotate(turn);
      ring(c, 0, 0.24, 0.22, dense(0.9), 0.15);
      box(c, -0.07, 0.42, 0.14, 0.86, 0.03, dense(0.9));
      box(c, 0.05, 0.9, 0.2, 0.1, 0.01, dense(0.9));
      box(c, 0.05, 1.1, 0.15, 0.1, 0.01, dense(0.9));
      c.restore();
    }
  },
  // A parcel with something wired up in it.
  package(c) {
    box(c, -0.88, -0.7, 1.76, 1.4, 0.05, orange(0.34), dense(0.6), 0.06);
    for (const x of [-0.6, -0.26, 0.08]) box(c, x, -0.44, 0.28, 0.9, 0.09, dense(0.72), dense(0.9), 0.05);
    ring(c, 0.6, -0.12, 0.19, dense(0.9), 0.09);
    line(c, [-0.46, -0.44, -0.46, -0.58, 0.6, -0.58, 0.6, -0.3], blue(0.9), 0.06);
    line(c, [0.22, 0.46, 0.22, 0.58, 0.6, 0.58, 0.6, 0.08], blue(0.9), 0.06);
  },
  // Scissors.
  code(c) {
    for (const side of [1, -1]) {
      ring(c, 0.4 * side, 0.66, 0.24, dense(0.85), 0.12);
      line(c, [0.3 * side, 0.46, 0, 0], dense(0.9), 0.15);
      shape(c, `M${0.1 * side} 0L${-0.42 * side}-1 ${-0.1 * side}-.1z`, dense(0.86), dense(0.9), 0.05);
    }
    ring(c, 0, 0, 0.07, "#fff", 0.05);
  },
  // A spanner.
  pipeline(c) {
    c.rotate(0.7);
    shape(c, "M-.13-.5Q-.42-.62-.4-.94L-.16-.72H.16L.4-.94Q.42-.62.13-.5V.5Q.42.62.4.94L.16.72H-.16L-.4.94Q-.42.62-.13.5z", dense(0.88), dense(0.9), 0.05);
  },
};

function at(c: Pen, x: number, y: number, size: number, turn: number, draw: (c: Pen) => void) {
  c.save();
  c.translate(x, y);
  c.rotate(turn);
  c.scale(size, size);
  c.lineCap = c.lineJoin = "round";
  draw(c);
  c.restore();
}

export const drawKind = (c: Pen, kind: Kind, x: number, y: number, size: number) => at(c, x, y, size, 0, OBJECTS[kind]);
export const drawThreat = (c: Pen, lane: Lane, x: number, y: number, size: number) => at(c, x, y, size, 0, THREATS[lane]);

/** The bag as the machine sees it. */
export function drawXray(c: Pen, { items, threats }: Bag) {
  c.save();
  c.globalCompositeOperation = "multiply";
  box(c, 24, 64, 592, 370, 46, orange(0.13), blue(0.5), 5);
  box(c, 34, 74, 572, 350, 38, undefined, blue(0.28), 3);
  for (const y of [170, 328]) line(c, [30, y, 610, y], blue(0.22), 7);
  for (const x of [236, 262, 378, 404]) line(c, [x, 66, x, 432], blue(0.16), 5);
  shape(c, "M250 64V34q0-16 16-16h108q16 0 16 16v30h-20V38H270v26z", dense(0.42), dense(0.6), 2);
  for (const x of [96, 544]) ring(c, x, 440, 10, dense(0.66), 9);
  for (const { kind, x, y, size, turn } of items) at(c, x, y, size, turn, OBJECTS[kind]);
  for (const { lane, x, y, size } of threats) at(c, x, y, size * 0.74, 0, THREATS[lane]);
  c.restore();
}

/** The same bag from outside. */
export function drawShell(c: Pen, colour: string, name: string, font = "Overpass Variable") {
  shape(c, "M250 70V34q0-16 16-16h108q16 0 16 16v36h-20V38H270v32z", "#2a3035");
  for (const x of [96, 544]) (c.fillStyle = "#14181b"), c.beginPath(), c.arc(x, 440, 16, 0, 7), c.fill();
  box(c, 24, 64, 592, 370, 46, colour);
  for (let x = 92; x < 580; x += 57) box(c, x, 64, 9, 370, 0, "rgba(0, 0, 0, .13)");
  box(c, 24, 240, 592, 12, 0, "rgba(0, 0, 0, .3)");
  for (const x of [150, 462]) box(c, x, 224, 28, 44, 6, "#d9dee1"), box(c, x + 6, 246, 16, 6, 3, "#7f8a91");
  // The paper tag, looped round the handle.
  c.save();
  c.translate(392, 52);
  c.rotate(0.1);
  line(c, [-20, -18, 16, 20], "#f7f8f6", 7);
  c.font = `700 21px "${font}", sans-serif`;
  let label = name;
  while (c.measureText(label).width > 164) label = `${label.replace("…", "").slice(0, -1)}…`;
  const width = Math.max(130, c.measureText(label).width + 66);
  box(c, 6, 10, width, 48, 7, "#f7f8f6");
  c.fillStyle = "#14181b";
  c.fillText(label, 50, 42);
  for (const [i, bar] of [3, 1.5, 4, 1.5, 2.5].entries()) c.fillRect(16 + i * 5.6, 19, bar, 30);
  c.restore();
}

/** The red corners an operator's screen puts round something that shouldn't be there. */
export function drawCorners(c: Pen, { x, y, size }: Threat) {
  const [left, top, right, bottom, arm] = [x - size, y - size, x + size, y + size, size * 0.42];
  for (const [cx, cy, dx, dy] of [[left, top, 1, 1], [right, top, -1, 1], [right, bottom, -1, -1], [left, bottom, 1, -1]]) line(c, [cx + arm * dx, cy, cx, cy, cx, cy + arm * dy], "#d8162b", 5.5);
}

const SHELLS = ["#0f6e74", "#8e2440", "#33518f", "#6a5a4c", "#3f4a52", "#a4431f"];
export const colourOf = (name: string) => SHELLS[Math.floor(dice(name)() * SHELLS.length)];
