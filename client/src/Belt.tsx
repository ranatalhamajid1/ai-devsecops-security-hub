import { useEffect, useRef } from "react";
import { useReducedMotion } from "framer-motion";
import { drawCorners, drawShell, drawXray, HIGH, pack, WIDE } from "./bag.ts";
import bags from "./bags.json";

const SPEED = 62; // pixels a second
const GAP = 1.34; // bag widths from one bag to the next

/** Bags ride past, and the screen shows what is inside whichever one is behind it. */
export function Belt() {
  const canvas = useRef<HTMLCanvasElement>(null);
  const still = useReducedMotion();

  useEffect(() => {
    const element = canvas.current!;
    const c = element.getContext("2d")!;
    const sharp = Math.min(devicePixelRatio, 2);
    let [width, height, scale] = [0, 0, 0];
    let views: { shell: HTMLCanvasElement; xray: HTMLCanvasElement }[] = [];
    let ridden = 0;
    let at: number | null = null;
    let target: number | null = null;
    let speed = 0;
    let frame = 0;
    let before = 0;
    let seen = true;

    const picture = (draw: (c: CanvasRenderingContext2D) => void) => {
      const view = document.createElement("canvas");
      view.width = WIDE * scale * sharp;
      view.height = HIGH * scale * sharp;
      const pen = view.getContext("2d")!;
      pen.scale(scale * sharp, scale * sharp);
      draw(pen);
      return view;
    };

    function measure() {
      const bounds = element.getBoundingClientRect();
      if (!bounds.width || (bounds.width === width && bounds.height === height)) return;
      [width, height] = [bounds.width, bounds.height];
      element.width = width * sharp;
      element.height = height * sharp;
      scale = (height * 0.69) / HIGH;
      views = bags.map(({ name, colour, files, findings }) => {
        const bag = pack(files as [string, number][], findings as Parameters<typeof pack>[1], name);
        return {
          shell: picture((pen) => drawShell(pen, colour, name)),
          xray: picture((pen) => {
            pen.fillStyle = "#fff";
            pen.fillRect(0, 0, WIDE, HIGH);
            drawXray(pen, bag);
            bag.threats.forEach((threat) => drawCorners(pen, threat));
          }),
        };
      });
      paint();
    }

    function ride(which: "shell" | "xray") {
      const [w, h] = [WIDE * scale, HIGH * scale];
      const step = w * GAP;
      const top = height * 0.8 - h + 6;
      const first = width / 2 - w / 2;
      // Whole sets of bags, so two of the same never follow each other.
      const bagsOut = Math.ceil(((width + w) / step + 1) / views.length) * views.length;
      const loop = bagsOut * step;
      for (let i = 0; i < bagsOut; i++) {
        const x = ((((first - i * step + ridden + w) % loop) + loop) % loop) - w;
        if (x < width) c.drawImage(views[i % views.length][which], x, top, w, h);
      }
    }

    function paint() {
      if (!views.length) return;
      c.setTransform(sharp, 0, 0, sharp, 0, 0);
      c.clearRect(0, 0, width, height);
      const belt = height * 0.8;
      c.fillStyle = "#23292d";
      c.fillRect(0, belt, width, height * 0.085);
      c.fillStyle = "#3a4349";
      const slat = 46;
      for (let x = (ridden % slat) - slat; x < width; x += slat) c.fillRect(x, belt, 3, height * 0.085);
      c.fillStyle = "#c3cbcf";
      c.fillRect(0, belt + height * 0.085, width, height * 0.05);
      c.fillStyle = "#8e999f";
      c.fillRect(0, belt + height * 0.135, width, height * 0.065);
      ride("shell");

      const wide = Math.min(width * 0.86, WIDE * scale * 1.12);
      const high = height * 0.82;
      const left = Math.max(10, Math.min(width - wide - 10, (at ?? width / 2) - wide / 2));
      const top = height * 0.045;
      c.fillStyle = "#14181b";
      c.beginPath();
      c.roundRect(left - 14, top - 14, wide + 28, high + 28, 20);
      c.fill();
      c.save();
      c.beginPath();
      c.roundRect(left, top, wide, high, 8);
      c.clip();
      c.fillStyle = "#fff";
      c.fillRect(left, top, wide, high);
      ride("xray");
      c.fillStyle = "rgba(28, 98, 178, .3)";
      c.fillRect(left, belt, wide, 4);
      for (let x = (ridden % slat) - slat; x < width; x += slat) c.fillRect(x, belt + 4, 3, height * 0.05);
      c.restore();
    }

    function tick(now: number) {
      const seconds = Math.min(0.05, (now - before) / 1000);
      before = now;
      ridden += SPEED * seconds;
      const to = target ?? width / 2;
      at ??= to;
      speed += ((to - at) * 90 - speed * 17) * seconds;
      at += speed * seconds;
      paint();
      frame = requestAnimationFrame(tick);
    }
    const run = () => {
      cancelAnimationFrame(frame);
      if (!still && seen && !document.hidden) (before = performance.now()), (frame = requestAnimationFrame(tick));
    };

    const point = (event: PointerEvent) => {
      target = event.clientX - element.getBoundingClientRect().left;
      if (still) (at = target), paint();
    };
    const leave = () => (target = null);
    const sized = new ResizeObserver(measure);
    const watched = new IntersectionObserver(([entry]) => ((seen = entry.isIntersecting), run()));
    let gone = false;
    document.fonts.load('700 21px "Overpass Variable"').finally(() => {
      if (gone) return;
      sized.observe(element);
      watched.observe(element);
    });
    element.addEventListener("pointermove", point);
    element.addEventListener("pointerdown", point);
    element.addEventListener("pointerleave", leave);
    document.addEventListener("visibilitychange", run);
    return () => {
      gone = true;
      cancelAnimationFrame(frame);
      sized.disconnect();
      watched.disconnect();
      document.removeEventListener("visibilitychange", run);
      element.removeEventListener("pointermove", point);
      element.removeEventListener("pointerdown", point);
      element.removeEventListener("pointerleave", leave);
    };
  }, [still]);

  return <canvas ref={canvas} className="belt" role="img" aria-label="Suitcases on an airport belt. A screen in front of them shows what is inside: files drawn as books, bottles and cables, with red corners round the things that shouldn't be there." />;
}
