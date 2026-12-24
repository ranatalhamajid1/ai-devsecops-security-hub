import { useEffect, useMemo, useRef, useState } from "react";
import { animate, motion, useMotionTemplate, useMotionValue, useReducedMotion, useTransform } from "framer-motion";
import type { Lane } from "../../server/scan/types.ts";
import { colourOf, drawCorners, drawShell, drawThreat, drawXray, HIGH, WIDE, type Bag } from "./bag.ts";

function Picture({ draw }: { draw: (c: CanvasRenderingContext2D) => void }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    let gone = false;
    document.fonts.load('700 21px "Overpass Variable"').finally(() => {
      const c = canvas.current?.getContext("2d");
      if (gone || !c) return;
      c.setTransform(2, 0, 0, 2, 0, 0);
      c.clearRect(0, 0, WIDE, HIGH);
      draw(c);
    });
    return () => void (gone = true);
  }, [draw]);
  return <canvas ref={canvas} width={WIDE * 2} height={HIGH * 2} aria-hidden="true" />;
}

/** One forbidden object on its own. */
export function Threat({ lane }: { lane: Lane }) {
  const draw = useMemo(
    () => (c: CanvasRenderingContext2D) => {
      drawThreat(c, lane, WIDE / 2, HIGH / 2, 165);
      drawCorners(c, { x: WIDE / 2, y: HIGH / 2, size: 206 } as never);
    },
    [lane],
  );
  return <Picture draw={draw} />;
}

type Props = {
  name: string;
  /** Empty while the scan is still running. */
  bag: Bag | null;
  /** Play the moment the bag goes through the machine. */
  arrive?: boolean;
  chosen?: string | null;
  dim?: (key: string) => boolean;
  labelOf?: (key: string) => string;
  onChoose?: (key: string) => void;
};

export function Screen({ name, bag, arrive = false, chosen, dim, labelOf, onChoose }: Props) {
  const still = useReducedMotion();
  const play = arrive && !still;
  const seen = useMotionValue(play ? 0 : 100);
  const [open, setOpen] = useState(!play);
  const shut = useMotionTemplate`inset(0 0 0 ${seen}%)`;
  const beam = useTransform(seen, (value) => `${value}%`);
  const beamShows = useTransform(seen, [0, 1, 99, 100], [0, 1, 1, 0]);
  const shell = useMemo(() => (c: CanvasRenderingContext2D) => drawShell(c, colourOf(name), name), [name]);
  const xray = useMemo(() => (c: CanvasRenderingContext2D) => bag && drawXray(c, bag), [bag]);

  useEffect(() => {
    if (!bag || !play) return;
    const passing = animate(seen, 100, { duration: 1.5, ease: [0.45, 0, 0.3, 1], delay: 0.25, onComplete: () => setOpen(true) });
    return () => passing.stop();
  }, [bag, play, seen]);

  return (
    <div className="screen">
      <div className={bag ? "screen-glass" : "screen-glass is-riding"}>
        {bag && <Picture draw={xray} />}
        {(!bag || !open) && (
          <motion.div className="screen-shell" style={{ clipPath: bag ? shut : undefined }}>
            <Picture draw={shell} />
          </motion.div>
        )}
        {bag && !open && <motion.i className="beam" style={{ left: beam, opacity: beamShows }} />}
        {open &&
          bag?.threats.map(({ key, x, y, size, ids }, i) => (
            <motion.button
              key={key}
              type="button"
              className="corners"
              aria-pressed={chosen === key}
              aria-label={labelOf?.(key)}
              onClick={() => onChoose?.(key)}
              style={{ left: `${((x - size) / WIDE) * 100}%`, top: `${((y - size) / HIGH) * 100}%`, width: `${((size * 2) / WIDE) * 100}%` }}
              initial={play ? { opacity: 0, scale: 1.7 } : false}
              animate={{ opacity: dim?.(key) ? 0.22 : 1, scale: chosen === key ? 1.12 : 1 }}
              transition={{ type: "spring", stiffness: 420, damping: 26, delay: play && chosen === undefined ? 0.09 * i : 0 }}
            >
              {!dim?.(key) && <span aria-hidden="true">{ids.length}</span>}
            </motion.button>
          ))}
      </div>
    </div>
  );
}
