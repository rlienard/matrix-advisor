// Moving parts of Matrix Advisor and what travels between them. Used by the tour (animated, one
// chapter at a time) and by the setup steps (state of each connection).
import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useI18n } from "../i18n";

export type Part = "switches" | "collector" | "ise" | "advisor" | "llm" | "you";
export type Edge = "export" | "ingest" | "context" | "ask" | "review" | "write" | "enforce";
export type PartState = "on" | "off";

interface Layout {
  box: [number, number];
  node: [number, number];
  at: Record<Part, [number, number]>;
  path: Record<Edge, string>;
}

const WIDE: Layout = {
  box: [960, 400],
  node: [168, 84],
  at: { switches: [16, 158], collector: [264, 300], ise: [264, 16], advisor: [512, 158], llm: [776, 16], you: [776, 300] },
  path: {
    export: "M184,218 C228,218 220,342 264,342",
    ingest: "M432,342 C478,342 466,222 512,222",
    context: "M432,76 C478,76 466,184 512,184",
    write: "M596,158 C596,80 530,44 432,44",
    enforce: "M264,58 C160,58 100,86 100,158",
    ask: "M680,184 C728,184 728,58 776,58",
    review: "M680,220 C728,220 728,342 776,342",
  },
};
/** Same map, flattened: above a form, which must stay in sight. */
const FLAT: Layout = {
  box: [960, 240],
  node: [168, 58],
  at: { switches: [16, 90], collector: [264, 178], ise: [264, 4], advisor: [512, 90], llm: [776, 4], you: [776, 178] },
  path: {
    export: "M184,128 C224,128 224,207 264,207",
    ingest: "M432,207 C472,207 472,128 512,128",
    context: "M432,42 C472,42 472,110 512,110",
    write: "M596,90 C596,50 530,22 432,22",
    enforce: "M264,33 C160,33 100,45 100,90",
    ask: "M680,110 C728,110 728,33 776,33",
    review: "M680,128 C728,128 728,207 776,207",
  },
};
const TALL: Layout = {
  box: [360, 426],
  node: [150, 80],
  at: { switches: [8, 8], ise: [202, 8], collector: [8, 172], advisor: [202, 172], llm: [8, 338], you: [202, 338] },
  path: {
    export: "M83,88 V172",
    ingest: "M158,212 H202",
    context: "M252,88 V172",
    write: "M306,172 V88",
    enforce: "M202,48 H158",
    ask: "M240,252 C240,300 83,290 83,338",
    review: "M296,252 V338",
  },
};
const EDGES = Object.keys(WIDE.path) as Edge[];
const PARTS = Object.keys(WIDE.at) as Part[];
const BOTH_WAYS: Edge[] = ["ask", "review"];

const ICON: Record<Part, string> = {
  switches: "M3 6h18v5H3zM3 13h18v5H3zM6.5 8.5h.01M10 8.5h8M6.5 15.5h.01M10 15.5h8",
  collector: "M4 5h16l-6 7.5V19l-4-2v-4.5z",
  ise: "M12 3l7.5 3v5.5c0 4.5-3 8-7.5 9.5-4.5-1.5-7.5-5-7.5-9.5V6zM9 12l2.2 2.2L15.5 10",
  advisor: "M4 4h6.5v6.5H4zM13.5 4H20v6.5h-6.5zM4 13.5h6.5V20H4zM14 16.8l2 2 4-4.3",
  llm: "M12 3l2 5.5 5.5 2-5.5 2-2 5.5-2-5.5-5.5-2 5.5-2zM19 16.5v4M17 18.5h4",
  you: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4.5 20.5c.8-4 3.8-6 7.5-6s6.7 2 7.5 6",
};

export function useMedia(query: string): boolean {
  const [match, setMatch] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const q = window.matchMedia(query);
    const update = () => setMatch(q.matches);
    update();
    q.addEventListener("change", update);
    return () => q.removeEventListener("change", update);
  }, [query]);
  return match;
}

interface Props {
  parts: Part[];               // lit; the others are dimmed
  edges?: Edge[];              // data travels along these
  state: Partial<Record<Part, PartState>>;
  flat?: boolean;              // above a form; not shown on a phone
  loop?: boolean;              // keep moving (the tour, which has a pause button); otherwise stop after a few seconds
  paused?: boolean;
  onSelect?: (p: Part) => void;
}

export default function SystemDiagram({ parts, edges = [], state, flat = false, loop = false, paused = false, onSelect }: Props) {
  const d = useI18n().m.setup.diagram;
  const narrow = useMedia("(max-width: 720px)");
  const still = useMedia("(prefers-reduced-motion: reduce)");
  const L = narrow ? TALL : flat ? FLAT : WIDE;
  const [w, h] = L.node;
  const svg = useRef<SVGSVGElement>(null);

  useEffect(() => {
    if (paused) svg.current?.pauseAnimations();
    else svg.current?.unpauseAnimations();
  }, [paused, L]);

  if (flat && narrow) return null;
  const [iconY, nameY, subUp] = flat ? [6, 23, 12] : [13, 30, 18];
  return (
    <svg ref={svg} className={`diagram ${paused ? "paused" : ""}`} viewBox={`0 0 ${L.box[0]} ${L.box[1]}`}
      style={{ maxWidth: L.box[0] }} role="group" aria-label={d.aria}>
      {EDGES.map((e) => {
        const on = edges.includes(e);
        return (
          <g key={e} className={`edge ${on ? "on" : ""} ${e}`}>
            <path d={L.path[e]} />
            {on && !still && [0, 1, 2].map((i) => {
              const back = BOTH_WAYS.includes(e) && i === 1;
              return (
                <circle key={i} r="4.5" className={back ? "back" : ""} opacity="0">
                  <animateMotion dur="2.4s" begin={`${i * 0.8}s`} repeatCount={loop ? "indefinite" : 3} path={L.path[e]}
                    keyPoints={back ? "1;0" : "0;1"} keyTimes="0;1" calcMode="linear" />
                  <animate attributeName="opacity" dur="2.4s" begin={`${i * 0.8}s`} repeatCount={loop ? "indefinite" : 3}
                    values="0;1;1;0" keyTimes="0;0.1;0.9;1" />
                </circle>
              );
            })}
          </g>
        );
      })}
      {PARTS.map((p) => {
        const [x, y] = L.at[p];
        const st = state[p];
        const lit = parts.includes(p);
        const sub = st ? d.state[st] : d.role[p];
        const select = onSelect && {
          role: "button", tabIndex: 0, onClick: () => onSelect(p),
          onKeyDown: (ev: KeyboardEvent) => {
            if (ev.key !== "Enter" && ev.key !== " ") return;
            ev.preventDefault();
            onSelect(p);
          },
        };
        return (
          <g key={p} className={`part ${lit ? "lit" : ""} ${onSelect ? "click" : ""}`} transform={`translate(${x},${y})`}
            aria-label={`${d.part[p]} : ${sub}`} {...select}>
            <rect width={w} height={h} rx="12" />
            <path className="icon" d={ICON[p]} transform={`translate(12,${iconY})`} />
            <text x="44" y={nameY} className="name">{d.part[p]}</text>
            {st && <circle className={`state ${st}`} cx="19" cy={h - subUp - 4} r="4" />}
            <text x={st ? 30 : 14} y={h - subUp} className="sub">{sub}</text>
          </g>
        );
      })}
    </svg>
  );
}
