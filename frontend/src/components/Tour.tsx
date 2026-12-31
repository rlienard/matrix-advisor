import { useEffect, useState } from "react";
import { useI18n } from "../i18n";
import SystemDiagram, { useMedia, type Edge, type Part, type PartState } from "./SystemDiagram";

export type Connection = "llm" | "ise" | "collector";
type Chapter = "flows" | "identity" | "compare" | "explain" | "decide" | "write" | "connect";

const CHAPTERS: { id: Chapter; parts: Part[]; edges: Edge[]; configure?: Connection }[] = [
  { id: "flows", parts: ["switches", "collector", "advisor"], edges: ["export", "ingest"], configure: "collector" },
  { id: "identity", parts: ["ise", "advisor"], edges: ["context"], configure: "ise" },
  { id: "compare", parts: ["advisor"], edges: [] },
  { id: "explain", parts: ["advisor", "llm"], edges: ["ask"], configure: "llm" },
  { id: "decide", parts: ["advisor", "you"], edges: ["review"] },
  { id: "write", parts: ["advisor", "ise", "switches"], edges: ["write", "enforce"] },
  { id: "connect", parts: ["llm", "ise", "collector"], edges: [] },
];
const OF_PART: Record<Part, number> = { switches: 0, collector: 0, ise: 1, advisor: 2, llm: 3, you: 4 };
const CHAPTER_MS = 9000;

export default function Tour({ state, onConfigure, onBack, onDone }: {
  state: Partial<Record<Part, PartState>>; onConfigure: (c: Connection) => void; onBack: () => void; onDone: () => void;
}) {
  const { m } = useI18n();
  const t = m.setup.tour;
  const still = useMedia("(prefers-reduced-motion: reduce)");
  const [at, setAt] = useState(0);
  const [playing, setPlaying] = useState(!still);
  const [frozen, setFrozen] = useState(false);
  const last = CHAPTERS.length - 1;
  const chapter = CHAPTERS[at];
  const text = t.chapters[chapter.id];

  useEffect(() => {
    if (!playing) return;
    if (at === last) return setPlaying(false);
    const timer = setTimeout(() => setAt(at + 1), CHAPTER_MS);
    return () => clearTimeout(timer);
  }, [playing, at, last]);

  const go = (i: number) => { // reading at one's own pace: any choice stops the automatic run
    setPlaying(false);
    setFrozen(false);
    setAt(i);
  };

  return (
    <section className="card wizard-card" aria-label={t.title}>
      <div>
        <h2>{t.title}</h2>
        <p className="muted wizard-desc">{t.desc}</p>
      </div>
      <SystemDiagram parts={chapter.parts} edges={chapter.edges} state={state} loop paused={frozen}
        onSelect={(p) => go(OF_PART[p])} />
      <div className="tour-text" aria-live={playing ? "off" : "polite"} key={chapter.id}>
        <h3>{at + 1}. {text.title}</h3>
        <p>{text.text}</p>
        {text.example && <p className="tour-example"><span>{t.example}</span><code>{text.example}</code></p>}
        {chapter.configure && (
          <button type="button" className="btn link" onClick={() => onConfigure(chapter.configure!)}>
            {t.configure(m.setup.steps[chapter.configure])}
          </button>
        )}
      </div>
      <div className="page-bar wizard-actions">
        <button type="button" className="btn link" onClick={onBack}>{m.setup.back}</button>
        <div className="tour-controls">
          <button type="button" className="btn" disabled={at === 0} onClick={() => go(at - 1)}>{t.previous}</button>
          <button type="button" className="btn" onClick={() => {
            if (!playing && at === last) setAt(0);
            setPlaying(!playing);
            setFrozen(playing);
          }}>{playing ? t.pause : t.play}</button>
          <span className="tour-dots">
            {CHAPTERS.map((c, i) => (
              <button key={c.id} type="button" aria-label={t.chapter(i + 1, CHAPTERS.length, t.chapters[c.id].title)}
                aria-current={i === at ? "step" : undefined} onClick={() => go(i)} />
            ))}
          </span>
          <button type="button" className={`btn ${at === last ? "" : "primary"}`} disabled={at === last} onClick={() => go(at + 1)}>{t.following}</button>
        </div>
        <button type="button" className={`btn ${at === last ? "primary" : ""}`} onClick={onDone}>{t.start}</button>
      </div>
    </section>
  );
}
