// Setup wizard: opens by itself on a first run, and from the user menu afterwards.
import { useEffect, useState } from "react";
import { get } from "../api";
import { useI18n } from "../i18n";
import type { Status, UserProfile } from "../types";
import { passkeyBlocker } from "../webauthn";
import { IdentityForm, LanguageForm, PasskeyForm, PasswordForm, PictureForm, useAction } from "./Account";
import Settings, { serviceOnline, type GuidePage } from "./Settings";
import SystemDiagram, { type Edge, type Part, type PartState } from "./SystemDiagram";
import Tour, { type Connection } from "./Tour";

const STEPS = ["profile", "passkey", "tour", "llm", "ise", "pxgrid", "collector", "done"] as const;
type Step = (typeof STEPS)[number];

const PAGE: Partial<Record<Step, GuidePage>> = { llm: "llm", ise: "ise:cluster", pxgrid: "ise:pxgrid", collector: "collector" };
const FOCUS: Partial<Record<Step, { parts: Part[]; edges: Edge[] }>> = {
  llm: { parts: ["advisor", "llm"], edges: ["ask"] },
  ise: { parts: ["advisor", "ise"], edges: ["context", "write"] },
  pxgrid: { parts: ["advisor", "ise"], edges: ["context"] },
  collector: { parts: ["switches", "collector", "advisor"], edges: ["export", "ingest"] },
};
const STORAGE_KEY = "ma-setup-step"; // a page reload resumes at the same step

const switchConfig = (host: string) => `flow record MA-RECORD
 match ipv4 protocol
 match ipv4 source address
 match ipv4 destination address
 match transport source-port
 match transport destination-port
 collect counter bytes long
 collect counter packets long
 collect timestamp absolute first
 collect timestamp absolute last
!
flow exporter MA-EXPORTER
 destination ${host}
 source Loopback0
 transport udp 4739
 export-protocol ipfix
!
flow monitor MA-MONITOR
 exporter MA-EXPORTER
 record MA-RECORD
 cache timeout active 60
!
interface GigabitEthernet1/0/1
 ip flow monitor MA-MONITOR input
`;

function deviceName(): string {
  const ua = navigator.userAgent;
  return ["iPhone", "iPad", "Android", "Windows"].find((x) => ua.includes(x)) ?? (ua.includes("Macintosh") ? "Mac" : "");
}

function NetFlowHelp({ status }: { status: Status | null }) {
  const { m, fmt } = useI18n();
  const c = m.setup.collector;
  const [copied, setCopied] = useState(false);
  const local = /^(localhost|127\.|\[::1\])/.test(location.hostname);
  const text = switchConfig(local ? c.host : location.hostname);
  const online = serviceOnline(status, "collector");
  const dropped = status?.netflow.stats.dropped_exporter ?? 0;
  return (
    <>
      <fieldset>
        <legend>{c.statusTitle}</legend>
        <div className={`note ${online ? "ok" : "info"}`} role="status">
          {online ? c.receiving(String(status!.netflow.flows_per_s)) : c.waiting}
        </div>
        {!online && dropped > 0 && <div className="note warn">{c.dropped(fmt(dropped))}</div>}
      </fieldset>
      <details className="switch-config">
        <summary>{c.switchTitle}</summary>
        <p className="small muted">{c.switchDesc}</p>
        <pre className="code">{text}</pre>
        {navigator.clipboard && (
          <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true), () => undefined)}>
            {copied ? c.copied : c.copy}
          </button>
        )}
      </details>
    </>
  );
}

interface Props {
  firstRun: boolean;
  status: Status | null;
  onStatus: () => void;
  onChanged: (p: UserProfile) => void;
  onClose: () => void;
}

export default function Setup({ firstRun, status, onStatus, onChanged, onClose }: Props) {
  const { m, shortDate } = useI18n();
  const w = m.setup;
  const [step, setStep] = useState<Step>(() => STEPS.find((x) => x === sessionStorage.getItem(STORAGE_KEY)) ?? "profile");
  const [data, setData] = useState<UserProfile | null>(null);
  const [loadError, setLoadError] = useState("");
  const identity = useAction();
  const passkey = useAction();
  const password = useAction();
  const [tested, setTested] = useState<Partial<Record<GuidePage, boolean>>>({}); // ahead of the periodic status
  const index = STEPS.indexOf(step);

  useEffect(() => {
    get<UserProfile>("/profile").then(setData).catch((e: Error) => setLoadError(e.message));
  }, []);

  useEffect(() => {
    sessionStorage.setItem(STORAGE_KEY, step);
    window.scrollTo(0, 0);
    onStatus();
    if (step !== "collector" && step !== "done") return;
    const t = setInterval(onStatus, 5000); // the first flow shows up without waiting
    return () => clearInterval(t);
  }, [step, onStatus]);

  const close = () => {
    sessionStorage.removeItem(STORAGE_KEY);
    onClose();
  };
  const go = (delta: number) => setStep(STEPS[index + delta]);
  const apply = (p: UserProfile) => {
    setData(p);
    onChanged(p);
  };

  const online: Record<Connection | "pxgrid", boolean> = {
    llm: !!tested.llm || serviceOnline(status, "llm"), ise: !!tested["ise:cluster"] || serviceOnline(status, "ise"),
    pxgrid: !!tested["ise:pxgrid"] || serviceOnline(status, "pxgrid"), collector: serviceOnline(status, "collector"),
  };
  const state: Partial<Record<Part, PartState>> = {
    llm: online.llm ? "on" : "off", ise: online.ise && online.pxgrid ? "on" : "off", collector: online.collector ? "on" : "off",
  };
  const hasPasskey = !!data?.passkeys.some((k) => k.host === location.hostname);
  const complete = (x: Step) => (x === "passkey" ? hasPasskey : x in online ? online[x as keyof typeof online] : x !== "done" && STEPS.indexOf(x) < index);
  const connections = ["llm", "ise", "pxgrid", "collector"] as const;
  const ready = connections.every((x) => online[x]);
  const blocker = passkeyBlocker();
  const page = PAGE[step];
  const focus = FOCUS[step];

  return (
    <main className="shell wizard" aria-label={w.aria}>
      <header className="header">
        <div className="brand">
          <h1>Matrix Advisor</h1>
          <span className="tag">SD-Access · Default-Deny</span>
        </div>
        <button type="button" className="btn link" onClick={close}>{firstRun ? w.skipAll : w.close}</button>
      </header>

      <nav aria-label={w.stepsAria}>
        <ol className="steps">
          {STEPS.map((x, i) => (
            <li key={x} className={complete(x) ? "complete" : ""}>
              <button type="button" aria-current={x === step ? "step" : undefined} onClick={() => setStep(x)}>
                <span className="step-mark">{complete(x) ? "✓" : i + 1}</span>
                <span className="step-name">{w.steps[x]}</span>
              </button>
            </li>
          ))}
        </ol>
      </nav>

      {loadError && <div className="banner err" role="alert">{loadError}</div>}

      {step === "profile" && data && (
        <section className="card wizard-card" aria-label={w.profile.title}>
          <div>
            <h2>{w.profile.title}</h2>
            <p className="muted wizard-desc">{w.profile.desc}</p>
          </div>
          <LanguageForm action={identity} />
          <PictureForm data={data} action={identity} onChanged={apply} />
          <div role="status" aria-live="polite">
            {identity.note && <div className={`note ${identity.note.tone}`}>{identity.note.text}</div>}
          </div>
          <IdentityForm data={data} action={identity} onChanged={apply} next={{ label: w.next, go: () => setStep("passkey") }} />
        </section>
      )}

      {step === "passkey" && data && (
        <section className="card wizard-card" aria-label={w.passkey.title}>
          <div>
            <h2>{w.passkey.title}</h2>
            <p className="muted wizard-desc">{w.passkey.desc}</p>
          </div>
          {hasPasskey ? <div className="note ok" role="status">{w.passkey.ready}</div> : blocker ? (
            <>
              <div className="note info">{m.profile.passkeyBlocked[blocker]}{!data.password_from_env && ` ${w.passkey.blockedHint}`}</div>
              {!data.password_from_env && <PasswordForm data={data} action={password} />}
              <div role="status" aria-live="polite">
                {password.note && <div className={`note ${password.note.tone}`}>{password.note.text}</div>}
              </div>
            </>
          ) : (
            <>
              <PasskeyForm action={passkey} onAdded={apply} askPassword={!firstRun} defaultName={deviceName()} />
              <div role="status" aria-live="polite">
                {passkey.note && <div className={`note ${passkey.note.tone}`}>{passkey.note.text}</div>}
              </div>
            </>
          )}
          <div className="page-bar wizard-actions">
            <button type="button" className="btn link" onClick={() => go(-1)}>{w.back}</button>
            <button type="button" className={`btn ${hasPasskey || blocker ? "primary" : ""}`} onClick={() => go(1)}>
              {hasPasskey || blocker ? w.next : w.skipStep}
            </button>
          </div>
        </section>
      )}

      {step === "tour" && <Tour state={state} onConfigure={setStep} onBack={() => go(-1)} onDone={() => go(1)} />}

      {focus && <SystemDiagram key={step} flat parts={focus.parts} edges={focus.edges} state={state} />}
      {page && (
        <Settings status={status} onChanged={onStatus}
          guide={{
            page, onBack: () => go(-1), onNext: () => go(1),
            onTested: (p, ok) => setTested((x) => ({ ...x, [p]: ok })),
            extra: page === "collector" && <NetFlowHelp status={status} />,
          }} />
      )}

      {step === "done" && (
        <section className="card wizard-card" aria-label={w.steps.done}>
          <div>
            <h2>{ready ? w.done.title : w.done.titlePartial}</h2>
            <p className="muted wizard-desc">{ready ? w.done.desc : w.done.descPartial}</p>
          </div>
          <SystemDiagram parts={["switches", "collector", "ise", "advisor", "llm", "you"]} state={state}
            edges={ready ? ["export", "ingest", "context", "ask", "review", "write", "enforce"] : []} />
          <ul className="connections">
            {connections.map((x) => (
              <li key={x}>
                <span className={`dot ${online[x] ? "on" : ""}`} />
                <strong>{w.steps[x]}</strong>
                <span className="small muted">{w.diagram.state[online[x] ? "on" : "off"]}</span>
                {!online[x] && <button type="button" className="btn link" onClick={() => setStep(x)}
                  aria-label={w.tour.configure(w.steps[x])}>{w.done.configure}</button>}
              </li>
            ))}
          </ul>
          {status && (
            <div className="note info">
              {status.learning.active ? w.done.learning(status.learning.ends_at ? shortDate(status.learning.ends_at) : null) : w.done.noLearning}
            </div>
          )}
          <div className="page-bar wizard-actions">
            <button type="button" className="btn link" onClick={() => go(-1)}>{w.back}</button>
            <span className="small muted">{w.done.reopen}</span>
            <button type="button" className="btn primary" onClick={close}>{w.done.open}</button>
          </div>
        </section>
      )}
    </main>
  );
}
