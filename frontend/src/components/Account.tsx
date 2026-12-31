// Forms of the administrator's account, shared by the profile page and the setup wizard.
import { useState, type FormEvent, type ReactNode } from "react";
import { del, post, put } from "../api";
import { useI18n } from "../i18n";
import { LANGS, MESSAGES, type Lang } from "../messages";
import type { Config, UserProfile } from "../types";
import { createPasskey } from "../webauthn";
import Avatar from "./Avatar";

const PICTURE_PX = 256;

export type Note = { tone: "ok" | "err" | "info"; text: string } | null;

/** Centred square, resized in the browser: small upload, and no photo metadata (location) is sent. */
async function toSquarePng(file: File): Promise<string> {
  const img = await createImageBitmap(file);
  const side = Math.min(img.width, img.height);
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = PICTURE_PX;
  canvas.getContext("2d")!.drawImage(img, (img.width - side) / 2, (img.height - side) / 2, side, side, 0, 0, PICTURE_PX, PICTURE_PX);
  img.close();
  return canvas.toDataURL("image/png").split(",")[1];
}

export function Section({ title, desc, note, children }: { title: string; desc: string; note: Note; children: ReactNode }) {
  return (
    <section className="card" aria-label={title}>
      <div>
        <h2>{title}</h2>
        <p className="small muted" style={{ margin: "4px 0 0" }}>{desc}</p>
      </div>
      {children}
      <div role="status" aria-live="polite">{note && <div className={`note ${note.tone}`}>{note.text}</div>}</div>
    </section>
  );
}

export function Input({ id, label, value, onChange, help, error, ...rest }: {
  id: string; label: string; value: string; onChange: (v: string) => void; help?: string; error?: string;
} & Omit<React.InputHTMLAttributes<HTMLInputElement>, "id" | "value" | "onChange">) {
  const text = error || help;
  return (
    <div className="field">
      <label className="field-label" htmlFor={id}>{label}</label>
      <input {...rest} id={id} className={`input ${error ? "invalid" : ""}`} value={value} aria-invalid={!!error}
        aria-describedby={text ? id + "-help" : undefined} onChange={(e) => onChange(e.target.value)} />
      {text && <span id={id + "-help"} className={`help ${error ? "err" : ""}`}>{text}</span>}
    </div>
  );
}

/** Runs one action at a time, with a single message: the latest event replaces the previous one. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<Note>(null);
  async function run(action: () => Promise<string>, explain = (e: Error) => e.message) {
    setBusy(true);
    setNote(null);
    try {
      setNote({ tone: "ok", text: await action() });
    } catch (e) {
      setNote({ tone: "err", text: explain(e as Error) });
    } finally {
      setBusy(false);
    }
  }
  return { busy, note, setNote, run };
}
export type Action = ReturnType<typeof useAction>;

export function LanguageForm({ action }: { action: Action }) {
  const { m, lang, setLang } = useI18n();
  const choose = (next: Lang) => action.run(async () => {
    const r = await put<Config>("/config", { config: { ui: { language: next } } });
    setLang(r.ui.language);
    return MESSAGES[next].profile.languageSaved;
  });
  return (
    <div className="segmented language" role="group" aria-label={m.profile.language}>
      {LANGS.map((x) => (
        <button key={x} type="button" lang={x} aria-pressed={x === lang} disabled={action.busy}
          onClick={() => x !== lang && choose(x)}>{MESSAGES[x].langName}</button>
      ))}
    </div>
  );
}

export function PictureForm({ data, action, onChanged }: { data: UserProfile; action: Action; onChanged: (p: UserProfile) => void }) {
  const p = useI18n().m.profile;
  const { busy, run } = action;
  const choose = (file: File | undefined) => {
    if (!file) return;
    run(async () => {
      const png = await toSquarePng(file).catch(() => {
        throw new Error(p.pictureUnreadable);
      });
      onChanged(await put<UserProfile>("/profile/picture", { data: png }));
      return p.pictureSaved;
    });
  };
  return (
    <div className="action-row">
      <Avatar name={data.username} picture={data.picture} size={72} />
      <label className={`btn file-btn ${busy ? "disabled" : ""}`}>
        {data.picture ? p.pictureChange : p.pictureAdd}
        <input type="file" accept="image/png,image/jpeg,image/webp" disabled={busy}
          onChange={(e) => {
            choose(e.target.files?.[0]);
            e.target.value = "";
          }} />
      </label>
      {data.picture && (
        <button type="button" className="btn link" disabled={busy} onClick={() => run(async () => {
          onChanged(await del<UserProfile>("/profile/picture"));
          return p.pictureRemoved;
        })}>{p.pictureRemove}</button>
      )}
    </div>
  );
}

/** With ``next`` (setup wizard), the button moves on, saving first when something changed. */
export function IdentityForm({ data, action, onChanged, next }: {
  data: UserProfile; action: Action; onChanged: (p: UserProfile) => void; next?: { label: string; go: () => void };
}) {
  const p = useI18n().m.profile;
  const [username, setUsername] = useState(data.username);
  const [email, setEmail] = useState(data.email);
  const changed = username !== data.username || email !== data.email;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (next && !changed) return next.go();
    action.run(async () => {
      const r = await put<UserProfile>("/profile", { username, email });
      onChanged(r);
      setUsername(r.username);
      setEmail(r.email);
      next?.go();
      return p.saved;
    });
  };
  return (
    <form className="profile-form" onSubmit={submit}>
      <div className="grid-fields">
        <Input id="pf-username" label={p.username} value={username} onChange={setUsername} help={p.usernameHelp}
          required maxLength={64} autoComplete="nickname" />
        <Input id="pf-email" label={p.email} value={email} onChange={setEmail} help={p.emailHelp}
          type="email" maxLength={254} autoComplete="email" />
      </div>
      <div className={next ? "wizard-actions" : "action-row"}>
        <button type="submit" className={`btn ${next ? "primary" : "ok"}`}
          disabled={action.busy || !username.trim() || (!next && !changed)}>{next?.label ?? p.save}</button>
      </div>
    </form>
  );
}

export function PasswordForm({ data, action }: { data: UserProfile; action: Action }) {
  const p = useI18n().m.profile;
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  if (data.password_from_env) return <div className="note info">{p.passwordFromEnv}</div>;
  const tooShort = next.length > 0 && next.length < data.password_min_length;
  const mismatch = again.length > 0 && again !== next;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await post("/profile/password", { current, new: next });
      setCurrent("");
      setNext("");
      setAgain("");
      return p.passwordChanged;
    });
  };
  return (
    <form className="profile-form" onSubmit={submit}>
      {/* Lets password managers attach the new password to the right account. */}
      <input type="text" name="username" autoComplete="username" value={data.username} readOnly hidden />
      <div className="grid-fields">
        <Input id="pf-current" label={p.passwordCurrent} value={current} onChange={setCurrent}
          type="password" autoComplete="current-password" />
        <Input id="pf-new" label={p.passwordNew} value={next} onChange={setNext} type="password" autoComplete="new-password"
          help={p.passwordMin(data.password_min_length)} error={tooShort ? p.passwordMin(data.password_min_length) : ""} />
        <Input id="pf-again" label={p.passwordAgain} value={again} onChange={setAgain} type="password"
          autoComplete="new-password" error={mismatch ? p.passwordMismatch : ""} />
      </div>
      <div className="action-row">
        <button type="submit" className="btn ok" disabled={action.busy || !current || !next || tooShort || again !== next}>
          {p.passwordChange}
        </button>
      </div>
    </form>
  );
}

/** ``askPassword`` false (setup wizard): the password was just typed; asked for only if the API wants it. */
export function PasskeyForm({ action, onAdded, onCancel, askPassword = true, defaultName = "" }: {
  action: Action; onAdded: (p: UserProfile) => void; onCancel?: () => void; askPassword?: boolean; defaultName?: string;
}) {
  const p = useI18n().m.profile;
  const [name, setName] = useState(defaultName);
  const [password, setPassword] = useState("");
  const [ask, setAsk] = useState(askPassword);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      const options = await post<Record<string, unknown>>("/profile/passkeys/options", { password }).catch((err: Error) => {
        setAsk(true);
        throw err;
      });
      const credential = await createPasskey(options);
      onAdded(await post<UserProfile>("/profile/passkeys", { name, credential }));
      return p.passkeyAdded;
    }, (err) => (err.name === "NotAllowedError" ? p.passkeyCancelled : err.name === "InvalidStateError" ? p.passkeyDuplicate : err.message));
  };
  return (
    <form className="profile-form" onSubmit={submit}>
      <div className="grid-fields">
        <Input id="pf-key-name" label={p.passkeyName} value={name} onChange={setName} help={p.passkeyNameHelp}
          maxLength={64} autoComplete="off" autoFocus />
        {ask && (
          <Input id="pf-key-password" label={p.passwordCurrent} value={password} onChange={setPassword}
            help={p.passkeyPasswordHelp} type="password" autoComplete="current-password" />
        )}
      </div>
      <div className="action-row">
        <button type="submit" className={`btn ${askPassword ? "ok" : "primary"}`}
          disabled={action.busy || !name.trim() || (ask && !password)}>{p.passkeyCreate}</button>
        {onCancel && <button type="button" className="btn link" disabled={action.busy} onClick={onCancel}>{p.cancel}</button>}
      </div>
    </form>
  );
}
