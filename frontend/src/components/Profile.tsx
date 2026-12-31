import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { del, get, post, put } from "../api";
import { useI18n } from "../i18n";
import type { UserProfile } from "../types";
import { createPasskey, passkeyBlocker } from "../webauthn";
import Avatar from "./Avatar";

const PICTURE_PX = 256;

type Note = { tone: "ok" | "err" | "info"; text: string } | null;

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

function Section({ title, desc, note, children }: { title: string; desc: string; note: Note; children: ReactNode }) {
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

function Input({ id, label, value, onChange, help, error, ...rest }: {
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

export default function Profile({ onChanged }: { onChanged: (p: UserProfile) => void }) {
  const { m, dateTime } = useI18n();
  const p = m.profile;
  const [data, setData] = useState<UserProfile | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [identityNote, setIdentityNote] = useState<Note>(null);

  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [passwordNote, setPasswordNote] = useState<Note>(null);

  const [adding, setAdding] = useState(false);
  const [keyName, setKeyName] = useState("");
  const [keyPassword, setKeyPassword] = useState("");
  const [removing, setRemoving] = useState<string | null>(null);
  const [passkeyNote, setPasskeyNote] = useState<Note>(null);

  useEffect(() => {
    get<UserProfile>("/profile")
      .then((r) => {
        setData(r);
        setUsername(r.username);
        setEmail(r.email);
      })
      .catch((e: Error) => setLoadError(e.message));
  }, []);

  if (loadError) return <div className="banner err" role="alert">{loadError}</div>;
  if (!data) return <div className="card">{m.settings.loading}</div>;

  /** Runs one action: a single message per section, the latest event replaces the previous one. */
  async function run(setNote: (n: Note) => void, action: () => Promise<string>, explain = (e: Error) => e.message) {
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
  const apply = (r: UserProfile) => {
    setData(r);
    onChanged(r);
  };

  const saveIdentity = (e: FormEvent) => {
    e.preventDefault();
    run(setIdentityNote, async () => {
      const r = await put<UserProfile>("/profile", { username, email });
      apply(r);
      setUsername(r.username);
      setEmail(r.email);
      return p.saved;
    });
  };

  const choosePicture = (file: File | undefined) => {
    if (!file) return;
    run(setIdentityNote, async () => {
      const png = await toSquarePng(file).catch(() => {
        throw new Error(p.pictureUnreadable);
      });
      apply(await put<UserProfile>("/profile/picture", { data: png }));
      return p.pictureSaved;
    });
  };

  const tooShort = next.length > 0 && next.length < data.password_min_length;
  const mismatch = again.length > 0 && again !== next;
  const changePassword = (e: FormEvent) => {
    e.preventDefault();
    run(setPasswordNote, async () => {
      await post("/profile/password", { current, new: next });
      setCurrent("");
      setNext("");
      setAgain("");
      return p.passwordChanged;
    });
  };

  const closeKeyForm = () => {
    setAdding(false);
    setKeyName("");
    setKeyPassword("");
  };
  const addPasskey = (e: FormEvent) => {
    e.preventDefault();
    run(setPasskeyNote, async () => {
      const options = await post<Record<string, unknown>>("/profile/passkeys/options", { password: keyPassword });
      const credential = await createPasskey(options);
      apply(await post<UserProfile>("/profile/passkeys", { name: keyName, credential }));
      closeKeyForm();
      return p.passkeyAdded;
    }, (err) => (err.name === "NotAllowedError" ? p.passkeyCancelled : err.name === "InvalidStateError" ? p.passkeyDuplicate : err.message));
  };
  const removePasskey = (id: string) => run(setPasskeyNote, async () => {
    apply(await del<UserProfile>(`/profile/passkeys/${encodeURIComponent(id)}`));
    setRemoving(null);
    return p.passkeyRemoved;
  });
  const blocker = passkeyBlocker();

  return (
    <div className="profile">
      <Section title={p.identity} desc={p.identityDesc} note={identityNote}>
        <div className="action-row">
          <Avatar name={data.username} picture={data.picture} size={72} />
          <label className={`btn file-btn ${busy ? "disabled" : ""}`}>
            {data.picture ? p.pictureChange : p.pictureAdd}
            <input type="file" accept="image/png,image/jpeg,image/webp" disabled={busy}
              onChange={(e) => {
                choosePicture(e.target.files?.[0]);
                e.target.value = "";
              }} />
          </label>
          {data.picture && (
            <button type="button" className="btn link" disabled={busy} onClick={() => run(setIdentityNote, async () => {
              apply(await del<UserProfile>("/profile/picture"));
              return p.pictureRemoved;
            })}>{p.pictureRemove}</button>
          )}
        </div>
        <form className="profile-form" onSubmit={saveIdentity}>
          <div className="grid-fields">
            <Input id="pf-username" label={p.username} value={username} onChange={setUsername} help={p.usernameHelp}
              required maxLength={64} autoComplete="nickname" />
            <Input id="pf-email" label={p.email} value={email} onChange={setEmail} help={p.emailHelp}
              type="email" maxLength={254} autoComplete="email" />
          </div>
          <div className="action-row">
            <button type="submit" className="btn ok"
              disabled={busy || !username.trim() || (username === data.username && email === data.email)}>{p.save}</button>
          </div>
        </form>
      </Section>

      <Section title={p.password} desc={p.passwordDesc} note={passwordNote}>
        {data.password_from_env ? <div className="note info">{p.passwordFromEnv}</div> : (
          <form className="profile-form" onSubmit={changePassword}>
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
              <button type="submit" className="btn ok" disabled={busy || !current || !next || tooShort || again !== next}>
                {p.passwordChange}
              </button>
            </div>
          </form>
        )}
      </Section>

      <Section title={p.passkeys} desc={p.passkeysDesc} note={passkeyNote}>
        {data.passkeys.length === 0 && <div className="empty">{p.passkeysNone}</div>}
        {data.passkeys.map((k) => (
          <div key={k.id} className="box plain passkey">
            <div>
              <strong>{k.name}</strong>
              <div className="small muted">
                {k.host} · {p.passkeyCreated(dateTime(k.created_at))} · {k.last_used_at ? p.passkeyUsed(dateTime(k.last_used_at)) : p.passkeyNeverUsed}
              </div>
            </div>
            <div className="action-row">
              {removing === k.id ? (
                <>
                  <button type="button" className="btn" disabled={busy} onClick={() => removePasskey(k.id)}>{p.passkeyRemoveConfirm}</button>
                  <button type="button" className="btn link" onClick={() => setRemoving(null)}>{p.cancel}</button>
                </>
              ) : (
                <button type="button" className="btn link" aria-label={p.passkeyRemoveAria(k.name)} onClick={() => setRemoving(k.id)}>{p.passkeyRemove}</button>
              )}
            </div>
          </div>
        ))}
        {blocker ? <div className="note info">{p.passkeyBlocked[blocker]}</div> : adding ? (
          <form className="profile-form" onSubmit={addPasskey}>
            <div className="grid-fields">
              <Input id="pf-key-name" label={p.passkeyName} value={keyName} onChange={setKeyName} help={p.passkeyNameHelp}
                maxLength={64} autoComplete="off" autoFocus />
              <Input id="pf-key-password" label={p.passwordCurrent} value={keyPassword} onChange={setKeyPassword}
                help={p.passkeyPasswordHelp} type="password" autoComplete="current-password" />
            </div>
            <div className="action-row">
              <button type="submit" className="btn ok" disabled={busy || !keyName.trim() || !keyPassword}>{p.passkeyCreate}</button>
              <button type="button" className="btn link" disabled={busy} onClick={closeKeyForm}>{p.cancel}</button>
            </div>
          </form>
        ) : (
          <div className="action-row">
            <button type="button" className="btn outline" onClick={() => {
              setPasskeyNote(null);
              setAdding(true);
            }}>{p.passkeyCreate}</button>
          </div>
        )}
      </Section>
    </div>
  );
}
