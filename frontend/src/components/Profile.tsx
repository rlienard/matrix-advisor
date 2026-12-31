import { useEffect, useState } from "react";
import { del, get } from "../api";
import { useI18n } from "../i18n";
import type { UserProfile } from "../types";
import { passkeyBlocker } from "../webauthn";
import { IdentityForm, LanguageForm, PasskeyForm, PasswordForm, PictureForm, Section, useAction } from "./Account";

export default function Profile({ onChanged }: { onChanged: (p: UserProfile) => void }) {
  const { m, dateTime } = useI18n();
  const p = m.profile;
  const [data, setData] = useState<UserProfile | null>(null);
  const [loadError, setLoadError] = useState("");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const identity = useAction();
  const language = useAction();
  const password = useAction();
  const passkeys = useAction();

  useEffect(() => {
    get<UserProfile>("/profile").then(setData).catch((e: Error) => setLoadError(e.message));
  }, []);

  if (loadError) return <div className="banner err" role="alert">{loadError}</div>;
  if (!data) return <div className="card">{m.settings.loading}</div>;

  const apply = (r: UserProfile) => {
    setData(r);
    onChanged(r);
  };
  const removePasskey = (id: string) => passkeys.run(async () => {
    apply(await del<UserProfile>(`/profile/passkeys/${encodeURIComponent(id)}`));
    setRemoving(null);
    return p.passkeyRemoved;
  });
  const blocker = passkeyBlocker();

  return (
    <div className="profile">
      <Section title={p.identity} desc={p.identityDesc} note={identity.note}>
        <PictureForm data={data} action={identity} onChanged={apply} />
        <IdentityForm data={data} action={identity} onChanged={apply} />
      </Section>

      <Section title={p.language} desc={p.languageDesc} note={language.note}>
        <LanguageForm action={language} />
      </Section>

      <Section title={p.password} desc={p.passwordDesc} note={password.note}>
        <PasswordForm data={data} action={password} />
      </Section>

      <Section title={p.passkeys} desc={p.passkeysDesc} note={passkeys.note}>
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
                  <button type="button" className="btn" disabled={passkeys.busy} onClick={() => removePasskey(k.id)}>{p.passkeyRemoveConfirm}</button>
                  <button type="button" className="btn link" onClick={() => setRemoving(null)}>{p.cancel}</button>
                </>
              ) : (
                <button type="button" className="btn link" aria-label={p.passkeyRemoveAria(k.name)} onClick={() => setRemoving(k.id)}>{p.passkeyRemove}</button>
              )}
            </div>
          </div>
        ))}
        {blocker ? <div className="note info">{p.passkeyBlocked[blocker]}</div> : adding ? (
          <PasskeyForm action={passkeys} onCancel={() => setAdding(false)} onAdded={(r) => {
            apply(r);
            setAdding(false);
          }} />
        ) : (
          <div className="action-row">
            <button type="button" className="btn outline" onClick={() => {
              passkeys.setNote(null);
              setAdding(true);
            }}>{p.passkeyCreate}</button>
          </div>
        )}
      </Section>
    </div>
  );
}
