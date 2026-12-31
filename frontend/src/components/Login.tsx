import { useState } from "react";
import { ApiError, post } from "../api";
import { useI18n } from "../i18n";
import { getPasskey, passkeyBlocker } from "../webauthn";

export default function Login({ passkey, onLogin }: { passkey: boolean; onLogin: () => void }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { m } = useI18n();
  // With a passkey, the password is the fallback: folded until asked for, or until the passkey fails.
  const passkeyFirst = passkey && !passkeyBlocker();
  const [other, setOther] = useState(false);
  const showPassword = !passkeyFirst || other;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await post("/auth/login", { password });
      onLogin();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : m.login.failed);
    } finally {
      setBusy(false);
    }
  }

  async function usePasskey() {
    setBusy(true);
    setError("");
    try {
      const options = await post<Record<string, unknown>>("/auth/passkey/options");
      await post("/auth/passkey", { credential: await getPasskey(options) });
      onLogin();
    } catch (err) {
      setOther(true);
      setError((err as Error).name === "NotAllowedError" ? m.login.passkeyCancelled : err instanceof ApiError ? err.message : m.login.failed);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card login" onSubmit={submit}>
      <div className="brand">
        <h1>Matrix Advisor</h1>
        <p>SD-Access · Default-Deny</p>
      </div>
      {passkeyFirst && (
        <button className="btn primary" type="button" autoFocus disabled={busy} onClick={usePasskey}>{m.login.passkey}</button>
      )}
      {error && <div className="note err" role="alert">{error}</div>}
      {passkeyFirst && (
        <button className="btn link" type="button" aria-expanded={other} aria-controls="login-password"
          onClick={() => setOther(!other)}>{m.login.otherOptions}</button>
      )}
      {showPassword && (
        <div id="login-password" className="login-password">
          <div className="field">
            <label className="field-label" htmlFor="pw">{m.login.password}</label>
            <input id="pw" className="input" type="password" autoComplete="current-password" autoFocus
              value={password} onChange={(e) => setPassword(e.target.value)} />
            {!passkeyFirst && <span className="help">{m.login.help}</span>}
          </div>
          <button className={`btn ${passkeyFirst ? "outline" : "primary"}`} type="submit" disabled={busy || !password}>
            {passkeyFirst ? m.login.submitPassword : m.login.submit}
          </button>
        </div>
      )}
    </form>
  );
}
