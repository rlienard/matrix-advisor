import { useCallback, useEffect, useState } from "react";
import { get, post, setUnauthorizedHandler } from "./api";
import Dashboard from "./components/Dashboard";
import Header, { type Service } from "./components/Header";
import Login from "./components/Login";
import Profile from "./components/Profile";
import Settings from "./components/Settings";
import Setup from "./components/Setup";
import { useI18n } from "./i18n";
import type { Lang } from "./messages";
import type { Me, Status } from "./types";

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [passkey, setPasskey] = useState(false);
  const [view, setView] = useState<"dash" | "settings" | "profile" | "setup">("dash");
  const [settingsTab, setSettingsTab] = useState<Service | undefined>(undefined);
  const [status, setStatus] = useState<Status | null>(null);
  const { lang, setLang } = useI18n();

  const loadMe = useCallback(() =>
    get<{ user: string | null; picture: string | null; language: Lang; passkey: boolean; setup: boolean }>("/auth/me")
      .then((r) => {
        setLang(r.language);
        setPasskey(r.passkey);
        setMe(r.user ? { user: r.user, picture: r.picture, setup: r.setup } : null);
      })
      .catch(() => setMe(null)), [setLang]);

  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null));
    loadMe();
  }, [loadMe]);

  const signedIn = !!me;
  const refreshStatus = useCallback(() => {
    get<Status>("/status").then(setStatus).catch(() => undefined);
  }, [lang]); // error messages in the status come back in the UI language

  useEffect(() => {
    if (!signedIn) return;
    refreshStatus();
    const t = setInterval(refreshStatus, 15000);
    return () => clearInterval(t);
  }, [signedIn, refreshStatus]);

  if (me === undefined) return null;
  if (!me) return <Login passkey={passkey} onLogin={loadMe} />;

  if (me.setup || view === "setup") {
    return (
      <Setup
        firstRun={me.setup}
        status={status}
        onStatus={refreshStatus}
        onChanged={(p) => setMe({ ...me, user: p.username, picture: p.picture })}
        onClose={() => {
          if (me.setup) post("/setup/done").catch(() => undefined);
          setMe({ ...me, setup: false });
          setView("dash");
        }}
      />
    );
  }

  return (
    <div className="shell">
      <Header
        status={status}
        view={view}
        me={me}
        onToggleView={() => {
          setSettingsTab(undefined);
          setView(view === "dash" ? "settings" : "dash");
        }}
        onOpenSettings={(tab) => {
          setSettingsTab(tab);
          setView("settings");
        }}
        onOpenProfile={() => setView("profile")}
        onOpenSetup={() => setView("setup")}
        onLogout={async () => {
          await post("/auth/logout");
          setView("dash");
          await loadMe();
        }}
      />
      {view === "dash" ? (
        <Dashboard status={status} />
      ) : view === "profile" ? (
        <Profile onChanged={(p) => setMe({ ...me, user: p.username, picture: p.picture })} />
      ) : (
        <Settings key={settingsTab ?? "default"} status={status} initialTab={settingsTab} onChanged={refreshStatus} />
      )}
    </div>
  );
}
