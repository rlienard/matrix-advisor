import { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { Me } from "../types";
import Avatar from "./Avatar";

interface Props {
  me: Me;
  onOpenProfile: () => void;
  onOpenSetup: () => void;
  onLogout: () => void;
}

export default function UserMenu({ me, onOpenProfile, onOpenSetup, onLogout }: Props) {
  const { m } = useI18n();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const outside = (e: PointerEvent) => !root.current?.contains(e.target as Node) && setOpen(false);
    const escape = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      button.current?.focus();
    };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);

  const pick = (action: () => void) => () => {
    setOpen(false);
    action();
  };

  return (
    <div className="user-menu" ref={root}>
      <button type="button" ref={button} className="btn" aria-expanded={open} aria-controls="user-menu"
        title={m.header.userMenu} onClick={() => setOpen(!open)}>
        <Avatar name={me.user} picture={me.picture} />
        <span className="user-name">{me.user}</span>
        <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
          <path d="M2 3.5 5 6.5 8 3.5" />
        </svg>
      </button>
      {open && (
        <div id="user-menu" className="user-menu-list">
          <button type="button" onClick={pick(onOpenProfile)}>{m.header.profile}</button>
          <button type="button" onClick={pick(onOpenSetup)}>{m.header.setup}</button>
          <button type="button" onClick={pick(onLogout)}>{m.header.logout}</button>
        </div>
      )}
    </div>
  );
}
