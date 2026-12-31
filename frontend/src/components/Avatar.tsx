import { useI18n } from "../i18n";

export default function Avatar({ name, picture, size = 28 }: { name: string; picture: string | null; size?: number }) {
  const { m } = useI18n();
  const style = { width: size, height: size, fontSize: size * 0.42 };
  if (picture) return <img className="avatar" src={`/api/profile/picture?v=${picture}`} alt={m.profile.pictureAlt} style={style} />;
  const initials = name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("");
  return <span className="avatar" aria-hidden="true" style={style}>{initials}</span>;
}
