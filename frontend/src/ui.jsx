import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api } from "./api";

// ── app-wide context ─────────────────────────────────────────────────────
export const AppCtx = createContext(null);
export const useApp = () => useContext(AppCtx);

// ── data hook with live refresh ─────────────────────────────────────────
export function useLive(path, { interval = 20000, enabled = true } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const pathRef = useRef(path);
  pathRef.current = path;
  const load = useCallback(async () => {
    if (!pathRef.current) return;
    const target = pathRef.current;
    try {
      const result = await api(target);
      if (pathRef.current === target) { setData(result); setError(null); }
    } catch (e) { if (pathRef.current === target) setError(e); }
  }, []);
  useEffect(() => {
    if (!enabled || !path) return undefined;
    setData(null);
    load();
    const t = interval ? setInterval(() => { if (!document.hidden) load(); }, interval) : null;
    return () => t && clearInterval(t);
  }, [path, enabled, interval, load]);
  return { data, error, reload: load, setData };
}

// ── formatting ──────────────────────────────────────────────────────────
export const fmtDate = (s) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—");
export function ago(s) {
  const d = (Date.now() - new Date(s)) / 1000;
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
  return `${Math.floor(d / 86400)}d ago`;
}
export function remaining(s) {
  const d = Math.max(0, Math.floor((new Date(s) - Date.now()) / 1000));
  if (!d) return "ended";
  const h = Math.floor(d / 3600), m = Math.floor((d % 3600) / 60), sec = d % 60;
  return `${h}h ${String(m).padStart(2, "0")}m ${String(sec).padStart(2, "0")}s`;
}
export const initials = (n) => (n || "?").split(/[\s@.]+/).filter(Boolean).slice(0, 2).map((x) => x[0].toUpperCase()).join("");

// ── small components ────────────────────────────────────────────────────
export const StatusPill = ({ s }) => <span className={`pill st-${s}`}>{s}</span>;
export const RiskPill = ({ r }) => <span className={`pill risk-${r}`}>{r} risk</span>;
export const PermTag = ({ p }) => <span className="tag"><b>{p.verb}</b>{p.resource}</span>;
export const Perms = ({ list, max = 99 }) => (
  <div className="perm-list">
    {list.slice(0, max).map((p) => <PermTag key={p.verb + p.resource} p={p} />)}
    {list.length > max && <span className="small faint">+{list.length - max}</span>}
  </div>
);

export function Countdown({ until }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((x) => x + 1), 1000); return () => clearInterval(t); }, []);
  return <span className="countdown">{remaining(until)}</span>;
}

/** Collapsible section with a +/− toggle, used everywhere to keep pages compact. */
export function Expander({ title, sub, right, open: initial = true, children, flat = false, id }) {
  const key = id ? `cb.exp.${id}` : null;
  const [open, setOpen] = useState(() => {
    if (key) { const v = sessionStorage.getItem(key); if (v !== null) return v === "1"; }
    return initial;
  });
  const toggle = () => setOpen((o) => { if (key) sessionStorage.setItem(key, o ? "0" : "1"); return !o; });
  return (
    <section className={`exp ${flat ? "flat" : ""}`}>
      <div className="exp-head" onClick={toggle} role="button" aria-expanded={open} tabIndex={0}
           onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggle(); } }}>
        <span className="exp-toggle" aria-hidden="true">{open ? "−" : "+"}</span>
        <span className="exp-title">{title}</span>
        {sub && <span className="exp-sub">{sub}</span>}
        <span className="grow" />
        {right && <span onClick={(e) => e.stopPropagation()}>{right}</span>}
      </div>
      {open && <div className="exp-body">{children}</div>}
    </section>
  );
}

export function Segmented({ value, onChange, options }) {
  return (
    <div className="seg" role="tablist">
      {options.map((o) => (
        <button key={o.value} role="tab" aria-selected={value === o.value} className={value === o.value ? "on" : ""}
                onClick={() => onChange(o.value)}>
          {o.label}{o.count !== undefined && <span className="n">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Switch({ on, onChange, label }) {
  return <button type="button" role="switch" aria-checked={on} aria-label={label} className={`switch ${on ? "on" : ""}`} onClick={() => onChange(!on)} />;
}

export function PolicyBlock({ statements }) {
  const re = /('[^']*')|\b(Allow|any-user|to|in|where|all|compartment id|tenancy|before)\b/g;
  return (
    <div className="copybox"><CopyIcon text={statements.join("\n")} label="IAM policy" />
    <pre className="code">
      {statements.map((s, i) => {
        const out = []; let last = 0, m;
        while ((m = re.exec(s))) {
          if (m.index > last) out.push(s.slice(last, m.index));
          out.push(<span key={m.index} className={m[1] ? "str" : "kw"}>{m[0]}</span>);
          last = re.lastIndex;
        }
        out.push(s.slice(last));
        return <span key={i}>{i ? "\n\n" : ""}{out}</span>;
      })}
    </pre></div>
  );
}

export function CopyIcon({ text, label }) {
  const [done, setDone] = useState(false);
  const { toast } = useApp();
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1600); }
    catch { toast("Clipboard blocked – select the text and copy manually.", "bad"); }
  };
  const description = done ? "Copied" : `Copy ${label}`;
  return <button type="button" className="copy-icon" title={description} aria-label={description} onClick={copy}>
    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true">
      {done ? <path d="m4 12 5 5L20 6" /> : <><rect x="8" y="8" width="12" height="13" rx="2" /><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3" /></>}
    </svg>
  </button>;
}

export function RegionList({ regions }) {
  if (!regions?.length) return "Legacy grant scope";
  if (regions.length <= 3) return regions.join(", ");
  return <details className="region-list" onClick={event => event.stopPropagation()}>
    <summary>{regions.length} regions</summary>
    {regions.join(", ")}
  </details>;
}

export function CopyBox({ text, label }) {
  return <div className="copybox"><CopyIcon text={text} label={label} /><pre className="code">{text}</pre></div>;
}

export function Modal({ title, sub, onClose, children }) {
  const dialog = useRef(null);
  useEffect(() => {
    const node = dialog.current;
    node.showModal();
    return () => node.close();
  }, []);
  return (
    <dialog ref={dialog} className="modal-bg" aria-label={typeof title === "string" ? title : "Dialog"}
      onCancel={e => { e.preventDefault(); onClose(); }}
      onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal">
        <div className="modal-head">
          <div><h2>{title}</h2>{sub && <div className="small muted">{sub}</div>}</div>
          <button type="button" className="dialog-close" onClick={onClose} aria-label="Close"><svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><path d="m5 5 10 10M15 5 5 15" fill="none" stroke="currentColor" strokeWidth="2" /></svg></button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </dialog>
  );
}

export const Loading = () => <div className="center"><div className="spinner" /></div>;

export function PageHead({ title, sub, crumb, children }) {
  return (
    <div className="page-head">
      <div>{crumb && <div className="crumb">{crumb}</div>}<h1>{title}</h1>{sub && <p>{sub}</p>}</div>
      {children && <div className="row">{children}</div>}
    </div>
  );
}

export const EVENT_LABELS = {
  "request.created": "Request submitted", "request.approved": "Approved", "request.denied": "Denied",
  "request.approval_recorded": "Approval recorded", "request.cancelled": "Cancelled",
  "request.duration_reduced": "Duration reduced by approver", "request.approval_timeout": "Expired without decision",
  "grant.provisioned": "IAM policy created (RPST-bound)", "grant.provision_failed": "Provisioning failed",
  "grant.expired": "Access expired – policy deleted", "grant.revoked": "Access revoked – policy deleted",
  "credentials.retrieved": "Credentials retrieved", "credentials.denied_not_owner": "Blocked: non-owner retrieval",
  "credentials.limit_reached": "Blocked: retrieval limit", "decision.blocked_self_approval": "Blocked: self-approval",
  "auth.login": "Signed in", "auth.logout": "Signed out", "auth.failed": "Sign-in failed",
  "settings.updated": "Guardrail settings changed", "compartments.synced": "Compartments synced from OCI",
  "compartment.updated": "Compartment availability changed",
};
export const eventLabel = (t) => EVENT_LABELS[t] || t;

export function useExpiryClock(dates) {
  const next = Math.min(...(dates || []).map(Date.parse).filter(time => time > Date.now()));
  const [, tick] = useState(0);
  useEffect(() => {
    if (!Number.isFinite(next)) return;
    const timer = setTimeout(() => tick(n => n + 1), Math.max(0, next - Date.now() + 1));
    return () => clearTimeout(timer);
  }, [next]);
  return Date.now();
}
