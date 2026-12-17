import { useEffect, useRef, useState } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api";
import { initials, StatusPill, useApp } from "../ui";
import "./navigation.css";

export default function TopBar() {
  const { me, mode, stats } = useApp();
  const [expanded, setExpanded] = useState(false);
  const location = useLocation();
  const trigger = useRef(null);
  useEffect(() => { setExpanded(false); }, [location]);
  const nav = [
    ["/", "Overview", true],
    ["/new", "Request access", true],
    ["/requests", "My requests", true],
    ["/approvals", "Approvals", me.is_approver || me.is_admin, stats.awaiting_me],
    ["/audit", "Audit", me.is_approver || me.is_admin],
    ["/admin", "Admin", me.is_admin],
    ["/mailbox", "Dev mailbox", mode === "dev"],
  ];
  return (
    <header className="topbar" onKeyDown={e => {
      if (e.key === "Escape" && expanded) { setExpanded(false); trigger.current.focus(); }
    }}>
      <div className="topbar-in">
        <NavLink to="/" className="brand"><img src="./oracle-mark.svg" alt="" />OCI Credential Broker</NavLink>
        <button type="button" ref={trigger} className="nav-trigger" aria-controls="navigation"
          aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{expanded ? "Close" : "Menu"}</button>
        <div className="nav-panel" id="navigation" data-open={expanded}>
        <nav className="nav" aria-label="Main navigation">
          {nav.filter((n) => n[2]).map(([to, label, , badge]) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => (isActive ? "active" : "")}>
              <span className="lbl">{label}</span>{badge ? <span className="badge">{badge}</span> : null}
            </NavLink>
          ))}
        </nav>
        <GlobalSearch />
        </div>
        <UserMenu />
      </div>
    </header>
  );
}

function GlobalSearch() {
  const [q, setQ] = useState("");
  const [res, setRes] = useState(null);
  const [open, setOpen] = useState(false);
  const nav = useNavigate();
  const loc = useLocation();
  const timer = useRef(null);
  useEffect(() => { setOpen(false); setQ(""); }, [loc.pathname]);
  useEffect(() => {
    clearTimeout(timer.current);
    if (q.trim().length < 2) { setRes(null); return undefined; }
    timer.current = setTimeout(() => api(`api/search?q=${encodeURIComponent(q.trim())}`).then(setRes).catch(() => {}), 220);
    return () => clearTimeout(timer.current);
  }, [q]);
  return (
    <div className="search" onBlur={e => {
      if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false);
    }} onKeyDown={e => {
      if (e.key === "Escape" && open) { e.stopPropagation(); setOpen(false); }
    }}>
      <input placeholder="Search requests, users, resources…" value={q}
             onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)}
             aria-label="Global search" />
      {open && res && (
        <div className="search-pop">
          {!res.requests.length && !res.compartments.length && <div className="empty small">No matches</div>}
          {res.requests.length > 0 && <div className="grp">Requests</div>}
          {res.requests.map((r) => (
            <button key={r.id} onClick={() => nav(`/requests/${r.id}`)}>
              <div className="row"><span className="mono">{r.id}</span><StatusPill s={r.status} /><span className="grow small faint">{r.requester_email}</span></div>
              <div className="small muted">{r.permissions.map((p) => `${p.verb} ${p.resource}`).join(", ")} · {r.compartment_path}</div>
            </button>
          ))}
          {res.compartments.length > 0 && <div className="grp">Request access in compartment</div>}
          {res.compartments.map((c) => (
            <button key={c.id} onClick={() => nav(`/new?compartment=${encodeURIComponent(c.id)}`)}>
              <div>{c.path}</div><div className="xs faint">{c.description}</div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function UserMenu() {
  const { me, toast, reloadMe } = useApp();
  const [open, setOpen] = useState(false);
  const logout = async () => {
    try {
      const result = await api("auth/logout", { method: "POST" });
      await reloadMe();
      window.location.replace(result.redirect || "./#/login");
    } catch (error) {
      toast(`Sign-out failed. ${error.message}`, "bad");
    }
  };
  const roles = [me.is_admin && "Admin", me.is_approver && "Approver", "Requester"].filter(Boolean);
  return (
    <div className="usermenu" onBlur={e => {
      if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false);
    }} onKeyDown={e => {
      if (e.key === "Escape") { setOpen(false); e.currentTarget.querySelector("button").focus(); }
    }}>
      <button className="avatar" onClick={() => setOpen((o) => !o)} aria-label="Account menu" aria-expanded={open} title={me.email}>{initials(me.name)}</button>
      {open && (
        <div className="menu">
          <div className="who"><div style={{ fontWeight: 650 }}>{me.name}</div><div className="small faint">{me.email}</div>
            <div className="xs muted" style={{ marginTop: 4 }}>{roles.join(" · ")}</div></div>
          <button onClick={logout}>Sign out</button>
        </div>
      )}
    </div>
  );
}
