import RevokeAccess from "../components/RevokeAccess";
import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api";
import { Countdown, Expander, Loading, PageHead, Perms, RegionList, RiskPill, Segmented, Switch, ago, fmtDate, useApp, useLive } from "../ui";

import AdminOverview from "./AdminOverview";
import Requests from "./Requests";
import Audit from "./Audit";

export default function Admin() {
  const { me } = useApp();
  const location = useLocation();
  const navigate = useNavigate();
  const [storedTab, setTab] = useState(() => sessionStorage.getItem("cb.admin.tab") || "overview");
  const tab = location.pathname.endsWith("/guardrails") ? "settings" : storedTab;
  const pick = (t) => { navigate(t === "settings" ? "/admin/guardrails" : "/admin"); setTab(t); sessionStorage.setItem("cb.admin.tab", t); };
  return (
    <>
      <PageHead title="Administration" sub="Compartments, live grants, guardrails and integrity of the transaction log." />
      <div className="toolbar">
        <Segmented value={tab} onChange={pick} options={[
          { value: "overview", label: "Overview" }, { value: "requests", label: "Requests" }, { value: "audit", label: "Audit log" },
          { value: "compartments", label: "Compartments" }, { value: "grants", label: "Active grants" },
          { value: "settings", label: "Guardrails" }, { value: "integrity", label: "Integrity" }]} />
      </div>
      {tab === "overview" && <AdminOverview me={me} embedded />}
      {tab === "requests" && <Requests adminView />}
      {tab === "audit" && <Audit adminView />}
      {tab === "compartments" && <Compartments />}
      {tab === "grants" && <Grants />}
      {tab === "settings" && <><Capacity /><Settings /></>}
      {tab === "integrity" && <Integrity />}
    </>
  );
}

function Compartments() {
  const { toast } = useApp();
  const { data, reload, setData } = useLive("api/admin/compartments", { interval: 0 });
  const [q, setQ] = useState("");
  const [show, setShow] = useState("all");
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(() => new Set());
  const items = data?.items || [];
  useEffect(() => { if (items.length && open.size === 0) setOpen(new Set(items.filter((c) => c.path.split(" / ").length <= 2).map((c) => c.path))); }, [items.length]); // eslint-disable-line

  const sync = async () => {
    setBusy(true);
    try { const r = await api("api/admin/compartments/sync", { method: "POST" }); toast(`Synced ${r.total} compartments from OCI (+${r.added} / ~${r.updated} / −${r.removed})`, "ok"); reload(); }
    catch (e) { toast(e.message, "bad"); } finally { setBusy(false); }
  };
  const update = async (c, patch) => {
    try {
      const d = await api(`api/admin/compartments/${encodeURIComponent(c.id)}`, { method: "PATCH", body: patch });
      setData({ ...data, items: items.map((x) => (x.id === c.id ? { ...x, ...d } : x)) });
    } catch (e) { toast(e.message, "bad"); }
  };
  const setMany = async (list, requestable) => { for (const c of list) await update(c, { requestable }); toast(`${list.length} compartment(s) ${requestable ? "enabled" : "disabled"}`, "ok"); };

  const byPath = useMemo(() => new Set(items.map((c) => c.path)), [items]);
  const kids = (c) => items.filter((x) => x.path.startsWith(c.path + " / ") && x.path.split(" / ").length === c.path.split(" / ").length + 1);
  const visible = items.filter((c) => {
    if (show === "on" && (!c.requestable || c.blocked)) return false;
    if (show === "off" && c.requestable && !c.blocked) return false;
    if (q) return c.path.toLowerCase().includes(q.toLowerCase());
    const parts = c.path.split(" / ");
    for (let i = 1; i < parts.length; i++) { const anc = parts.slice(0, i).join(" / "); if (byPath.has(anc) && !open.has(anc)) return false; }
    return true;
  });
  if (!data) return <Loading />;
  const on = items.filter((c) => c.requestable && !c.blocked).length;
  return (
    <div className="col">
      <div className="grid g3">
        <div className="card stat"><div className="k">Compartments discovered</div><div className="v">{items.length}</div><div className="s">via IAM list_compartments using the Function's RPST</div></div>
        <div className="card stat"><div className="k">Requestable</div><div className="v">{on}</div><div className="s">{items.length - on} hidden from requesters</div></div>
        <div className="card stat"><div className="k">Last sync</div><div className="v" style={{ fontSize: 18 }}>{data.last_sync ? ago(data.last_sync.at) : "never"}</div><div className="s">{data.last_sync ? `by ${data.last_sync.by} · auto-sync hourly` : ""}</div></div>
      </div>
      <div className="toolbar" style={{ margin: 0 }}>
        <input className="input" style={{ maxWidth: 360 }} aria-label="Filter compartments" placeholder="Filter compartments…" value={q} onChange={(e) => setQ(e.target.value)} />
        <Segmented value={show} onChange={setShow} options={[{ value: "all", label: "All" }, { value: "on", label: "Requestable" }, { value: "off", label: "Hidden" }]} />
        {q && <span className="chip">Path: <b>{q}</b><button onClick={() => setQ("")}>×</button></span>}
        <span className="grow" />
        <button className="btn" onClick={() => setMany(visible.filter((c) => !c.is_tenancy && !c.requestable), true)}>Enable shown</button>
        <button className="btn" onClick={() => setMany(visible.filter((c) => c.requestable), false)}>Disable shown</button>
        <button className="btn primary" disabled={busy} onClick={sync}>{busy ? "Syncing…" : "⟳ Sync from OCI"}</button>
      </div>
      <ChainRules items={items} onSaved={reload} />
      <Expander title="Compartment tree" sub="toggle which compartments users can request access to" flat>
        <table className="t">
          <thead><tr><th>Compartment</th><th>Description</th><th>Note for requesters</th><th style={{ width: 110 }}>Requestable</th></tr></thead>
          <tbody>
            {visible.map((c) => {
              const depth = q ? 0 : c.path.split(" / ").length - 1;
              const hasKids = kids(c).length > 0;
              return (
                <tr key={c.id}>
                  <td data-label="Compartment"><div className="row" style={{ paddingLeft: depth * 20 }}>
                    {hasKids && !q ? <button className="exp-toggle" aria-expanded={open.has(c.path)} aria-label={`Subcompartments of ${c.name}`} onClick={() => setOpen((s) => { const n = new Set(s); n.has(c.path) ? n.delete(c.path) : n.add(c.path); return n; })}>{open.has(c.path) ? "−" : "+"}</button> : <span style={{ width: 20 }} />}
                    <div><b>{q ? c.path : c.name}</b>{c.is_tenancy && <span className="chip" style={{ marginLeft: 6 }}>root</span>}<div className="xs faint mono">{c.id.slice(0, 38)}…{c.blocked && <div>Blocked by chain restriction</div>}</div></div>
                  </div></td>
                  <td data-label="Description" className="small muted">{c.description}</td>
                  <td data-label="Note for requesters"><input className="input" aria-label={`Note for ${c.name}`} defaultValue={c.note || ""} placeholder="e.g. prod – change ticket required" onBlur={(e) => e.target.value !== (c.note || "") && update(c, { note: e.target.value })} /></td>
                  <td data-label="Requestable"><Switch on={c.requestable} label={`Requestable ${c.name}`} onChange={(v) => update(c, { requestable: v })} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Expander>
    </div>
  );
}

function ChainRules({ items, onSaved }) {
  const [id, setId] = useState("");
  const scope = items.find((item) => item.id === id);
  return <Expander title="Compartment chain rules">
    <div className="field"><label htmlFor="chain-scope">Chain root</label>
      <select id="chain-scope" value={id} onChange={(e) => setId(e.target.value)}>
        <option value="">Choose a compartment</option>
        {items.map(c => <option key={c.id} value={c.id}>{c.path}</option>)}
      </select>
    </div>
    {scope && <ChainEditor key={scope.id} scope={scope} onSaved={onSaved} />}
  </Expander>;
}

function ChainEditor({ scope, onSaved }) {
  const [emails, setEmails] = useState(scope.managers.join(", "));
  const [restricted, setRestricted] = useState(scope.restricted);
  const [busy, setBusy] = useState(false);
  const { toast } = useApp();
  async function save(e) {
    e.preventDefault();
    setBusy(true);
    try {
      const managers = emails.split(/[,;\s]+/).filter(Boolean);
      await api(`api/admin/compartments/${encodeURIComponent(scope.id)}/chain`, {
        method: "PATCH", body: { managers, restricted }
      });
      await onSaved();
      toast("Chain rules saved", "ok");
    } catch (error) { toast(error.message, "bad"); }
    finally { setBusy(false); }
  }
  return <form className="col" onSubmit={save}>
    <div className="field"><label htmlFor="chain-managers">Managers assigned to this chain</label>
      <textarea id="chain-managers" value={emails} onChange={e => setEmails(e.target.value)} />
      <p className="small muted">Enter approver email addresses separated by commas. Each assignment includes descendants. Select another chain to assign the same manager there.</p>
      <p className="small">Managers including inherited assignments: {scope.effective_managers.join(", ") || "None"}</p>
    </div>
    <label><input type="checkbox" checked={restricted} onChange={e => setRestricted(e.target.checked)} /> Restrict this chain</label>
    <p className="small muted">Blocks new requests and approvals here, in descendants, and at broader scopes that include this chain.</p>
    <div><button className="btn primary" disabled={busy}>{busy ? "Saving…" : "Save chain rules"}</button></div>
  </form>;
}

function Grants() {
  const { toast } = useApp();
  const { data, reload } = useLive("api/admin/grants", { interval: 15000 });
  const nav = useNavigate();
  if (!data) return <Loading />;
  return (
    <Expander title="Active grants" sub={`${data.length} live IAM policies created by the broker`} flat>
      {data.length ? (
        <table className="t">
          <thead><tr><th>Request</th><th>User</th><th>Access</th><th>Risk</th><th>Policy</th><th>Ends in</th><th /></tr></thead>
          <tbody>
            {data.map((r) => (
              <tr key={r.id} className="click" onClick={() => nav(`/approvals/${r.id}`)}>
                <td data-label="Request" className="mono"><Link onClick={e => e.stopPropagation()} to={`/approvals/${r.id}`}>{r.id}</Link></td><td data-label="User">{r.requester_email}</td>
                <td data-label="Access"><Perms list={r.permissions} max={3} /><div className="small faint">{r.compartment_path}</div><div className="small muted"><RegionList regions={r.regions} /></div></td>
                <td data-label="Risk"><RiskPill r={r.risk} /></td><td data-label="Policy" className="mono small">{r.grant?.policy_name || "Provisioning"}</td>
                <td data-label="Ends in">{r.grant ? <Countdown until={r.grant.expires_at} /> : "Pending"}</td>
                <td><RevokeAccess request={r} onDone={reload} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <div className="empty">No active grants. Zero standing privileges. ✓</div>}
    </Expander>
  );
}

const FIELDS = [
  ["max_duration_hours", "Maximum grant duration (hours)", "number", "The RPST expires within the approved window."],
  ["default_duration_hours", "Default duration (hours)", "number", "Pre-selected on the request form."],
  ["approval_timeout_hours", "Approval window (hours)", "number", "Pending requests expire after this."],
  ["dual_approval_min_risk", "Two approvals from risk level", "select", "Requests at or above this level need 2 approvers."],
  ["credential_retrieval_limit", "Credential retrievals per grant", "number", "Each retrieval is logged and emailed."],
  ["max_active_statements", "Active policy statements across all scopes", "number", "Counts statements in broker-managed grants."],
  ["max_permissions_per_request", "Maximum statements per request", "number", "Choose a whole number from 1 to 25."],
  ["max_active_statements_per_user", "Active statements per user", "quota", "Users at capacity must end an active grant before requesting more access."],
  ["max_statements_per_compartment", "Active statements per compartment", "quota", "Applies separately to each selected compartment."],
  ["max_statements_at_root", "Active statements at tenancy root", "quota", "Counts only grants targeting the root."],
  ["max_active_policies", "Active policies across all users", "number", "Final approval reserves a policy slot. Revocation or expiry frees it."],
  ["max_open_requests_per_user", "Open policies per user", "number", "Pending + active."],
  ["allow_tenancy_scope", "Allow tenancy-wide requests", "bool", "Off is strongly recommended."],
];

function Capacity() {
  const { data, error } = useLive("api/admin/capacity", { interval: 15000 });
  if (error) return <p role="alert">{error.message}</p>;
  if (!data) return <Loading />;
  const full = data.statements >= data.statement_limit || data.policies >= data.policy_limit;
  return <Expander title="Policy capacity" sub="Broker-managed grants">
    <p>{data.policies} of {data.policy_limit} policies in use. {data.statements} of {data.statement_limit} statements in use.</p>
    <table className="t"><thead><tr><th>Scope</th><th>Statements used</th><th>Scope limit</th><th>Available for approval</th></tr></thead>
      <tbody>{data.scopes.map(s => <tr key={s.name}><td data-label="Scope">{s.name}</td><td data-label="Statements used">{s.statements}</td><td data-label="Scope limit">{s.limit}</td>
        <td data-label="Available for approval">{Math.max(0, Math.min(data.policy_limit - data.policies, data.statement_limit - data.statements, s.limit - s.statements))}</td></tr>)}</tbody></table>
    {(full || data.scopes.some(s => s.statements >= s.limit)) && <p role="alert" className="err">Capacity reached. Revoke an active grant in the affected scope before approving more access.</p>}
    <p className="small muted">{data.cleanup ? `Last expiry check: ${fmtDate(data.cleanup.at)}. Grants expired: ${data.cleanup.expired}. Failed cleanups: ${data.cleanup.failures}.` : "Waiting for the first scheduled cleanup report."}</p>
  </Expander>;
}

function Settings() {
  const { toast, reloadMe, mode } = useApp();
  const { data } = useLive("api/admin/settings", { interval: 0 });
  const [v, setV] = useState(null);
  useEffect(() => { if (data) setV(data.values); }, [data]);
  const [saveError, setSaveError] = useState("");
  if (!v) return <Loading />;
  const invalidQuota = FIELDS.some(([k,,type]) => type === "quota" && (!Number.isInteger(v[k]) || v[k] < 1 || v[k] > 100));
  const save = async () => {
    try { setSaveError(""); setV(await api("api/admin/settings", { method: "PUT", body: v })); toast("Guardrails saved and recorded in the audit log", "ok"); reloadMe(); }
    catch (e) { setSaveError(e.message); }
  };
  const changed = JSON.stringify(v) !== JSON.stringify(data.values);
  return (
    <Expander title="Guardrails" sub="stored in NoSQL, applied immediately to new requests" flat>
      <div style={{ padding: 16 }}>
        <div className="grid g2">
          {FIELDS.map(([k, label, type, hint]) => (
            <div className="field" key={k}><label>{label}</label>
              {type === "quota" && <div className="row">
                <input aria-label={label + " slider"} type="range" min="1" max="100" value={v[k] || 1} onChange={e => setV({...v,[k]: Number(e.target.value)})} />
                <input aria-label={label} className="input" style={{width:80}} type="number" min="1" max="100" value={v[k]} onChange={e => setV({...v,[k]: e.target.value === "" ? "" : Number(e.target.value)})} />
              </div>}
              {type === "number" && <input aria-label={label} className="input" type="number" value={v[k]} onChange={(e) => setV({ ...v, [k]: Number(e.target.value) })} />}
              {type === "select" && <select aria-label={label} value={v[k]} onChange={(e) => setV({ ...v, [k]: e.target.value })}>{["low", "medium", "high", "critical", ...(mode === "dev" ? ["never"] : [])].map((x) => <option key={x}>{x}</option>)}</select>}
              {type === "bool" && <div><Switch on={v[k]} label={label} onChange={(x) => setV({ ...v, [k]: x })} /></div>}
              <div className="hint">{hint} Default: {String(data.defaults[k])}</div>
            </div>
          ))}
        </div>
        <div className="row wrap" style={{ marginTop: 14 }}>
          {invalidQuota && <p role="alert">Enter a whole number from 1 to 100 for each statement limit.</p>}
          {saveError && <p role="alert">{saveError}</p>}
          <button className="btn primary" disabled={!changed || invalidQuota} onClick={save}>Save guardrails</button>
          <button className="btn" disabled={!changed} onClick={() => setV(data.values)}>Discard</button>
        </div>
      </div>
    </Expander>
  );
}

function Integrity() {
  const { toast } = useApp();
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState(false);
  const run = async (count) => {
    setBusy(true);
    try { setRes(await api(`api/admin/audit/verify?count=${count}`)); } catch (e) { toast(e.message, "bad"); } finally { setBusy(false); }
  };
  useEffect(() => { run(500); }, []); // eslint-disable-line
  return (
    <div className="col">
      <div className="card pad">
        <div className="row wrap">
          <div className="grow"><h2>WORM transaction log</h2>
            <div className="small muted">Every transaction is an immutable object <span className="mono">chain/&lt;seq&gt;.json</span> in a retention-locked bucket, linked by SHA-256 hash to its predecessor. The sweeper Function re-verifies the tail every run.</div></div>
          <button className="btn" disabled={busy} onClick={() => run(500)}>Verify last 500</button>
          <button className="btn primary" disabled={busy} onClick={() => run(5000)}>Verify last 5,000</button>
        </div>
        {res && (
          <div className={`banner ${res.ok ? "ok" : "bad"}`} style={{ marginTop: 14, marginBottom: 0 }}>
            <div className="grow"><h2>{res.ok ? "✓ Chain intact" : `✕ ${res.problems.length} integrity problem(s)`}</h2>
              <div className="small muted">Checked {res.checked} events (#{res.from_seq} → #{res.to_seq}) · head hash <span className="mono">{res.head_hash?.slice(0, 24)}…</span> · {fmtDate(new Date())}</div></div>
          </div>
        )}
      </div>
      {res && !res.ok && (
        <Expander title="Problems" sub={`${res.problems.length}`}>
          <table className="t"><thead><tr><th>Seq</th><th>Problem</th></tr></thead>
            <tbody>{res.problems.map((p) => <tr key={p.seq + p.problem}><td data-label="Seq" className="mono">#{p.seq}</td><td data-label="Problem">{p.problem}</td></tr>)}</tbody></table>
        </Expander>
      )}
    </div>
  );
}
