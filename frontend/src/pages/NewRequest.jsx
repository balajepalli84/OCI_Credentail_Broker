import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { RegionList, Expander, Loading, PageHead, PolicyBlock, RiskPill, Segmented, useApp, useLive } from "../ui";

import ScopePicker from "../components/ScopePicker";
import PermissionPicker from "../components/PermissionPicker";

export default function NewRequest() {
  const { me, limits, toast, refreshStats } = useApp();
  const subscriptions = useLive("api/regions", { interval: 0 });
  const [regions, setRegions] = useState([]);
  const [filter, setFilter] = useState("");
  const choices = subscriptions.data?.regions || [];
  const defaultRegion = regions.includes(subscriptions.data?.home) ? subscriptions.data.home : regions[0];
  const catalog = useLive("api/catalog", { interval: 0 });
  const compartments = useLive("api/compartments", { interval: 0 });
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [compartmentId, setCompartmentId] = useState(params.get("compartment") || "");
  const [customPermissions, setPermissions] = useState([]);
  const [mode, setMode] = useState("custom");
  const [roleId, setRoleId] = useState("");
  const roles = catalog.data?.roles || [];
  const role = roles.find(item => item.id === roleId);
  const permissions = mode === "role" ? role?.permissions || [] : customPermissions;
  const [duration, setDuration] = useState(limits.default_duration_hours || 2);
  const [justification, setJustification] = useState("");
  const [ticket, setTicket] = useState("");
  const [review, setReview] = useState(null);
  const [previewAttempt, setPreviewAttempt] = useState(0);
  const [submitError, setSubmitError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const maxDuration = limits.max_duration_hours;
  const templates = catalog.data?.templates;
  const templateId = params.get("template");
  const cloneId = params.get("clone");

  useEffect(() => {
    const template = templates?.find(({ id }) => id === templateId);
    if (template) {
      setPermissions(template.permissions);
      setDuration(Math.min(template.duration_hours, maxDuration));
    }
  }, [templates, templateId, maxDuration]);

  useEffect(() => {
    if (!cloneId) return;
    let current = true;
    api(`api/requests/${cloneId}`).then((request) => {
      if (!current) return;
      if (request.requester_email.toLowerCase() !== me.email.toLowerCase()) throw new Error("Choose one of your own requests to request access again.");
      setCompartmentId(request.compartment_id);
      setPermissions(request.permissions);
      setDuration(Math.min(request.duration_hours, maxDuration));
      setTicket(request.ticket || "");
    }).catch((error) => { if (current) toast(error.message, "bad"); });
    return () => { current = false; };
  }, [cloneId, maxDuration, toast, me.email]);

  const scopes = compartments.data || [];
  const scope = scopes.find(({ id }) => id === compartmentId)
    || (!compartmentId && scopes.length === 1 && !scopes[0].is_tenancy ? scopes[0] : null);
  const access = { regions, compartment_id: scope?.id, permissions, duration_hours: duration };
  const overLimit = permissions.length > limits.max_permissions;
  const previewInput = regions.length && scope && !overLimit && permissions.length && permissions.every(p=>p.resource) ? JSON.stringify(access) : "";
  const preview = review?.key === previewInput ? review.data : null;
  const previewError = review?.key === previewInput ? review.error : null;

  useEffect(() => {
    if (!previewInput) return;
    let current = true;
    const timer = setTimeout(() => {
      api("api/policy/preview", {
        method: "POST",
        body: { ...JSON.parse(previewInput), justification: "Policy preview only" },
      }).then((data) => {
        if (!data?.preview_token || !data?.statements?.length) {
          throw new Error("The broker returned an incomplete policy preview.");
        }
        if (current) setReview({ key: previewInput, data });
      }).catch((error) => {
        if (current) setReview({ key: previewInput, error: error.message });
      });
    }, 200);
    return () => { current = false; clearTimeout(timer); };
  }, [previewInput, previewAttempt]);

  const retryPreview = () => {
    setReview(null);
    setPreviewAttempt((attempt) => attempt + 1);
  };

  const missingCharacters = Math.max(0, 15 - justification.trim().length);
  const missing = [];
  if (!regions.length) missing.push("Select at least one region.");
  if (!permissions.length || permissions.some(p=>!p.resource)) missing.push(mode === "role" ? "Choose a predefined role." : "Choose an OCI service and resource for each statement.");
  if (overLimit) missing.push(`This request exceeds the limit of ${limits.max_permissions} statements.`);
  if (new Set(permissions.map(p=>p.verb + "/" + p.resource)).size < permissions.length) missing.push("Remove duplicate statements.");
  if (!scope) missing.push("Choose a compartment or tenancy root.");
  if (missingCharacters) missing.push(`Add ${missingCharacters} more character${missingCharacters === 1 ? "" : "s"} to the business justification.`);
  const ready = Boolean(preview) && !missing.length;

  const submit = async (event) => {
    event.preventDefault();
    if (!ready || submitting) return;
    setSubmitError("");
    setSubmitting(true);
    try {
      const request = await api("api/requests", {
        method: "POST",
        body: { ...access, preview_token: preview.preview_token, justification: justification.trim(), ticket: ticket.trim() || null },
      });
      toast("Request submitted for approval.", "ok");
      refreshStats();
      navigate(`/requests/${request.id}`);
    } catch (error) {
      setSubmitError(error.message);
      setSubmitting(false);
    }
  };

  const loadError = catalog.error || compartments.error || subscriptions.error;
  if (loadError) return (
    <section className="card pad" role="alert">
      <h2>{subscriptions.error ? "Regions could not load" : catalog.error ? "Permissions could not load" : "Compartments could not load"}</h2>
      <p>{loadError.message}</p>
      <button type="button" className="btn" onClick={() => {
        if (subscriptions.error) subscriptions.reload();
        if (catalog.error) catalog.reload();
        if (compartments.error) compartments.reload();
      }}>Try again</button>
    </section>
  );
  if (!catalog.data || !compartments.data || !subscriptions.data) return <Loading />;
  const durations = [...new Set([1, 2, 4, 8, 12, maxDuration, duration])]
    .filter((hours) => hours <= maxDuration).sort((first, second) => first - second);

  return (
    <>
      <PageHead title="Request elevated access" sub="Choose the permissions and scope your work requires." />
      <form className="wizard request-layout" onSubmit={submit}>
        <div className="col">
          <section className="card request-section">
            <h2>Permissions</h2>
            {roles.length > 0 && <Segmented value={mode} onChange={setMode} options={[
              { value: "custom", label: "Custom policies" },
              { value: "role", label: "Predefined role" },
            ]} />}
            {mode === "role" ? <>
              <label className="field">Role
                <select value={roleId} onChange={event => setRoleId(event.target.value)}>
                  <option value="">Choose a role</option>
                  {roles.map(item => {
                    const disabled = item.permissions.length > limits.max_permissions;
                    return <option key={item.id} value={item.id} disabled={disabled}>
                      {item.name} ({item.permissions.length} statements){disabled ? " — exceeds request limit" : ""}
                    </option>;
                  })}
                </select>
              </label>
              {role && <>
                <p>{role.description}</p>
                <div className="row wrap">{permissions.map(({verb, resource}) =>
                  <code key={resource + verb}>{verb} {resource}</code>)}</div>
              </>}
            </> : <PermissionPicker catalog={catalog.data} limit={limits.max_permissions} permissions={permissions} onChange={setPermissions} />}
          </section>
          <section className="card request-section">
            <h2>Scope</h2>
            <ScopePicker items={compartments.data} selected={scope} onChange={setCompartmentId} />
          </section>
          <section className="card request-section">
            <h2 id="region-heading">Regions (required)</h2>
            <div className="row">
              <strong className="grow" aria-live="polite">{regions.length} of {choices.length} selected</strong>
              <button type="button" className="btn sm" onClick={() => setRegions(choices)}>Select all</button>
              <button type="button" className="btn sm" onClick={() => setRegions([])}>Clear</button>
            </div>
            <input className="input" type="search" aria-label="Filter subscribed regions" placeholder="Filter subscribed regions" value={filter} onChange={e => setFilter(e.target.value)} />
            <div className="region-options" role="group" aria-labelledby="region-heading">
              {choices.filter(r => r.includes(filter.trim().toLowerCase())).map(r =>
                <label key={r}><input type="checkbox" checked={regions.includes(r)}
                  onChange={e => setRegions(e.target.checked ? [...regions, r] : regions.filter(x => x !== r))} />
                  {r}{r === subscriptions.data.home && <span className="chip">Home</span>}</label>)}
              {!choices.some(r => r.includes(filter.trim().toLowerCase())) && <p>No matching regions.</p>}
            </div>
            <p className="small muted">Select all includes every currently subscribed region, even when filtering. Future subscriptions require a new request.</p>
          </section>
          <section className="card request-section">
            <h2>Request details</h2>
            <label className="field">Access window
              <select value={duration} onChange={(event) => setDuration(Number(event.target.value))}>
                {durations.map((hours) => <option key={hours} value={hours}>{hours} {hours === 1 ? "hour" : "hours"}</option>)}
              </select>
            </label>
            <p className="small muted">The window starts at preview. Access begins on approval and ends at the time shown.</p>
            <label className="field">Business justification
              <textarea required minLength={15} maxLength={1000} value={justification}
                onChange={(event) => setJustification(event.target.value)}
                placeholder="Describe the work and why it needs elevated access." />
              <span className="hint">At least 15 characters.</span>
            </label>
            <label className="field">Ticket or change reference (optional)
              <input className="input" maxLength={64} value={ticket} onChange={(event) => setTicket(event.target.value)} />
            </label>
          </section>
          {preview && <Expander title="Preview IAM policy" open><PolicyBlock statements={preview.statements} /></Expander>}
        </div>

        <aside className="col sticky">
          <section className="card request-section request-review">
            <h2>Review request</h2>
            <dl className="kv">
              {mode === "role" && role && <><dt>Role</dt><dd>{role.name}</dd></>}
              <dt>Permissions</dt><dd>{permissions.length ? permissions.map((p,i)=><div key={i}>{p.verb} {p.resource || "(choose a resource)"}</div>) : "Choose a permission"}</dd>
              <dt>Scope</dt><dd>{scope?.path || "Choose a scope"}</dd>
              <dt>Regions</dt><dd>{regions.length ? <RegionList regions={regions} /> : "Choose at least one"}</dd>
              <dt>CLI default</dt><dd>{defaultRegion || "Select a region"}</dd>
              <dt>IAM statements</dt><dd>{preview?.statements.length ?? (regions.length ? permissions.length : 0)}</dd>
              <dt>Window</dt><dd>{duration} {duration === 1 ? "hour" : "hours"}</dd>
              {preview && <><dt>Access ends</dt><dd>{new Date(preview.expires_at).toLocaleString()}</dd></>}
              {preview && <><dt>Approval</dt><dd>{preview.required_approvals === 1 ? "One approver" : "Manager then admin"}</dd>
                <dt>Risk</dt><dd><RiskPill r={preview.risk} /></dd></>}
            </dl>
            {preview?.risk_reasons?.length > 0 && <p className="small muted">{preview.risk_reasons.join(". ")}.</p>}
            {missing.length > 0 && <ul className="small muted" id="submission-requirements" aria-live="polite">
              {missing.map((reason) => <li key={reason}>{reason}</li>)}
            </ul>}
            {previewError && <div className="err" role="alert">
              {previewError} <button type="button" className="btn link" onClick={retryPreview}>Retry preview</button>
            </div>}
            {previewInput && !preview && !previewError && <p className="small muted" role="status">Checking permissions…</p>}
            {submitError && <p role="alert" className="err">{submitError}</p>}
            <button className="btn primary lg" type="submit" disabled={!ready || submitting} aria-describedby={missing.length ? "submission-requirements" : undefined}>
              {submitting ? "Submitting…" : "Submit for approval"}
            </button>
            <p className="small muted">Track the decision and get your credentials in My requests.</p>
          </section>

        </aside>
      </form>
    </>
  );
}
