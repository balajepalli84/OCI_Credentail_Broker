import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { Modal, fmtDate, useApp } from "../ui";

export default function ExtendAccess({ request }) {
  const [open, setOpen] = useState(false);
  const [hours, setHours] = useState(1);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { limits, refreshStats } = useApp();
  const nav = useNavigate();
  const end = Date.parse(request.grant.expires_at) + Number(hours) * 3600000;
  const tooLong = end > Date.now() + limits.max_duration_hours * 3600000;
  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await api(`api/requests/${request.id}/extensions`, { method: "POST", body: { additional_hours: Number(hours), justification: reason.trim() } });
      refreshStats();
      setOpen(false);
      nav(`/requests/${res.id}`);
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <><button className="btn" onClick={() => setOpen(true)}>Request extension</button>
    {open && <Modal title="Request an extension" onClose={() => !busy && setOpen(false)}>
      <form className="col" onSubmit={submit}>
        <p>Keep the permissions and scope of {request.id}. On approval, the broker ends the old grant. Generate and install the replacement credentials under your existing profile.</p>
        <label className="field">Additional hours<input className="input" type="number" required min="1" max={limits.max_duration_hours} value={hours} onChange={e => setHours(e.target.value)} /></label>
        <p>Requested end time: {fmtDate(end)}</p>
        <label className="field">Reason for extension<textarea required minLength={15} maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)} /></label>
        {reason.trim().length < 15 && <span className="hint">Enter at least 15 characters explaining why you need more time.</span>}
        {tooLong && <p role="alert">The new end time must be within {limits.max_duration_hours} hours of now.</p>}
        {error && <p className="err" role="alert">{error}</p>}
        <button className="btn primary" disabled={busy || tooLong || reason.trim().length < 15}>Submit extension for approval</button>
      </form></Modal>}</>;
}
