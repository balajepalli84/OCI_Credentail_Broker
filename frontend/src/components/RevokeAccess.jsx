import { useState } from "react";
import { api } from "../api";
import { Modal, useApp } from "../ui";

export default function RevokeAccess({ request, onDone, owner = false }) {
  const { toast } = useApp();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const label = owner ? "End access" : "Revoke access";
  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api(`api/requests/${request.id}/revoke`, { method: "POST", body: { reason: owner ? "Ended early by requester" : reason.trim() } });
      setOpen(false);
      toast("Access ended. The IAM policy was deleted.", "ok");
      onDone();
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <div onClick={e => e.stopPropagation()}>
    <button className="btn danger sm" disabled={!request.grant} onClick={() => { setReason(""); setError(""); setOpen(true); }}>{label}</button>
    {open && <Modal title={label} onClose={() => !busy && setOpen(false)}>
      <form className="col" onSubmit={submit}>
        <p>Ending {request.id} deletes the IAM policy for {request.requester_email} in {request.compartment_path}.</p>
        {!owner && <label className="field">Reason for revocation<textarea autoFocus required minLength={3} maxLength={500} value={reason} onChange={e => setReason(e.target.value)} /></label>}
        {error && <p role="alert" className="err">{error}</p>}
        <div className="row"><button type="button" className="btn" disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
          <button className="btn danger" disabled={busy || (!owner && reason.trim().length < 3)}>{busy ? "Ending access..." : label}</button></div>
      </form>
    </Modal>}
  </div>;
}
