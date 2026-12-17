import { useState } from "react";
import { api } from "../api";
import { useExpiryClock, CopyBox, CopyIcon, Countdown, Expander, Modal, Segmented, fmtDate } from "../ui";

export default function CredentialsModal({ request, onClose }) {
  const [credentials, setCredentials] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [tab, setTab] = useState(navigator.userAgent.includes("Windows") ? "powershell" : "bash");

  const ended = useExpiryClock([request.grant?.expires_at]) >= Date.parse(request.grant?.expires_at);
  const retrieve = async () => {
    setBusy(true);
    setError("");
    try {
      setCredentials(await api(`api/requests/${request.id}/credentials`, { method: "POST" }));
    } catch (failure) {
      setError(failure.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="OCI CLI credentials" onClose={onClose}
      sub={ended ? "Access has ended" : request.grant?.expires_at && <>Approved access ends in <Countdown until={request.grant.expires_at} /></>}>
      {ended ? <p>This grant has expired. Submit a new request to generate credentials.</p> : !credentials ? (
        <div className="col">
          {request.regions?.length > 0 && <p>Approved regions: {request.regions.join(", ")}</p>}
          <p>Generate a short-lived resource principal session token (RPST) for your approved access.</p>
          <div className="row">
            <button className="btn primary" type="button" disabled={busy} onClick={retrieve}>
              {busy ? "Generating…" : "Generate credentials"}
            </button>
          </div>
          {error && <p className="err" role="alert">{error}</p>}
        </div>
      ) : (
        <div className="col credential-panel">
          <p>The CLI profile defaults to <strong>{credentials.region}</strong>. Use <code>--region</code> to target another approved region.</p>
          <dl className="kv">
            <dt>Request ID claim</dt><dd><code>var_ext_request_id</code> = {credentials.claims.var_ext_request_id}</dd>
            <dt>CLI profile</dt><dd className="mono">{credentials.profile}</dd>
            {credentials.token_expires_at && <><dt>Token expires</dt><dd>{fmtDate(credentials.token_expires_at)}</dd></>}
          </dl>
          <p className="muted">Copy the setup command into your terminal. It replaces the local token and key for your broker profile. If you have several grants, the profile uses the one you installed most recently.</p>
          <div className="row wrap">
            <Segmented value={tab} onChange={setTab} options={[
              { value: "bash", label: "macOS / Linux" }, { value: "powershell", label: "PowerShell" }]} />
            <CopyIcon key={tab} text={credentials[tab]} label="setup command" />
          </div>
          {error && <p className="err" role="alert">{error}</p>}
          <SecretCopy key={tab} title="Show setup command" label="setup command" value={credentials[tab]} />
          <Expander title="RPST claims" open={false}>
            <pre className="code">{JSON.stringify(credentials.claims, null, 2)}</pre>
          </Expander>
          <button className="btn" type="button" onClick={() => {
            const file = URL.createObjectURL(new Blob([credentials.private_key_pem], { type: "application/x-pem-file" }));
            const link = document.createElement("a");
            link.href = file;
            link.download = "oci_api_key.pem";
            link.click();
            setTimeout(() => URL.revokeObjectURL(file), 1000);
          }}>Download private key (.pem)</button>
          <details className="credential-detail">
            <summary>Use the security token manually</summary>
            <div className="col">
              <ol>
                <li>Create <code>~/.oci/sessions/{credentials.profile}/</code> under your home directory.</li>
                <li>Move the downloaded key there as <code>oci_api_key.pem</code>. Save the session token below as plain text in a file named <code>token</code>. Restrict both files to your user account.</li>
                <li>Add the profile below to <code>~/.oci/config</code>.</li>
                <li>Run an OCI CLI command allowed by your grant with <code>--profile {credentials.profile} --auth security_token</code> <CopyIcon text={`--profile ${credentials.profile} --auth security_token`} label="CLI profile arguments" />.</li>
              </ol>
              <CopyBox text={credentials.config} label="OCI config profile" />
              <SecretCopy title="Session token" label="session token" value={credentials.token} />
              <SecretCopy title="Private key" label="private key" value={credentials.private_key_pem} />
            </div>
          </details>
          <div className="field">Check the active profile by reading your Object Storage namespace
            <CopyBox text={credentials.usage} label="OCI CLI command" />
          </div>
        </div>
      )}
    </Modal>
  );
}

function SecretCopy({ title, label, value }) {
  const [visible, setVisible] = useState(false);
  return (
    <details className="credential-detail" onToggle={(event) => setVisible(event.currentTarget.open)}>
      <summary>{title}</summary>
      {visible && <CopyBox text={value} label={label} />}
    </details>
  );
}
