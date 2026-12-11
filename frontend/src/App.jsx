import { useCallback, useEffect, useMemo, useState } from "react";
import { Route, Routes } from "react-router-dom";
import { api, setCsrf } from "./api";
import { AppCtx, Loading } from "./ui";
import TopBar from "./components/TopBar";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import NewRequest from "./pages/NewRequest";
import Requests from "./pages/Requests";
import Detail from "./pages/Detail";
import Approvals from "./pages/Approvals";
import Admin from "./pages/Admin";
import Audit from "./pages/Audit";
import Mailbox from "./pages/Mailbox";
import CredentialsModal from "./pages/CredentialsModal";

export default function App() {
  const [boot, setBoot] = useState({ loading: true, me: null, mode: null, limits: {} });
  const [toasts, setToasts] = useState([]);
  const [stats, setStats] = useState({});
  const [credsFor, setCredsFor] = useState(null);

  const toast = useCallback((msg, kind = "") => {
    const id = Math.random();
    setToasts((t) => [...t, { id, msg, kind }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4200);
  }, []);

  const load = useCallback(async () => {
    try {
      const d = await api("api/me");
      setCsrf(d.csrf);
      setBoot({ loading: false, me: d.user, mode: d.mode, limits: d.limits });
    } catch {
      const cfg = await fetch("api/public-config").then((r) => r.json()).catch(() => ({}));
      setBoot({ loading: false, me: null, mode: cfg.mode, limits: {} });
    }
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    const h = () => { setCredsFor(null); setCsrf(null); setBoot((b) => ({ ...b, me: null })); };
    window.addEventListener("cb:unauthorized", h);
    return () => window.removeEventListener("cb:unauthorized", h);
  }, []);
  const refreshStats = useCallback(() => { api("api/stats").then(setStats).catch(() => {}); }, []);
  useEffect(() => {
    if (!boot.me) return undefined;
    refreshStats();
    const t = setInterval(refreshStats, 20000);
    return () => clearInterval(t);
  }, [boot.me, refreshStats]);

  const ctx = useMemo(() => ({ ...boot, toast, stats, refreshStats, reloadMe: load, openCredentials: setCredsFor }),
    [boot, toast, stats, refreshStats, load]);

  if (boot.loading) return <Loading />;
  return (
    <AppCtx.Provider value={ctx}>
      {boot.me ? (
        <>
          <TopBar />
          {boot.mode === "dev" && <div className="devbar">Dev mode — local storage, simulated OCI (IAM, Vault, KMS, NoSQL, Notifications) and mock sign-in.</div>}
          <main className="page">
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/new" element={<NewRequest />} />
              <Route path="/requests" element={<Requests />} />
              <Route path="/requests/:id" element={<Detail from="requests" />} />
              <Route path="/approvals" element={<Approvals />} />
              <Route path="/approvals/:id" element={<Detail from="approvals" />} />
              <Route path="/admin/*" element={boot.me.is_admin ? <Admin /> : <p role="alert">Administrator access required.</p>} />
              <Route path="/audit" element={<Audit />} />
              <Route path="/mailbox" element={<Mailbox />} />
              <Route path="*" element={<Overview />} />
            </Routes>
          </main>
          {credsFor && <CredentialsModal request={credsFor} onClose={() => setCredsFor(null)} />}
        </>
      ) : <Login />}
      <div className="toasts" aria-live="polite">
        {toasts.map((t) => <div key={t.id} className={`toast ${t.kind}`}>{t.msg}</div>)}
      </div>
    </AppCtx.Provider>
  );
}
