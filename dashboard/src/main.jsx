import { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';

const ORDER = ['critical', 'high', 'medium', 'low'];
const when = (iso) => (iso ? new Date(iso.length === 19 ? `${iso}Z` : iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '');

function App() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [view, setView] = useState('open');
  const [sev, setSev] = useState('all');
  const [service, setService] = useState('all');
  const [open, setOpen] = useState(null);
  useEffect(() => { fetch('/api/findings').then((r) => r.json()).then(setData).catch(() => setError('The dashboard needs the local server: python -m cloudsentinel serve')); }, []);
  const all = data?.findings || [];
  const current = all.filter((f) => (view === 'open' ? !f.resolved_at : !!f.resolved_at));
  const shown = useMemo(() => current.filter((f) => (sev === 'all' || f.severity === sev) && (service === 'all' || f.service === service)), [current, sev, service]);
  const services = [...new Set(all.map((f) => f.service))].sort();
  if (error) return <main className="wrap"><h1>☁️ CloudSentinel</h1><p className="error">{error}</p></main>;
  if (!data) return <main className="wrap"><p>Loading…</p></main>;
  const last = data.scans[0];
  const openAll = all.filter((f) => !f.resolved_at);
  return (
    <main className="wrap">
      <header className="top"><div><h1>☁️ CloudSentinel</h1><p className="lead">{last ? `Last scan ${when(last.at)} · account ${last.account} · ${data.scans.length} scans` : 'No scans yet: python -m cloudsentinel scan inventory.json'}</p></div></header>
      <div className="tiles">{ORDER.map((k) => <button key={k} className={`tile ${k} ${sev === k ? 'on' : ''}`} onClick={() => setSev(sev === k ? 'all' : k)}><b>{openAll.filter((f) => f.severity === k).length}</b><span>{k} open</span></button>)}</div>
      <div className="bar">
        <div className="seg">{['open', 'resolved'].map((v) => <button key={v} className={view === v ? 'on' : ''} onClick={() => setView(v)}>{v === 'open' ? `Open (${openAll.length})` : `Resolved (${all.length - openAll.length})`}</button>)}</div>
        <select value={service} onChange={(e) => setService(e.target.value)} aria-label="Service"><option value="all">Every service</option>{services.map((s) => <option key={s}>{s}</option>)}</select>
      </div>
      {shown.length === 0 && <p className="lead">{view === 'open' ? 'Nothing open here. 🎉' : 'Nothing resolved yet.'}</p>}
      <ul className="findings">
        {shown.map((f, i) => (
          <li key={f.rule + f.resource}>
            <button className="row" onClick={() => setOpen(open === i ? null : i)} aria-expanded={open === i}>
              <span className={`sev ${f.severity}`}>{f.severity}</span><strong>{f.title}</strong><code>{f.service} · {f.resource}</code>
            </button>
            {open === i && (
              <div className="detail">
                <p><b>Evidence:</b> {f.evidence}{f.region && f.region !== 'global' ? ` (${f.region})` : ''}</p>
                <p><b>Why it matters:</b> {f.why}</p>
                <p><b>How to fix it:</b> {f.fix}</p>
                <p className="meta">{f.rule} · first seen {when(f.first_seen)} · last seen {when(f.last_seen)}{f.resolved_at ? ` · resolved ${when(f.resolved_at)}` : ''}</p>
              </div>
            )}
          </li>
        ))}
      </ul>
      <section className="history"><h2>Scans</h2><table><thead><tr><th>When</th><th>Account</th><th>Findings</th></tr></thead><tbody>{data.scans.map((s) => <tr key={s.id}><td>{when(s.at)}</td><td>{s.account}</td><td>{s.total}</td></tr>)}</tbody></table></section>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
