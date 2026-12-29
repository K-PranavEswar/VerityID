import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Details, Resource, Table } from '../components/Data';
import { api, problem } from '../services/api';

export default function IdentityStatusManagement() {
  const [search, setSearch] = useState(''), [state, setState] = useState(''), [page, setPage] = useState(1);
  const [selected, select] = useState(null), [version, bump] = useState(0), [busy, setBusy] = useState(false), [message, setMessage] = useState(''), [historyPage, setHistoryPage] = useState(1);
  return <>
    <p>Identity access is separate from administrative suspension and behavioral login risk. Restoration requires a fresh successful possession proof, completed authentication, and a live valid credential.</p>
    <p><Link className="textlink" to="/workspace/security-center">Verify this administrator session with MFA</Link> before submitting a review.</p>
    {message && <p role="status">{message}</p>}
    <div className="filters"><label>Search identity access<input value={search} maxLength={100} onChange={e => { setSearch(e.target.value); setPage(1); }} /></label><label>Identity access filter<select value={state} onChange={e => { setState(e.target.value); setPage(1); }}>{['', 'ALLOWED', 'BLOCKED', 'PENDING'].map(s => <option key={s} value={s}>{s || 'All accounts'}</option>)}</select></label></div>
    <Resource key={version} path={'/admin/identity/status?' + new URLSearchParams({ search, state, page })}>{data => <>
      <section className="panel"><h3>Identity access statistics</h3><Details data={data.statistics} keys={Object.keys(data.statistics)} /><p>{data.status_basis}</p></section>
      <section className="panel"><h3>Account access decisions</h3><Table rows={data.records} columns={['full_name', 'email', 'verification_status', 'account_status', 'effective_access_status', 'identity_access_reason', 'identity_review_required']} action={r => <button className="smallbutton" onClick={() => { select(r); setHistoryPage(1); }}>Review identity access</button>} /><div className="actions"><button className="button" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous accounts</button><span>Page {page} · {data.total} accounts</span><button className="button" disabled={page * 20 >= data.total} onClick={() => setPage(page + 1)}>Next accounts</button></div></section>
    </>}</Resource>
    {selected && <section className="panel"><h3>Identity access investigation</h3><Details data={selected} keys={['id', 'full_name', 'account_status', 'identity_access_status', 'identity_access_reason']} />
      <form onSubmit={async e => { e.preventDefault(); const data = Object.fromEntries(new FormData(e.currentTarget)); if (!confirm('Apply this reviewed identity access decision?')) return; setBusy(true); try { const response = await api.post('/admin/identity/review', { ...data, user_id: selected.id }); setMessage(response.data.message); bump(v => v + 1); } catch (error) { setMessage(problem(error)); } finally { setBusy(false); } }}>
        <label>Identity review action<select name="action" aria-label="Identity review action"><option value="request_verification">Request additional verification and review</option><option value="restore">Restore after successful verification</option><option value="restrict">Restrict access for investigation</option></select></label>
        <label>Identity investigation reason<textarea name="reason" required minLength={8} maxLength={1000} /></label><button className="button primary" disabled={busy}>Submit identity review</button>
      </form>
      <Resource key={version + ':' + selected.id + ':' + historyPage} path={'/admin/identity/status?' + new URLSearchParams({ user_id: selected.id, page: historyPage })}>{data => <><h3>Complete account status history</h3><Table rows={data.history.records} /><div className="actions"><button className="button" disabled={historyPage === 1} onClick={() => setHistoryPage(historyPage - 1)}>Previous history</button><span>Page {historyPage} · {data.history.total} checks</span><button className="button" disabled={historyPage * 20 >= data.history.total} onClick={() => setHistoryPage(historyPage + 1)}>Next history</button></div></>}</Resource>
    </section>}
  </>;
}
