import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { getHistory, deleteReport, clearHistory } from '../api';
import type { HistoryItem } from '../types';
import { Icons } from '../components/Layout';

function levelBadge(level: string) {
  const k = level.toLowerCase().includes('critical') ? 'critical' : level.toLowerCase().includes('high') ? 'high' : level.toLowerCase().includes('moderate') ? 'moderate' : 'low';
  return <span className={`badge badge-${k}`}>{level}</span>;
}

export function HistoryPage() {
  const nav = useNavigate();
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [type, setType] = useState('all');
  const [level, setLevel] = useState('all');
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async () => {
    setLoading(true); setError('');
    try { setItems(await getHistory({ q, type, level })); }
    catch (e: any) { setError(e.message || 'Failed to load history.'); }
    finally { setLoading(false); }
  };

  useEffect(() => { load(); }, []); // initial

  const onSearch = async (e?: React.FormEvent) => {
    e?.preventDefault();
    await load();
  };

  const onDelete = async (id: string) => {
    if (!confirm('Delete this analysis record? This cannot be undone.')) return;
    setBusyId(id);
    try { await deleteReport(id); setItems(prev => prev.filter(i => i.id !== id)); }
    catch (e: any) { setError(e.message || 'Delete failed.'); }
    finally { setBusyId(null); }
  };

  const onClear = async () => {
    if (!confirm('Clear all analysis history? This cannot be undone.')) return;
    try { await clearHistory(); setItems([]); }
    catch (e: any) { setError(e.message || 'Failed to clear history.'); }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-kicker">Records</div>
          <h1 className="page-title">Analysis history</h1>
          <p className="page-desc">Review past analyses, search by content, filter by type or risk, and reopen full reports.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={() => load()}>Refresh</button>
          <button className="btn btn-danger" onClick={onClear} disabled={items.length === 0}>Clear history</button>
        </div>
      </div>

      <div className="card card-pad" style={{ marginBottom: 20 }}>
        <form onSubmit={onSearch} className="filter-grid">
          <div className="field" style={{ marginBottom: 0 }}>
            <label className="field-label">Search</label>
            <input className="input" placeholder="Search summary or input text..." value={q} onChange={e => setQ(e.target.value)} />
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label className="field-label">Type</label>
            <select className="select" value={type} onChange={e => setType(e.target.value)}>
              <option value="all">All types</option>
              <option value="url">URL</option>
              <option value="message">Message</option>
              <option value="email">Email</option>
              <option value="offer">Offer / Ad</option>
              <option value="screenshot">Screenshot</option>
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label className="field-label">Risk level</label>
            <select className="select" value={level} onChange={e => setLevel(e.target.value)}>
              <option value="all">All levels</option>
              <option value="low">Low</option>
              <option value="moderate">Moderate</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <button className="btn btn-primary" type="submit">Filter</button>
        </form>
      </div>

      {error && <div className="notice error" style={{ marginBottom: 16 }}>{error}</div>}

      <div className="card">
        {loading ? (
          <div className="card-pad"><div className="loading-row"><div className="spinner" />Loading history...</div></div>
        ) : items.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">{Icons.history}</div>
            <p className="empty-title">No history found</p>
            <p className="empty-desc">Analyses you run will appear here. Try adjusting filters or run a new scan.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Type</th>
                  <th>Input</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Confidence</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map(item => (
                  <tr key={item.id}>
                    <td className="table-muted" style={{ whiteSpace: 'nowrap' }}>{new Date(item.createdAt).toLocaleString()}</td>
                    <td><span className="badge badge-primary" style={{ textTransform: 'capitalize' }}>{item.inputType}</span></td>
                    <td style={{ maxWidth: 340 }}>
                      <div style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#dce6f3' }}>{item.inputText || '(no preview)'}</div>
                      <div className="table-muted" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', marginTop: 3 }}>{item.summary}</div>
                    </td>
                    <td>{levelBadge(item.riskLevel)}</td>
                    <td className="table-mono">{item.riskScore}/100</td>
                    <td className="table-muted">{item.confidence}%</td>
                    <td>
                      <div className="row-actions">
                        <button className="btn btn-ghost btn-sm" onClick={() => nav(`/report/${item.id}`)}>Open</button>
                        <button className="btn btn-ghost btn-sm" style={{ color: '#ff9a9a' }} disabled={busyId === item.id} onClick={() => onDelete(item.id)}>{busyId === item.id ? '...' : 'Delete'}</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
