import React, { useEffect, useState } from 'react';
import { getThreatIntelStatus } from '../api';
import type { ThreatSource } from '../types';
import { Icons } from '../components/Layout';

export function ThreatIntelPage() {
  const [sources, setSources] = useState<ThreatSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true); setError('');
    try { const r = await getThreatIntelStatus(); setSources(r.sources || []); }
    catch (e: any) { setError(e.message || 'Failed to load threat intel status.'); }
    finally { setLoading(false); }
  };
  useEffect(() => { load(); }, []);

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-kicker">Intelligence Sources</div>
          <h1 className="page-title">Threat intelligence</h1>
          <p className="page-desc">Reputation sources used to enrich URL analysis. ScamShield never fabricates lookup results — if a source is not configured or unreachable, it is reported honestly.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={load}>Refresh status</button>
        </div>
      </div>

      {error && <div className="notice error" style={{ marginBottom: 16 }}>{error}</div>}

      <div className="grid-3" style={{ marginBottom: 20 }}>
        <div className="card stat-card">
          <div className="stat-top"><div className="stat-label">Sources available</div><div className="stat-icon">{Icons.intel}</div></div>
          <div className="stat-value">{loading ? '—' : sources.length}</div>
          <div className="stat-meta">Integrated source adapters</div>
        </div>
        <div className="card stat-card">
          <div className="stat-top"><div className="stat-label">Configured / active</div><div className="stat-icon cyan">{Icons.check}</div></div>
          <div className="stat-value">{loading ? '—' : sources.filter(s => s.configured).length}</div>
          <div className="stat-meta">Ready for live lookups</div>
        </div>
        <div className="card stat-card">
          <div className="stat-top"><div className="stat-label">Needs configuration</div><div className="stat-icon warn">{Icons.alert}</div></div>
          <div className="stat-value">{loading ? '—' : sources.filter(s => !s.configured).length}</div>
          <div className="stat-meta">API key or backend required</div>
        </div>
      </div>

      <div className="card">
        <div className="card-pad" style={{ paddingBottom: 10 }}>
          <div className="card-header" style={{ marginBottom: 0 }}>
            <div>
              <h2 className="card-title">Source status</h2>
              <p className="card-sub">Configuration, mode, and recent lookup health.</p>
            </div>
          </div>
        </div>
        {loading ? <div className="card-pad"><div className="loading-row"><div className="spinner" />Loading...</div></div> : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Type</th>
                  <th>Mode</th>
                  <th>Status</th>
                  <th>Last lookup</th>
                  <th>Results</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {sources.map(s => (
                  <tr key={s.id}>
                    <td style={{ fontWeight: 600, color: '#edf3fa' }}>{s.name}</td>
                    <td className="table-muted">{s.type}</td>
                    <td><span className="pill">{s.mode === 'public' ? 'Public / no key' : 'API key'}</span></td>
                    <td>
                      {s.configured
                        ? <span className="badge badge-ok">Configured</span>
                        : <span className="badge badge-warning">Not configured</span>}
                    </td>
                    <td className="table-muted">{s.lastLookup ? new Date(s.lastLookup).toLocaleString() : 'No lookups yet'}</td>
                    <td className="table-muted">{s.okCount || 0} ok / {s.errorCount || 0} errors</td>
                    <td style={{ minWidth: 260 }}>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.6 }}>{s.description}</div>
                      {s.envVar && <div className="mono" style={{ fontSize: 11, color: '#8fb3df', marginTop: 6 }}>{s.envVar}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="notice info" style={{ marginTop: 20 }}>
        <strong style={{ color: '#d7eaff' }}>How to enable live lookups:</strong> run the ScamShield backend and set environment variables in <span className="mono">server/.env</span> (see <span className="mono">server/.env.example</span>). URLhaus is queried automatically when the backend is running. Google Safe Browsing and VirusTotal require API keys. No source is marked as "matched" unless a real lookup returned a result.
      </div>
    </div>
  );
}
