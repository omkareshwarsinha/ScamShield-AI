import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { getStats } from '../api';
import type { Stats } from '../types';
import { Icons } from '../components/Layout';

function levelBadge(level: string) {
  const k = level.toLowerCase().includes('critical') ? 'critical' : level.toLowerCase().includes('high') ? 'high' : level.toLowerCase().includes('moderate') ? 'moderate' : 'low';
  return <span className={`badge badge-${k}`}>{level}</span>;
}

export function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const nav = useNavigate();

  const load = async () => {
    setLoading(true); setError('');
    try { setStats(await getStats()); }
    catch (e: any) { setError(e.message || 'Failed to load stats.'); }
    finally { setLoading(false); }
  };

  useEffect(() => { load(); }, []);

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-kicker">Security Overview</div>
          <h1 className="page-title">Dashboard</h1>
          <p className="page-desc">Monitor scam-detection activity, review recent risk signals, and launch a new analysis.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={load}>{Icons.history}<span>Refresh</span></button>
          <Link to="/analyze" className="btn btn-primary">{Icons.analyze}<span>New Analysis</span></Link>
        </div>
      </div>

      {error && <div className="notice error" style={{ marginBottom: 16 }}>{error}</div>}

      <div className="grid-4">
        <div className="card stat-card">
          <div className="stat-top">
            <div className="stat-label">Total Analyses</div>
            <div className="stat-icon">{Icons.analyze}</div>
          </div>
          <div className="stat-value">{loading ? '—' : stats?.total ?? 0}</div>
          <div className="stat-meta">All-time scans recorded</div>
        </div>
        <div className="card stat-card">
          <div className="stat-top">
            <div className="stat-label">High-Risk Detections</div>
            <div className="stat-icon warn">{Icons.alert}</div>
          </div>
          <div className="stat-value">{loading ? '—' : stats?.highRisk ?? 0}</div>
          <div className="stat-meta">High + critical risk results</div>
        </div>
        <div className="card stat-card">
          <div className="stat-top">
            <div className="stat-label">Critical Alerts</div>
            <div className="stat-icon danger">{Icons.shield}</div>
          </div>
          <div className="stat-value">{loading ? '—' : stats?.criticalRisk ?? 0}</div>
          <div className="stat-meta">Score 75–100</div>
        </div>
        <div className="card stat-card">
          <div className="stat-top">
            <div className="stat-label">Average Risk Score</div>
            <div className="stat-icon cyan">{Icons.intel}</div>
          </div>
          <div className="stat-value">{loading ? '—' : stats?.averageScore ?? 0}<span style={{fontSize: 14, color: '#7f93ab', fontWeight: 500 }}>/100</span></div>
          <div className="stat-meta">Across stored analyses</div>
        </div>
      </div>

      <div className="grid-2 section-gap">
        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h2 className="card-title">Quick Analysis</h2>
              <p className="card-sub">Jump into the right workspace for the content you want to check.</p>
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            {[
              { label: 'Check a URL', type: 'url', icon: Icons.link, desc: 'Links, domains, redirects' },
              { label: 'Scan a Message', type: 'message', icon: Icons.message, desc: 'SMS, chat, social DMs' },
              { label: 'Inspect an Email', type: 'email', icon: Icons.mail, desc: 'Sender, subject, body' },
              { label: 'Review an Offer', type: 'offer', icon: Icons.tag, desc: 'Ads, deals, investments' },
            ].map(q => (
              <button key={q.type} className="nav-item" style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', alignItems: 'flex-start' }} onClick={() => nav(`/analyze?type=${q.type}`)}>
                <span style={{ color: '#7db4ff', marginTop: 2 }}>{q.icon}</span>
                <span>
                  <div style={{ color: '#eaf0f8', fontWeight: 600, fontSize: 13 }}>{q.label}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 2 }}>{q.desc}</div>
                </span>
              </button>
            ))}
          </div>
          <div style={{ marginTop: 10 }}>
            <button className="nav-item" style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', alignItems: 'flex-start', width: '100%' }} onClick={() => nav('/analyze?type=screenshot')}>
              <span style={{ color: '#7db4ff', marginTop: 2 }}>{Icons.image}</span>
              <span>
                <div style={{ color: '#eaf0f8', fontWeight: 600, fontSize: 13 }}>Analyze a Screenshot</div>
                <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 2 }}>OCR extraction + scam signal analysis</div>
              </span>
            </button>
          </div>
        </div>

        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h2 className="card-title">Risk Distribution</h2>
              <p className="card-sub">How your analyzed content breaks down by risk level.</p>
            </div>
          </div>
          {loading ? <div className="loading-row"><div className="spinner" />Loading...</div> : (() => {
            const levels = ['Low Risk','Moderate Risk','High Risk','Critical Risk'];
            const colors: any = { 'Low Risk':'#45c98a','Moderate Risk':'#f2b45c','High Risk':'#ff9f7a','Critical Risk':'#ff6b7a' };
            const counts: any = {};
            for (const l of levels) counts[l] = 0;
            for (const row of (stats?.byLevel || [])) counts[row.risk_level] = row.count;
            const max = Math.max(1, ...levels.map(l => counts[l]));
            return (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                {levels.map(l => (
                  <div key={l}>
                    <div style={{ display:'flex', justifyContent:'space-between', fontSize: 12, marginBottom: 6 }}>
                      <span style={{ color: '#d6e2f1' }}>{l}</span>
                      <span style={{ color: 'var(--text-dim)' }}>{counts[l]}</span>
                    </div>
                    <div className="mini-bar-track">
                      <div className="mini-bar-fill" style={{ width: `${(counts[l]/max)*100}%`, background: colors[l] }} />
                    </div>
                  </div>
                ))}
                {stats?.total === 0 && <div style={{ fontSize: 12, color: 'var(--text-dim)', marginTop: 6 }}>No analyses yet. Run your first scan to see distribution.</div>}
              </div>
            );
          })()}
        </div>
      </div>

      <div className="card section-gap">
        <div className="card-pad" style={{ paddingBottom: 10 }}>
          <div className="card-header" style={{ marginBottom: 0 }}>
            <div>
              <h2 className="card-title">Recent Activity</h2>
              <p className="card-sub">Latest analyses and their risk outcomes.</p>
            </div>
            <Link to="/history" className="btn btn-ghost btn-sm">View all</Link>
          </div>
        </div>
        {loading ? <div className="card-pad"><div className="loading-row"><div className="spinner" />Loading...</div></div> :
        !stats?.recent?.length ? (
          <div className="empty-state">
            <div className="empty-icon">{Icons.analyze}</div>
            <p className="empty-title">No analyses yet</p>
            <p className="empty-desc">Run your first scan to see results here. ScamShield will keep a record for review.</p>
            <div style={{ marginTop: 16 }}><Link to="/analyze" className="btn btn-primary btn-sm">Start analysis</Link></div>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Type</th><th>Input</th><th>Risk</th><th>Score</th><th>Date</th><th></th></tr></thead>
              <tbody>
                {stats.recent.map((r) => (
                  <tr key={r.id}>
                    <td><span className="badge badge-primary" style={{ textTransform: 'capitalize' }}>{r.inputType}</span></td>
                    <td style={{ maxWidth: 320 }}><div className="table-muted" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{r.inputText || '(no preview)'}</div></td>
                    <td>{levelBadge(r.riskLevel)}</td>
                    <td className="table-mono">{r.riskScore}/100</td>
                    <td className="table-muted">{new Date(r.createdAt).toLocaleString()}</td>
                    <td style={{ textAlign: 'right' }}><button className="btn btn-ghost btn-sm" onClick={() => nav(`/report/${r.id}`)}>Open</button></td>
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
