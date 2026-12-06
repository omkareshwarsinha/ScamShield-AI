import React from 'react';
import type { AnalysisReport } from '../types';
import { Icons } from './Layout';

function severityBadge(sev: string) {
  const map: any = { critical: 'critical', high: 'high', medium: 'moderate', low: 'low', info: 'info' };
  return <span className={`badge badge-${map[sev] || 'info'}`}>{sev}</span>;
}
function verdictBadge(v: string) {
  const map: any = { malicious: 'malicious', suspicious: 'suspicious', clean: 'clean', unknown: 'unknown' };
  return <span className={`badge badge-${map[v] || 'unknown'}`}>{v}</span>;
}
function statusBadge(s: string) {
  return <span className={`badge badge-${s}`}>{s.replace(/_/g,' ')}</span>;
}

function RiskGauge({ score, levelKey }: { score: number; levelKey: string }) {
  const r = 74;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  const offset = c * (1 - pct);
  const color = levelKey === 'critical' ? '#ff6b7a' : levelKey === 'high' ? '#ff9f7a' : levelKey === 'moderate' ? '#f2b45c' : '#45c98a';
  return (
    <div className="risk-gauge">
      <svg width="180" height="180" viewBox="0 0 180 180">
        <circle cx="90" cy="90" r={r} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="12" />
        <circle cx="90" cy="90" r={r} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={offset} style={{ transition: 'stroke-dashoffset 600ms ease' }} />
      </svg>
      <div className="risk-gauge-center">
        <div className="risk-score-num" style={{ color }}>{score}</div>
        <div className="risk-score-label">Risk Score</div>
      </div>
    </div>
  );
}

export function RiskReport({ report }: { report: AnalysisReport }) {
  const levelClass = report.riskLevelKey;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="result-layout">
        <div className="card risk-panel">
          <RiskGauge score={report.riskScore} levelKey={report.riskLevelKey} />
          <div className="risk-level-badge">
            <span className={`badge badge-${levelClass}`} style={{ fontSize: 12, padding: '7px 14px' }}>{report.riskLevel}</span>
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-muted)', lineHeight: 1.7 }}>{report.summary}</p>
          <div className="risk-meta">
            <div className="risk-meta-item">
              <div className="risk-meta-label">Confidence</div>
              <div className="risk-meta-value">{report.confidence}%</div>
            </div>
            <div className="risk-meta-item">
              <div className="risk-meta-label">Input type</div>
              <div className="risk-meta-value" style={{ textTransform: 'capitalize' }}>{report.inputType}</div>
            </div>
            <div className="risk-meta-item">
              <div className="risk-meta-label">Signals found</div>
              <div className="risk-meta-value">{report.findings.filter(f => f.severity !== 'info').length}</div>
            </div>
            <div className="risk-meta-item">
              <div className="risk-meta-label">Engine</div>
              <div className="risk-meta-value" style={{ fontSize: 12 }}>{report.meta?.engine || 'rules-v1'}</div>
            </div>
          </div>
          <div style={{ marginTop: 18, textAlign: 'left' }}>
            <div className="risk-meta-label" style={{ marginBottom: 8 }}>Modules used</div>
            <div className="chip-row">
              {(report.meta?.modules || []).map(m => <span key={m} className="pill">{m.replace(/_/g,' ')}</span>)}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div className="card card-pad">
            <div className="card-header">
              <div>
                <h3 className="card-title">Detected signals & evidence</h3>
                <p className="card-sub">Every indicator includes an explanation and the evidence that triggered it.</p>
              </div>
              <span className="badge badge-primary">{report.findings.length} findings</span>
            </div>
            <div className="findings-list">
              {report.findings.map((f, i) => (
                <div className="finding" key={i}>
                  <div className="finding-top">
                    <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start', flexWrap: 'wrap' }}>
                      {severityBadge(f.severity)}
                      <h4 className="finding-title">{f.title}</h4>
                    </div>
                    <div className="finding-impact">{f.scoreImpact > 0 ? `+${f.scoreImpact} risk` : 'informational'}</div>
                  </div>
                  <p className="finding-detail">{f.detail}</p>
                  {f.evidence && <div className="finding-evidence">{f.evidence}</div>}
                </div>
              ))}
            </div>
          </div>

          <div className="card card-pad">
            <div className="card-header">
              <div>
                <h3 className="card-title">Recommended actions</h3>
                <p className="card-sub">Practical next steps based on the detected signals.</p>
              </div>
            </div>
            <ul className="recs-list">
              {report.recommendations.map((r, i) => (
                <li key={i}>
                  <span className="rec-icon">{Icons.check}</span>
                  <span>{r}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h3 className="card-title">Threat intelligence lookups</h3>
              <p className="card-sub">External reputation checks. "No match" does not mean safe.</p>
            </div>
          </div>
          {report.reputationResults?.length ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {report.reputationResults.map((r, i) => (
                <div key={i} className="finding">
                  <div className="finding-top">
                    <div style={{ display:'flex', gap: 8, alignItems:'center', flexWrap:'wrap' }}>
                      <strong style={{ fontSize: 13, color: '#edf3fa' }}>{r.source}</strong>
                      {statusBadge(r.status)}
                      {verdictBadge(r.verdict)}
                    </div>
                  </div>
                  <p className="finding-detail">{r.details}</p>
                  <div className="finding-evidence" style={{ marginTop: 8 }}>{r.query}</div>
                </div>
              ))}
            </div>
          ) : (
            <div className="notice info">No external reputation lookups were performed for this input (no URL indicator was analyzed).</div>
          )}
        </div>

        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h3 className="card-title">URL / redirect details</h3>
              <p className="card-sub">URLs extracted and any observed redirect chain.</p>
            </div>
          </div>
          {report.urls?.length ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: report.redirectChain?.length ? 16 : 0 }}>
              {report.urls.map((u, i) => <div key={i} className="mono-block" style={{ padding: '10px 12px', maxHeight: 'none' }}>{u}</div>)}
            </div>
          ) : (
            <div className="notice" style={{ marginBottom: report.redirectChain?.length ? 16 : 0 }}>No URLs were detected in the input.</div>
          )}
          {report.redirectChain?.length ? (
            <div>
              <div className="risk-meta-label" style={{ marginBottom: 8 }}>Redirect chain (safe probe)</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {report.redirectChain.map((h, i) => (
                  <div key={i} className="finding" style={{ padding: '10px 12px' }}>
                    <div style={{ fontSize: 12, color: 'var(--text-dim)', marginBottom: 4 }}>Hop {i+1}{h.status ? ` · HTTP ${h.status}` : ''}</div>
                    <div className="mono" style={{ fontSize: 12, wordBreak: 'break-all', color: '#cfe0f5' }}>{h.url}</div>
                    {h.location && <div style={{ fontSize: 12, color: '#9fc4ff', marginTop: 6 }}>→ {h.location}</div>}
                    {h.error && <div style={{ fontSize: 12, color: '#ffb0b0', marginTop: 6 }}>Error: {h.error}</div>}
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {report.extractedText && report.inputType !== 'url' && (
        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h3 className="card-title">Analyzed text</h3>
              <p className="card-sub">The text that was analyzed (extracted or provided).</p>
            </div>
          </div>
          <div className="mono-block">{report.extractedText}</div>
        </div>
      )}
    </div>
  );
}
