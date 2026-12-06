import React, { useEffect, useState } from 'react';
import { getSettings, saveSettings, clearHistory, getThreatIntelStatus } from '../api';
import type { ThreatSource } from '../types';

export function SettingsPage() {
  const [settings, setSettings] = useState<any>({ retentionDays: 30, autoClearHistory: false, storeInputText: true });
  const [privacy, setPrivacy] = useState<any>(null);
  const [sources, setSources] = useState<ThreatSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true); setError('');
    try {
      const s = await getSettings();
      setSettings(s.settings || {});
      setPrivacy(s.privacy || null);
      const ti = await getThreatIntelStatus();
      setSources(ti.sources || []);
    } catch (e: any) { setError(e.message || 'Failed to load settings.'); }
    finally { setLoading(false); }
  };
  useEffect(() => { load(); }, []);

  const onSave = async () => {
    setSaving(true); setMsg(''); setError('');
    try {
      await saveSettings({
        retentionDays: Number(settings.retentionDays) || 30,
        autoClearHistory: !!settings.autoClearHistory,
        storeInputText: !!settings.storeInputText,
      });
      setMsg('Settings saved.');
    } catch (e: any) { setError(e.message || 'Failed to save settings.'); }
    finally { setSaving(false); }
  };

  const onClear = async () => {
    if (!confirm('Clear all analysis history? This cannot be undone.')) return;
    setMsg(''); setError('');
    try { await clearHistory(); setMsg('Analysis history cleared.'); }
    catch (e: any) { setError(e.message || 'Failed to clear history.'); }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-kicker">Configuration</div>
          <h1 className="page-title">Settings & privacy</h1>
          <p className="page-desc">Control local data retention, review privacy behavior, and check integration configuration.</p>
        </div>
      </div>

      {error && <div className="notice error" style={{ marginBottom: 16 }}>{error}</div>}
      {msg && <div className="notice ok" style={{ marginBottom: 16 }}>{msg}</div>}

      <div className="grid-2">
        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h2 className="card-title">Data & retention</h2>
              <p className="card-sub">Manage how analysis history is stored on this device/server.</p>
            </div>
          </div>
          {loading ? <div className="loading-row"><div className="spinner" />Loading...</div> : (
            <div>
              <div className="field">
                <label className="field-label" htmlFor="retention">Retention period (days)</label>
                <input id="retention" className="input" type="number" min={1} max={365} value={settings.retentionDays} onChange={e => setSettings({ ...settings, retentionDays: e.target.value })} />
                <div className="field-hint">Preferred retention window for stored analyses. You can clear history manually at any time.</div>
              </div>
              <div className="field">
                <label style={{ display: 'flex', gap: 10, alignItems: 'flex-start', cursor: 'pointer' }}>
                  <input type="checkbox" checked={!!settings.storeInputText} onChange={e => setSettings({ ...settings, storeInputText: e.target.checked })} style={{ marginTop: 3 }} />
                  <span>
                    <div style={{ fontSize: 13, color: '#e6edf7', fontWeight: 500 }}>Store submitted text in history</div>
                    <div className="field-hint" style={{ marginTop: 4 }}>When off, you should avoid storing sensitive content. (History records may still include summary metadata.)</div>
                  </span>
                </label>
              </div>
              <div className="field">
                <label style={{ display: 'flex', gap: 10, alignItems: 'flex-start', cursor: 'pointer' }}>
                  <input type="checkbox" checked={!!settings.autoClearHistory} onChange={e => setSettings({ ...settings, autoClearHistory: e.target.checked })} style={{ marginTop: 3 }} />
                  <span>
                    <div style={{ fontSize: 13, color: '#e6edf7', fontWeight: 500 }}>Auto-clear preference (client-side flag)</div>
                    <div className="field-hint" style={{ marginTop: 4 }}>Marks your preference for automatic cleanup. Manual clear is always available below.</div>
                  </span>
                </label>
              </div>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                <button className="btn btn-primary" onClick={onSave} disabled={saving}>{saving ? 'Saving...' : 'Save settings'}</button>
                <button className="btn btn-danger" onClick={onClear}>Clear analysis history</button>
              </div>
            </div>
          )}
        </div>

        <div className="card card-pad">
          <div className="card-header">
            <div>
              <h2 className="card-title">Privacy information</h2>
              <p className="card-sub">How ScamShield handles your data.</p>
            </div>
          </div>
          <div className="notice info" style={{ marginBottom: 16 }}>
            {privacy?.note || 'ScamShield stores analysis summaries and submitted text for history (configurable). Never submit passwords, OTPs, or payment card numbers.'}
          </div>
          <div className="kv"><span className="kv-key">Stores passwords</span><span className="kv-val" style={{ color: '#6edca6' }}>No</span></div>
          <div className="kv"><span className="kv-key">Stores OTPs / verification codes</span><span className="kv-val" style={{ color: '#6edca6' }}>No</span></div>
          <div className="kv"><span className="kv-key">Stores payment credentials</span><span className="kv-val" style={{ color: '#6edca6' }}>No</span></div>
          <div className="kv"><span className="kv-key">Executes uploaded files</span><span className="kv-val" style={{ color: '#6edca6' }}>No</span></div>
          <div className="kv"><span className="kv-key">Auto-opens suspicious links</span><span className="kv-val" style={{ color: '#6edca6' }}>No</span></div>
          <div className="kv"><span className="kv-key">Analysis history storage</span><span className="kv-val">Local DB (backend) or browser storage (local mode)</span></div>
          <div className="kv"><span className="kv-key">Screenshot OCR</span><span className="kv-val">Runs in-browser (Tesseract.js)</span></div>
          <div className="divider" />
          <p style={{ margin: 0, fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.7 }}>
            Security note: URL/domain checks are heuristic and reputation-based signals. A "no known threat match" result does <strong style={{ color: '#dbe7f6' }}>not</strong> mean a URL is safe. Always verify through official channels.
          </p>
        </div>
      </div>

      <div className="card card-pad section-gap">
        <div className="card-header">
          <div>
            <h2 className="card-title">API configuration status</h2>
            <p className="card-sub">Threat-intelligence integrations are configured server-side via environment variables.</p>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Integration</th><th>Status</th><th>Env variable</th><th>Notes</th></tr></thead>
            <tbody>
              {sources.map(s => (
                <tr key={s.id}>
                  <td style={{ color: '#edf3fa', fontWeight: 500 }}>{s.name}</td>
                  <td>{s.configured ? <span className="badge badge-ok">Configured</span> : <span className="badge badge-warning">Not configured</span>}</td>
                  <td className="table-mono">{s.envVar || '—'}</td>
                  <td className="table-muted">{s.description}</td>
                </tr>
              ))}
              {sources.length === 0 && !loading && <tr><td colSpan={4} className="table-muted">No source information available.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
