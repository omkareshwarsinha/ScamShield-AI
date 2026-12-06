import type { AnalysisReport, HistoryItem, InputType, Stats, ThreatSource } from './types';
import { analyzeLocally } from './engine';

const API_BASE = (import.meta as any).env?.VITE_API_BASE || '';
const LOCAL_HISTORY_KEY = 'scamshield_history_v1';
const LOCAL_SETTINGS_KEY = 'scamshield_settings_v1';

let backendAvailable: boolean | null = null;

async function tryFetch(path: string, init?: RequestInit) {
  const url = `${API_BASE}${path}`;
  const res = await fetch(url, { ...init, headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) } });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try { const j = await res.json(); msg = j.error || msg; } catch {}
    throw new Error(msg);
  }
  return res.json();
}

export async function detectBackend(): Promise<boolean> {
  try {
    const r = await fetch(`${API_BASE}/api/health`, { signal: AbortSignal.timeout(2000) });
    backendAvailable = r.ok;
  } catch {
    backendAvailable = false;
  }
  return backendAvailable;
}

export function isBackendAvailable() { return backendAvailable === true; }
export function getModeLabel() {
  if (backendAvailable === true) return 'Backend connected';
  if (backendAvailable === false) return 'Local analysis mode';
  return 'Checking...';
}

function readLocalHistory(): HistoryItem[] {
  try { return JSON.parse(localStorage.getItem(LOCAL_HISTORY_KEY) || '[]'); } catch { return []; }
}
function writeLocalHistory(items: HistoryItem[]) {
  localStorage.setItem(LOCAL_HISTORY_KEY, JSON.stringify(items.slice(0, 200)));
}
function makeId() { return 'an_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2,10); }

export async function analyze(payload: any): Promise<AnalysisReport & { id: string; createdAt: string }> {
  if (backendAvailable !== false) {
    try {
      const r = await tryFetch('/api/analyze', { method: 'POST', body: JSON.stringify(payload) });
      backendAvailable = true;
      return r;
    } catch (e: any) {
      // if backend was known available, bubble up real error; if unknown/unavailable, fall back
      if (backendAvailable === true) throw e;
      backendAvailable = false;
    }
  }
  // local fallback (real analysis)
  const report = await analyzeLocally(payload);
  const id = makeId();
  const createdAt = new Date().toISOString();
  const item: HistoryItem = {
    id, createdAt,
    inputType: report.inputType,
    inputText: (payload.url || payload.subject || payload.text || payload.extractedText || payload.body || '').slice(0, 500),
    inputMeta: { sender: payload.sender, subject: payload.subject, attachmentNames: (payload.attachments||[]).map((a:any)=>a.name) },
    riskScore: report.riskScore,
    riskLevel: report.riskLevel,
    confidence: report.confidence,
    summary: report.summary,
    report: { ...report, id, createdAt }
  };
  const items = readLocalHistory();
  items.unshift(item);
  writeLocalHistory(items);
  return { ...report, id, createdAt };
}

export async function getHistory(params: { q?: string; type?: string; level?: string } = {}): Promise<HistoryItem[]> {
  if (backendAvailable === true) {
    const sp = new URLSearchParams();
    if (params.q) sp.set('q', params.q);
    if (params.type && params.type !== 'all') sp.set('type', params.type);
    if (params.level && params.level !== 'all') sp.set('level', params.level);
    const r = await tryFetch(`/api/history?${sp.toString()}`);
    return r.items || [];
  }
  let items = readLocalHistory();
  if (params.type && params.type !== 'all') items = items.filter(i => i.inputType === params.type);
  if (params.level && params.level !== 'all') {
    const map: any = { low:'Low Risk', moderate:'Moderate Risk', high:'High Risk', critical:'Critical Risk' };
    items = items.filter(i => i.riskLevel === map[params.level!]);
  }
  if (params.q) {
    const q = params.q.toLowerCase();
    items = items.filter(i => (i.inputText||'').toLowerCase().includes(q) || (i.summary||'').toLowerCase().includes(q) || (i.inputType||'').toLowerCase().includes(q));
  }
  return items;
}

export async function getReport(id: string): Promise<HistoryItem> {
  if (backendAvailable === true) return tryFetch(`/api/history/${encodeURIComponent(id)}`);
  const item = readLocalHistory().find(i => i.id === id);
  if (!item) throw new Error('Analysis not found.');
  return item;
}

export async function deleteReport(id: string): Promise<void> {
  if (backendAvailable === true) { await tryFetch(`/api/history/${encodeURIComponent(id)}`, { method: 'DELETE' }); return; }
  writeLocalHistory(readLocalHistory().filter(i => i.id !== id));
}

export async function clearHistory(): Promise<void> {
  if (backendAvailable === true) { await tryFetch('/api/history', { method: 'DELETE' }); return; }
  writeLocalHistory([]);
}

export async function getStats(): Promise<Stats> {
  if (backendAvailable === true) return tryFetch('/api/stats');
  const items = readLocalHistory();
  const total = items.length;
  const highRisk = items.filter(i => i.riskLevel === 'High Risk' || i.riskLevel === 'Critical Risk').length;
  const criticalRisk = items.filter(i => i.riskLevel === 'Critical Risk').length;
  const averageScore = total ? Math.round(items.reduce((s,i)=>s+i.riskScore,0)/total) : 0;
  const byTypeMap: Record<string, number> = {};
  const byLevelMap: Record<string, number> = {};
  for (const i of items) { byTypeMap[i.inputType] = (byTypeMap[i.inputType]||0)+1; byLevelMap[i.riskLevel] = (byLevelMap[i.riskLevel]||0)+1; }
  return {
    total, highRisk, criticalRisk, averageScore,
    recent: items.slice(0,5),
    byType: Object.entries(byTypeMap).map(([input_type,count])=>({input_type, count})),
    byLevel: Object.entries(byLevelMap).map(([risk_level,count])=>({risk_level, count})),
  };
}

export async function getThreatIntelStatus(): Promise<{ sources: ThreatSource[] }> {
  if (backendAvailable === true) return tryFetch('/api/threat-intel/status');
  return {
    sources: [
      { id:'urlhaus', name:'URLhaus (abuse.ch)', type:'Malicious URL feed', configured:false, mode:'public', description:'Checks exact URL against URLhaus threat database. Available when backend is running (no API key required).', envVar:null, lastLookup:null, okCount:0, errorCount:0 },
      { id:'google_safe_browsing', name:'Google Safe Browsing', type:'URL reputation API', configured:false, mode:'api_key', description:'Checks URLs against Google threat lists. Requires backend + GOOGLE_SAFE_BROWSING_API_KEY.', envVar:'GOOGLE_SAFE_BROWSING_API_KEY', lastLookup:null, okCount:0, errorCount:0 },
      { id:'virustotal', name:'VirusTotal', type:'Multi-engine URL reputation', configured:false, mode:'api_key', description:'Aggregated scanner verdicts for URLs. Requires backend + VIRUSTOTAL_API_KEY.', envVar:'VIRUSTOTAL_API_KEY', lastLookup:null, okCount:0, errorCount:0 },
    ]
  };
}

export function getLocalSettings() {
  try { return JSON.parse(localStorage.getItem(LOCAL_SETTINGS_KEY) || '{}'); } catch { return {}; }
}
export function saveLocalSettings(s: any) {
  localStorage.setItem(LOCAL_SETTINGS_KEY, JSON.stringify({ ...getLocalSettings(), ...s }));
}

export async function getSettings() {
  if (backendAvailable === true) return tryFetch('/api/settings');
  return { settings: { retentionDays: 30, autoClearHistory: false, storeInputText: true, ...getLocalSettings() }, privacy: { storesPasswords:false, storesOtps:false, storesPaymentCredentials:false, note:'ScamShield stores analysis summaries and submitted text for history (configurable). Never submit passwords, OTPs, or payment card numbers.' } };
}
export async function saveSettings(s: any) {
  if (backendAvailable === true) return tryFetch('/api/settings', { method:'POST', body: JSON.stringify(s) });
  saveLocalSettings(s); return { ok:true };
}
