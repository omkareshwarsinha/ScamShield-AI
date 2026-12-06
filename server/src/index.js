import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { db, generateId, nowIso, getAllSettings, setSetting, getSetting } from './db.js';
import { analyzeInput } from './analyzer.js';
import { getThreatIntelStatus, checkRedirects } from './reputation.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT || 8787);

app.use(helmet({
  contentSecurityPolicy: false, // SPA served separately; keep simple for local
  crossOriginResourcePolicy: { policy: 'cross-origin' }
}));
app.use(cors({ origin: true }));
app.use(express.json({ limit: '256kb' }));

// Simple in-memory rate limit
const hits = new Map();
function rateLimit({ windowMs = 60_000, max = 60 } = {}) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const entry = hits.get(ip) || { count: 0, start: now };
    if (now - entry.start > windowMs) { entry.count = 0; entry.start = now; }
    entry.count++;
    hits.set(ip, entry);
    if (entry.count > max) return res.status(429).json({ error: 'Too many requests. Please slow down and try again.' });
    next();
  };
}
app.use('/api/', rateLimit({ windowMs: 60_000, max: 90 }));

function sanitizeString(v, max = 12000) {
  if (typeof v !== 'string') return '';
  // strip null bytes and control chars except common whitespace
  let s = v.replace(/\0/g, '').replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  if (s.length > max) s = s.slice(0, max);
  return s.trim();
}

const AnalyzeSchema = z.object({
  inputType: z.enum(['url', 'message', 'email', 'offer', 'screenshot']),
  url: z.string().max(2048).optional(),
  text: z.string().max(12000).optional(),
  sender: z.string().max(320).optional(),
  subject: z.string().max(500).optional(),
  body: z.string().max(12000).optional(),
  extractedText: z.string().max(12000).optional(),
  attachments: z.array(z.object({
    name: z.string().max(260),
    size: z.number().optional(),
    type: z.string().max(120).optional()
  })).max(20).optional(),
  meta: z.record(z.any()).optional()
});

function rowToReport(row) {
  if (!row) return null;
  return {
    id: row.id,
    createdAt: row.created_at,
    inputType: row.input_type,
    inputText: row.input_text,
    inputMeta: row.input_meta ? JSON.parse(row.input_meta) : null,
    riskScore: row.risk_score,
    riskLevel: row.risk_level,
    confidence: row.confidence,
    summary: row.summary,
    report: JSON.parse(row.report_json)
  };
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'scamshield-ai', time: nowIso() });
});

app.post('/api/analyze', async (req, res) => {
  try {
    const parsed = AnalyzeSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid input.', details: parsed.error.issues.map(i => i.message).slice(0, 5) });
    }
    const data = parsed.data;
    // sanitize
    const payload = {
      inputType: data.inputType,
      url: sanitizeString(data.url || '', 2048),
      text: sanitizeString(data.text || '', 12000),
      sender: sanitizeString(data.sender || '', 320),
      subject: sanitizeString(data.subject || '', 500),
      body: sanitizeString(data.body || '', 12000),
      extractedText: sanitizeString(data.extractedText || '', 12000),
      attachments: (data.attachments || []).map(a => ({ name: sanitizeString(a.name, 260), size: a.size, type: sanitizeString(a.type || '', 120) })),
      meta: data.meta || {}
    };

    // Basic required-field validation per type
    if (payload.inputType === 'url' && !payload.url && !payload.text) return res.status(400).json({ error: 'Please enter a URL to analyze.' });
    if (payload.inputType === 'message' && !payload.text) return res.status(400).json({ error: 'Please enter a message to analyze.' });
    if (payload.inputType === 'offer' && !payload.text) return res.status(400).json({ error: 'Please enter an offer or advertisement to analyze.' });
    if (payload.inputType === 'email' && !payload.body && !payload.text && !payload.subject && !payload.sender) return res.status(400).json({ error: 'Please provide email details to analyze.' });
    if (payload.inputType === 'screenshot' && !payload.extractedText && !payload.text) return res.status(400).json({ error: 'No extracted text was provided. Please upload a readable screenshot or paste the text.' });

    // normalize: allow text as url/body
    if (payload.inputType === 'url' && !payload.url) payload.url = payload.text;
    if (payload.inputType === 'email' && !payload.body && payload.text) payload.body = payload.text;

    const report = await analyzeInput(payload);

    // Optional redirect analysis for URL inputs (safe)
    if ((payload.inputType === 'url' || report.urls.length > 0) && report.urls[0]) {
      try {
        const target = payload.inputType === 'url' ? (payload.url || report.urls[0]) : report.urls[0];
        const chain = await checkRedirects(target);
        report.redirectChain = chain;
        // if redirect crosses domains, add a finding
        const hops = chain.filter(c => c.location);
        if (hops.length > 0) {
          const hosts = [];
          for (const c of chain) { try { hosts.push(new URL(c.url).hostname); } catch {} }
          const uniqueHosts = [...new Set(hosts)];
          if (uniqueHosts.length > 1) {
            report.findings.unshift({
              category: 'url',
              severity: 'medium',
              title: 'Redirect chain crosses domains',
              detail: `The link redirects across different domains (${uniqueHosts.join(' → ')}). Redirects can be used to hide the final destination.`,
              evidence: uniqueHosts.join(' → '),
              scoreImpact: 8
            });
            // recompute score lightly (cap at 100) and update level
            const extra = 8;
            report.riskScore = Math.min(100, report.riskScore + extra);
            report.riskLevel = report.riskScore >= 75 ? 'Critical Risk' : report.riskScore >= 50 ? 'High Risk' : report.riskScore >= 25 ? 'Moderate Risk' : 'Low Risk';
            report.riskLevelKey = report.riskScore >= 75 ? 'critical' : report.riskScore >= 50 ? 'high' : report.riskScore >= 25 ? 'moderate' : 'low';
            report.summary = report.summary.replace(/^(Low Risk|Moderate Risk|High Risk|Critical Risk) \(\d+\/100\)/, `${report.riskLevel} (${report.riskScore}/100)`);
          }
        }
      } catch (e) {
        report.redirectChain = [{ url: report.urls[0], error: e.message }];
      }
    }

    const id = generateId();
    const createdAt = nowIso();
    const inputPreview = (payload.url || payload.subject || payload.text || payload.extractedText || payload.body || '').slice(0, 500);
    const meta = { ...payload.meta, sender: payload.sender || undefined, subject: payload.subject || undefined, attachmentNames: (payload.attachments || []).map(a => a.name) };

    db.prepare(`
      INSERT INTO analyses (id, created_at, input_type, input_text, input_meta, risk_score, risk_level, confidence, summary, report_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, createdAt, payload.inputType, inputPreview, JSON.stringify(meta), report.riskScore, report.riskLevel, report.confidence, report.summary, JSON.stringify(report));

    const insertFinding = db.prepare(`INSERT INTO findings (analysis_id, category, severity, title, detail, evidence, score_impact) VALUES (?, ?, ?, ?, ?, ?, ?)`);
    const insertLookup = db.prepare(`INSERT INTO threat_lookups (analysis_id, source, query, status, verdict, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`);
    db.exec('BEGIN');
    try {
      for (const f of report.findings) {
        insertFinding.run(id, f.category, f.severity, f.title, f.detail, f.evidence || null, Number(f.scoreImpact || 0));
      }
      for (const r of (report.reputationResults || [])) {
        insertLookup.run(id, r.source, r.query, r.status, r.verdict || null, r.details || null, createdAt);
      }
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }

    res.json({ id, createdAt, ...report });
  } catch (err) {
    console.error('Analyze error:', err);
    res.status(err.status || 500).json({ error: err.message || 'Analysis failed.' });
  }
});

app.get('/api/history', (req, res) => {
  const q = sanitizeString(String(req.query.q || ''), 200).toLowerCase();
  const type = sanitizeString(String(req.query.type || ''), 30);
  const level = sanitizeString(String(req.query.level || ''), 30);
  const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 200);

  let sql = 'SELECT * FROM analyses WHERE 1=1';
  const params = [];
  if (type && type !== 'all') { sql += ' AND input_type = ?'; params.push(type); }
  if (level && level !== 'all') {
    // map level key
    const map = { low: 'Low Risk', moderate: 'Moderate Risk', high: 'High Risk', critical: 'Critical Risk' };
    sql += ' AND risk_level = ?';
    params.push(map[level] || level);
  }
  if (q) {
    sql += ' AND (lower(input_text) LIKE ? OR lower(summary) LIKE ? OR lower(risk_level) LIKE ? OR lower(input_type) LIKE ?)';
    const like = `%${q}%`;
    params.push(like, like, like, like);
  }
  sql += ' ORDER BY datetime(created_at) DESC LIMIT ?';
  params.push(limit);
  const rows = db.prepare(sql).all(...params);
  res.json({ items: rows.map(rowToReport) });
});

app.get('/api/history/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM analyses WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Analysis not found.' });
  res.json(rowToReport(row));
});

app.delete('/api/history/:id', (req, res) => {
  const info = db.prepare('DELETE FROM analyses WHERE id = ?').run(req.params.id);
  if (info.changes === 0) return res.status(404).json({ error: 'Analysis not found.' });
  res.json({ ok: true });
});

app.delete('/api/history', (_req, res) => {
  db.exec('DELETE FROM threat_lookups; DELETE FROM findings; DELETE FROM analyses;');
  res.json({ ok: true });
});

app.get('/api/stats', (_req, res) => {
  const total = db.prepare('SELECT COUNT(*) as c FROM analyses').get().c;
  const high = db.prepare("SELECT COUNT(*) as c FROM analyses WHERE risk_level IN ('High Risk','Critical Risk')").get().c;
  const critical = db.prepare("SELECT COUNT(*) as c FROM analyses WHERE risk_level = 'Critical Risk'").get().c;
  const avg = db.prepare('SELECT AVG(risk_score) as a FROM analyses').get().a;
  const recent = db.prepare('SELECT * FROM analyses ORDER BY datetime(created_at) DESC LIMIT 5').all().map(rowToReport);
  const byType = db.prepare('SELECT input_type, COUNT(*) as count FROM analyses GROUP BY input_type').all();
  const byLevel = db.prepare('SELECT risk_level, COUNT(*) as count FROM analyses GROUP BY risk_level').all();
  res.json({
    total,
    highRisk: high,
    criticalRisk: critical,
    averageScore: avg == null ? 0 : Math.round(avg),
    recent,
    byType,
    byLevel
  });
});

app.get('/api/threat-intel/status', (_req, res) => {
  const sources = getThreatIntelStatus();
  // last lookup per source
  const lastLookups = db.prepare(`
    SELECT source, MAX(created_at) as last_at, 
      SUM(CASE WHEN status IN ('ok','hit','clean') THEN 1 ELSE 0 END) as ok_count,
      SUM(CASE WHEN status IN ('error','timeout') THEN 1 ELSE 0 END) as err_count
    FROM threat_lookups GROUP BY source
  `).all();
  const bySource = {};
  for (const r of lastLookups) bySource[r.source] = r;
  res.json({ sources: sources.map(s => ({ ...s, lastLookup: bySource[s.name]?.last_at || null, okCount: bySource[s.name]?.ok_count || 0, errorCount: bySource[s.name]?.err_count || 0 })) });
});

app.get('/api/settings', (_req, res) => {
  const stored = getAllSettings();
  res.json({
    settings: {
      retentionDays: Number(stored.retentionDays || 30),
      autoClearHistory: stored.autoClearHistory === 'true',
      storeInputText: stored.storeInputText !== 'false', // default true
      ...stored
    },
    privacy: {
      storesPasswords: false,
      storesOtps: false,
      storesPaymentCredentials: false,
      note: 'ScamShield stores analysis summaries and submitted text for history (configurable). Never submit passwords, OTPs, or payment card numbers.'
    }
  });
});

app.post('/api/settings', (req, res) => {
  const body = req.body || {};
  const allowed = ['retentionDays', 'autoClearHistory', 'storeInputText'];
  for (const k of allowed) {
    if (k in body) setSetting(k, String(body[k]));
  }
  res.json({ ok: true, settings: getAllSettings() });
});

// Serve built client
const clientDist = path.resolve(__dirname, '../../client/dist');
if (fs.existsSync(clientDist)) {
  app.use(express.static(clientDist));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(clientDist, 'index.html'));
  });
}

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  console.log(`ScamShield AI server running on http://localhost:${PORT}`);
});
