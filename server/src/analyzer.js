import { analyzeUrl, analyzeMessage, analyzeEmail, analyzeOffer, extractUrls, dedupeFindings } from './rules.js';
import { lookupReputation } from './reputation.js';

function clamp(n, min, max) { return Math.max(min, Math.min(max, n)); }

function scoreFromFindings(findings) {
  let score = 0;
  for (const f of findings) {
    score += Number(f.scoreImpact || 0);
  }
  // cap and floor
  score = clamp(Math.round(score), 0, 100);
  return score;
}

function levelForScore(score) {
  if (score >= 75) return 'Critical Risk';
  if (score >= 50) return 'High Risk';
  if (score >= 25) return 'Moderate Risk';
  return 'Low Risk';
}

function levelKey(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'moderate';
  return 'low';
}

function confidenceFromSignals({ findings, reputationResults, hasInput, urlCount }) {
  // Confidence is about how much evidence we have, NOT how dangerous it is.
  let confidence = 25;
  if (hasInput) confidence += 15;
  const evidenceCount = findings.filter(f => f.severity !== 'info').length;
  confidence += Math.min(evidenceCount * 6, 30);
  if (urlCount > 0) confidence += 8;
  const completedLookups = reputationResults.filter(r => r.status === 'ok' || r.status === 'hit' || r.status === 'clean').length;
  confidence += Math.min(completedLookups * 10, 20);
  const errored = reputationResults.filter(r => r.status === 'error' || r.status === 'timeout').length;
  if (errored > 0) confidence -= 5;
  return clamp(Math.round(confidence), 10, 98);
}

function summarize({ score, level, findings, reputationResults, inputType }) {
  const top = findings.filter(f => f.severity !== 'info').slice(0, 3).map(f => f.title);
  const repHit = reputationResults.find(r => r.verdict === 'malicious' || r.verdict === 'suspicious');
  if (repHit) {
    return `${level} (${score}/100). Threat intelligence reported "${repHit.verdict}" for a checked indicator. Key signals: ${top.join('; ') || 'see details'}.`;
  }
  if (top.length === 0) {
    return `${level} (${score}/100). No strong scam indicators were detected from the available ${inputType} signals. This is not a guarantee of safety.`;
  }
  return `${level} (${score}/100). Detected ${top.length} key signal(s): ${top.join('; ')}.`;
}

function recommendationsFor({ levelKey: lk, findings, reputationResults, inputType }) {
  const recs = [];
  const hasCred = findings.some(f => /credential|password|otp/i.test(f.title));
  const hasPayment = findings.some(f => /payment|upfront|hard-to-reverse/i.test(f.title));
  const hasUrl = findings.some(f => f.category === 'url');
  const hasThreat = findings.some(f => /threat|urgency/i.test(f.title));
  const repHit = reputationResults.some(r => r.verdict === 'malicious' || r.verdict === 'suspicious');

  if (repHit) recs.push('Do not open the link or interact with the sender. A threat-intelligence source flagged this indicator.');
  if (hasCred) recs.push('Do not share passwords, OTPs, verification codes, or card details. Contact the service using its official app or website.');
  if (hasPayment) recs.push('Do not send money, gift cards, crypto, or wire transfers to this party. Use only verified payment channels.');
  if (hasThreat) recs.push('Pause and verify independently. Urgency and threats are common pressure tactics used by scammers.');
  if (hasUrl) recs.push('Do not click suspicious links. Manually type the official website address or use a bookmarked official link.');
  if (inputType === 'email') recs.push('Verify the sender through a separate official channel. Do not reply to the suspicious email directly.');
  if (inputType === 'offer') recs.push('Research the company/offer independently and be skeptical of guaranteed returns or secret systems.');
  if (lk === 'low') recs.push('No strong indicators were found, but remain cautious. Verify unexpected requests before taking action.');
  if (recs.length === 0) recs.push('Verify the source through an official channel before taking any action.');
  // dedupe
  return [...new Set(recs)].slice(0, 6);
}

export async function analyzeInput(payload) {
  const inputType = payload.inputType;
  const startedAt = Date.now();
  const allFindings = [];
  const urlReports = [];
  let extractedText = payload.text || '';
  let urls = [];

  if (inputType === 'url') {
    const url = (payload.url || payload.text || '').trim();
    if (!url) throw Object.assign(new Error('URL is required.'), { status: 400 });
    urls = [url];
    const r = analyzeUrl(url, 'url');
    urlReports.push(r);
    allFindings.push(...r.findings);
  } else if (inputType === 'message') {
    const text = (payload.text || '').trim();
    if (!text) throw Object.assign(new Error('Message text is required.'), { status: 400 });
    const r = analyzeMessage(text, 'message');
    allFindings.push(...r.findings);
    urls.push(...(r.urls || []));
  } else if (inputType === 'email') {
    const { sender, subject, body, attachments } = payload;
    const bodyText = (body || payload.text || '').trim();
    if (!bodyText && !subject && !sender) throw Object.assign(new Error('Email content is required (sender, subject, or body).'), { status: 400 });
    const r = analyzeEmail({ sender, subject, body: bodyText, attachments: attachments || [] });
    allFindings.push(...r.findings);
    urls.push(...(r.urls || []));
    extractedText = `From: ${sender || ''}\nSubject: ${subject || ''}\n\n${bodyText}`;
  } else if (inputType === 'offer') {
    const text = (payload.text || '').trim();
    if (!text) throw Object.assign(new Error('Offer/ad text is required.'), { status: 400 });
    const r = analyzeOffer(text);
    allFindings.push(...r.findings);
    urls.push(...(r.urls || []));
  } else if (inputType === 'screenshot') {
    const text = (payload.extractedText || payload.text || '').trim();
    if (!text) throw Object.assign(new Error('No readable text was extracted from the screenshot. Please upload a clearer image or enter the text manually.'), { status: 400 });
    extractedText = text;
    // treat extracted text as message + URL extraction
    const r = analyzeMessage(text, 'screenshot');
    allFindings.push(...r.findings);
    urls.push(...(r.urls || []));
  } else {
    throw Object.assign(new Error('Unsupported input type.'), { status: 400 });
  }

  // Analyze URLs found in content (dedup, limit)
  const uniqueUrls = [...new Set(urls)].slice(0, 5);
  for (const u of uniqueUrls) {
    if (inputType === 'url' && urlReports.length > 0) continue; // already analyzed
    const r = analyzeUrl(u, 'url');
    urlReports.push(r);
    // add URL findings but mark category as url
    for (const f of r.findings) {
      if (f.title === 'No obvious URL red flags detected' && uniqueUrls.length > 0 && inputType !== 'url') continue;
      allFindings.push({ ...f, evidence: f.evidence || u });
    }
  }

  // Reputation lookups (real but only for configured sources / safe public checks)
  const reputationResults = [];
  for (const u of uniqueUrls.slice(0, 3)) {
    const reps = await lookupReputation(u);
    reputationResults.push(...reps);
    for (const rep of reps) {
      if (rep.verdict === 'malicious') {
        allFindings.push({ category: 'reputation', severity: 'critical', title: `Threat intelligence match: ${rep.source}`, detail: rep.details || `The indicator was reported as malicious by ${rep.source}.`, evidence: u, scoreImpact: 35 });
      } else if (rep.verdict === 'suspicious') {
        allFindings.push({ category: 'reputation', severity: 'high', title: `Suspicious indicator reported: ${rep.source}`, detail: rep.details || `${rep.source} reported this indicator as suspicious.`, evidence: u, scoreImpact: 20 });
      } else if (rep.status === 'clean' || rep.verdict === 'clean') {
        allFindings.push({ category: 'reputation', severity: 'info', title: `No known threat match: ${rep.source}`, detail: `${rep.source} returned no known-malicious match for this indicator. This does NOT guarantee safety.`, evidence: u, scoreImpact: 0 });
      } else if (rep.status === 'not_configured') {
        // no finding, but reported in lookups
      } else if (rep.status === 'error' || rep.status === 'timeout') {
        allFindings.push({ category: 'reputation', severity: 'info', title: `Threat lookup unavailable: ${rep.source}`, detail: rep.details || `Could not complete lookup.`, evidence: u, scoreImpact: 0 });
      }
    }
  }

  const findings = dedupeFindings(allFindings);
  // Sort: critical/high first
  const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9) || (b.scoreImpact - a.scoreImpact));

  const score = scoreFromFindings(findings);
  const level = levelForScore(score);
  const lk = levelKey(score);
  const confidence = confidenceFromSignals({ findings, reputationResults, hasInput: !!extractedText || urls.length > 0, urlCount: uniqueUrls.length });
  const summary = summarize({ score, level, findings, reputationResults, inputType });
  const recommendations = recommendationsFor({ levelKey: lk, findings, reputationResults, inputType });

  return {
    inputType,
    extractedText: extractedText ? String(extractedText).slice(0, 10000) : null,
    urls: uniqueUrls,
    urlReports: urlReports.map(r => ({ url: r.url, valid: r.valid, host: r.host || null, scheme: r.scheme || null })),
    riskScore: score,
    riskLevel: level,
    riskLevelKey: lk,
    confidence,
    summary,
    findings,
    recommendations,
    reputationResults,
    meta: {
      engine: 'scamshield-rules-v1',
      analyzedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      modules: [
        'input_validation',
        ...(inputType === 'screenshot' ? ['ocr_text_extraction'] : []),
        'rule_based_detection',
        ...(uniqueUrls.length ? ['url_domain_intelligence'] : []),
        ...(reputationResults.length ? ['threat_reputation_lookup'] : []),
        'risk_scoring',
        'explainability'
      ]
    }
  };
}
