import type { AnalysisReport, Finding, InputType, ReputationResult } from './types';

// Client-side mirror of the deterministic detection engine.
// Used when the backend API is unavailable (e.g. static GitHub Pages deployment).
// This performs REAL rule-based analysis - not hardcoded demo results.

const SUSPICIOUS_TLDS = new Set(['zip','mov','top','xyz','click','gq','tk','ml','cf','ga','work','support','country','stream','download','loan','win','review','monster','cam','rest','fit','bar']);
const BRAND_TARGETS = [
  { brand: 'google', legit: ['google.com','accounts.google.com','mail.google.com'] },
  { brand: 'paypal', legit: ['paypal.com'] },
  { brand: 'apple', legit: ['apple.com','icloud.com'] },
  { brand: 'microsoft', legit: ['microsoft.com','live.com','outlook.com'] },
  { brand: 'amazon', legit: ['amazon.com','amazon.co.uk','amazon.in'] },
  { brand: 'facebook', legit: ['facebook.com','fb.com'] },
  { brand: 'instagram', legit: ['instagram.com'] },
  { brand: 'whatsapp', legit: ['whatsapp.com'] },
  { brand: 'netflix', legit: ['netflix.com'] },
  { brand: 'binance', legit: ['binance.com'] },
  { brand: 'coinbase', legit: ['coinbase.com'] },
  { brand: 'chase', legit: ['chase.com'] },
  { brand: 'dhl', legit: ['dhl.com'] },
];
const URGENCY = [/\b(act now|urgent|immediately|right now|within \d+\s*(minutes?|hours?)|final warning|last chance|limited time|expires? (today|soon|in)|don't delay|asap)\b/i];
const CREDS = [/\b(password|passcode|otp|one[- ]time (code|password)|verification code|2fa code|security code|pin|cvv|ssn|social security|banking details?|card number|login credentials?)\b/i];
const PAYMENT = [/\b(gift card|wire transfer|western union|moneygram|crypto(currency)?|bitcoin|btc|eth|usdt|zelle|cashapp|venmo|bank transfer|pay(ment)? (now|immediately|today)|upfront fee|processing fee|activation fee|deposit)\b/i];
const THREAT = [/\b(account (will be|has been) (suspended|closed|locked|terminated)|legal action|arrest|fine|penalty|you will lose|permanently (deleted|blocked)|unauthorized (access|transaction)|suspicious activity)\b/i];
const IMPERSONATION = [/\b(we are (from|with)|this is (official|support)|customer (support|service)|security team|bank representative|government|irs|tax department|police|microsoft support|apple support|amazon support|your bank)\b/i];
const PRIZE = [/\b(you('ve| have)? won|congratulations|selected|winner|lottery|prize|reward|free (gift|iphone|money|crypto)|claim (now|your)|giveaway)\b/i];
const OFFER = [/\b(guaranteed (profit|return|income)|risk[- ]free|double your (money|investment)|100% (profit|safe|guaranteed)|get rich|passive income|secret (method|system)|no experience needed|earn \$?\d[\d,]* (per|a) (day|week|hour)|limited spots?)\b/i];

function f(category: string, severity: Finding['severity'], title: string, detail: string, evidence: string | null, scoreImpact: number): Finding {
  return { category, severity, title, detail, evidence, scoreImpact };
}
function matches(text: string, patterns: RegExp[]) { return patterns.map(p => text.match(p)?.[0]).filter(Boolean) as string[]; }
function extractUrls(text: string): string[] {
  const m = text.match(/https?:\/\/[^\s<>"')\]]+/gi) || [];
  return [...new Set(m.map(u => u.replace(/[.,;:!?]+$/, '')))];
}
function baseDomain(host: string) { const p = host.split('.').filter(Boolean); return p.length <= 2 ? host : p.slice(-2).join('.'); }
function isIpHost(host: string) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host); }
function normalizeLookalike(s: string) { return s.replace(/0/g,'o').replace(/1/g,'l').replace(/3/g,'e').replace(/5/g,'s').replace(/@/g,'a').replace(/rn/g,'m').replace(/vv/g,'w'); }
function levenshtein(a: string, b: string) {
  const m=a.length,n=b.length; const dp=Array.from({length:m+1},()=>Array(n+1).fill(0));
  for(let i=0;i<=m;i++)dp[i][0]=i; for(let j=0;j<=n;j++)dp[0][j]=j;
  for(let i=1;i<=m;i++) for(let j=1;j<=n;j++) dp[i][j]=Math.min(dp[i-1][j]+1,dp[i][j-1]+1,dp[i-1][j-1]+(a[i-1]===b[j-1]?0:1));
  return dp[m][n];
}

function analyzeUrl(urlStr: string): { findings: Finding[]; host: string | null; valid: boolean; scheme: string | null } {
  const findings: Finding[] = [];
  let parsed: URL;
  try { parsed = new URL(urlStr); } catch {
    findings.push(f('url','high','Malformed URL','The URL could not be parsed. Malformed links are commonly used to hide the real destination.', urlStr, 18));
    return { findings, host: null, valid: false, scheme: null };
  }
  const host = parsed.hostname.toLowerCase();
  const full = parsed.href;
  const scheme = parsed.protocol.replace(':','');
  const tld = host.split('.').pop() || '';
  const base = baseDomain(host);
  const subCount = host.split('.').length - 2;
  if (!['http','https'].includes(scheme)) findings.push(f('url','critical','Dangerous URL scheme',`The URL uses the "${scheme}:" scheme, which can be used to execute actions or obscure content.`, `${scheme}:`, 35));
  if (scheme === 'http') findings.push(f('url','medium','No HTTPS encryption','The link uses plain HTTP. Legitimate services handling sensitive actions usually use HTTPS.', full, 10));
  if (isIpHost(host)) findings.push(f('url','high','IP address used as host','The link points directly to an IP address instead of a domain name, which is common in phishing infrastructure.', host, 20));
  if (parsed.username || parsed.password || full.includes('@')) findings.push(f('url','high','Userinfo/deceptive "@" in URL','The URL contains user info or an "@" symbol, which can trick users into thinking they are on a trusted domain.', full, 22));
  if (host.startsWith('xn--') || host.includes('.xn--')) findings.push(f('url','high','Punycode/IDN domain','The domain uses punycode (internationalized encoding), which can be abused for lookalike characters.', host, 18));
  if (full.length > 120) findings.push(f('url','medium','Unusually long URL',`The URL is very long (${full.length} characters), which can hide the real destination or suspicious parameters.`, full.slice(0,140)+'…', 8));
  if (subCount >= 3) findings.push(f('url','medium','Excessive subdomains',`The hostname has ${subCount} subdomains, which can be used to make a misleading address like "trusted.brand.evil.com".`, host, 10));
  if (SUSPICIOUS_TLDS.has(tld)) findings.push(f('url','medium','Higher-risk TLD',`The ".${tld}" TLD is frequently abused in scam campaigns. This is not proof of malice, but it increases risk.`, host, 8));
  if (parsed.port && !['80','443',''].includes(parsed.port)) findings.push(f('url','medium','Unusual port',`The URL uses a non-standard port (${parsed.port}).`, `${host}:${parsed.port}`, 6));
  if (/(\b(login|signin|verify|verification|secure|update|account|wallet|confirm|password|billing|suspend|unlock)\b)/i.test(parsed.pathname + parsed.search))
    findings.push(f('url','medium','Sensitive-action keywords in link','The URL path/query contains keywords often used in credential-harvesting pages.', parsed.pathname + parsed.search, 8));

  const hostLabel = host.replace(/^www\./,'');
  const labels = hostLabel.split('.');
  const sld = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
  const normalizedSld = normalizeLookalike(sld);
  for (const target of BRAND_TARGETS) {
    const isLegit = target.legit.some(d => host === d || host.endsWith('.'+d));
    if (isLegit) continue;
    const containsBrand = sld.includes(target.brand) || normalizedSld.includes(target.brand);
    const looksLike = levenshtein(normalizedSld, target.brand) <= 2 && normalizedSld !== target.brand;
    const brandInSub = labels.slice(0,-2).some(l => l.includes(target.brand));
    if (containsBrand && host !== target.brand + '.com') { findings.push(f('url','high','Possible brand impersonation in domain',`The domain contains "${target.brand}" but is not an official ${target.brand} domain. This is a common phishing pattern.`, host, 24)); break; }
    else if (looksLike) { findings.push(f('url','high','Lookalike domain',`The domain "${host}" resembles "${target.brand}" (possible typosquat/lookalike).`, host, 24)); break; }
    else if (brandInSub) { findings.push(f('url','high','Brand name used in misleading subdomain',`The brand "${target.brand}" appears in a subdomain, but the real registered domain is "${base}".`, host, 22)); break; }
  }
  const redirectParams = ['redirect','url','next','continue','return','goto','dest','destination','r','u'];
  for (const [k,v] of parsed.searchParams.entries()) {
    if (redirectParams.includes(k.toLowerCase()) && /^https?:/i.test(v)) {
      try { const dh = new URL(v).hostname.toLowerCase(); if (baseDomain(dh) !== base) { findings.push(f('url','medium','External redirect parameter',`The URL contains a redirect parameter ("${k}") pointing to a different domain.`, `${k}=${v}`, 10)); break; } } catch {}
    }
  }
  if (findings.length === 0) findings.push(f('url','info','No obvious URL red flags detected','Basic structural checks did not find common phishing URL patterns. This does NOT guarantee the site is safe.', host, 0));
  return { findings, host, valid: true, scheme };
}

function analyzeText(text: string, category: 'message'|'email'|'offer'|'screenshot'): Finding[] {
  const findings: Finding[] = [];
  const t = (text || '').trim();
  if (!t) return [f(category,'info','No text provided','No content was provided for analysis.', null, 0)];
  const urg = matches(t, URGENCY);
  if (urg.length) findings.push(f(category,'high','Urgency / pressure language','The content uses urgency to push you into acting quickly, a common social-engineering tactic.', urg.slice(0,3).join(', '), 16));
  const creds = matches(t, CREDS);
  if (creds.length) findings.push(f(category,'critical','Request for sensitive credentials','The content asks for or references sensitive credentials (OTP/password/card/SSN). Legitimate services rarely request these over unsolicited messages.', creds.slice(0,4).join(', '), 28));
  const pay = matches(t, PAYMENT);
  if (pay.length) findings.push(f(category,'high','Suspicious payment instruction','The content references payment methods often abused by scammers (gift cards, wire, crypto, upfront fees).', pay.slice(0,4).join(', '), 20));
  const threat = matches(t, THREAT);
  if (threat.length) findings.push(f(category,'high','Threat / fear tactic','The content uses threats or fear (account suspension, legal action) to coerce a response.', threat.slice(0,3).join(', '), 16));
  const imp = matches(t, IMPERSONATION);
  if (imp.length) findings.push(f(category,'medium','Possible impersonation language','The content claims authority or official identity. Verify through an official channel, not by replying.', imp.slice(0,3).join(', '), 12));
  const prize = matches(t, PRIZE);
  if (prize.length) findings.push(f(category,'medium','Prize / reward lure','The content promises a prize or reward, which is a common lure.', prize.slice(0,3).join(', '), 12));
  const urls = extractUrls(t);
  if (urls.length) findings.push(f(category,'medium','Link(s) present',`The content contains ${urls.length} link(s). Links in unsolicited messages should be treated with caution.`, urls.slice(0,3).join(' | '), 6 + Math.min(urls.length,3)*2));
  if (/\b(dear (customer|user|sir|madam|friend)|valued customer)\b/i.test(t) && (urg.length||creds.length||threat.length)) findings.push(f(category,'low','Generic greeting','The content uses a generic greeting instead of your name, which is common in mass phishing.', null, 3));
  if (category === 'offer') {
    const offerHits = matches(t, OFFER);
    if (offerHits.length) findings.push(f('offer','high','Unrealistic or manipulative offer claims','The offer uses unrealistic promises or manipulative marketing patterns commonly seen in scams.', offerHits.slice(0,4).join(', '), 22));
    if (/\b(upfront|advance|registration|activation|processing|release)\b.{0,30}\b(fee|payment|deposit|charge)\b/i.test(t)) findings.push(f('offer','high','Upfront fee request','The offer asks for an upfront/processing fee. This is a common advance-fee fraud pattern.', null, 20));
    if (/\b(guaranteed|no risk|risk free|sure profit)\b/i.test(t) && /\b(invest|return|profit|crypto|forex|trading)\b/i.test(t)) findings.push(f('offer','critical','Guaranteed investment return claim','Legitimate investments do not guarantee risk-free profits. This is a strong scam indicator.', null, 28));
    if (/\b(send|pay|deposit)\b/i.test(t) && /\b(gift card|crypto|bitcoin|usdt|wire|western union)\b/i.test(t)) findings.push(f('offer','critical','Payment via hard-to-reverse method','The offer requests payment via a hard-to-reverse method (gift cards/crypto/wire).', null, 26));
  }
  if (findings.length === 0) findings.push(f(category,'info','No obvious scam signals detected','The text did not match common phishing or social-engineering patterns. This does NOT guarantee it is safe.', null, 0));
  return findings;
}

function dedupe(findings: Finding[]) {
  const seen = new Set<string>(); const out: Finding[] = [];
  for (const x of findings) { const k = `${x.category}|${x.title}|${x.evidence||''}`; if (seen.has(k)) continue; seen.add(k); out.push(x); }
  return out;
}
function clamp(n:number,min:number,max:number){return Math.max(min,Math.min(max,n));}
function scoreFrom(findings: Finding[]){ return clamp(Math.round(findings.reduce((s,f)=>s+(Number(f.scoreImpact)||0),0)),0,100); }
function levelFor(score:number){ if(score>=75) return {label:'Critical Risk',key:'critical' as const}; if(score>=50) return {label:'High Risk',key:'high' as const}; if(score>=25) return {label:'Moderate Risk',key:'moderate' as const}; return {label:'Low Risk',key:'low' as const}; }

export async function analyzeLocally(payload: { inputType: InputType; url?: string; text?: string; sender?: string; subject?: string; body?: string; extractedText?: string; attachments?: {name:string}[] }): Promise<AnalysisReport> {
  const t0 = performance.now();
  const inputType = payload.inputType;
  let findings: Finding[] = [];
  let urls: string[] = [];
  let extractedText = payload.text || '';

  if (inputType === 'url') {
    const url = (payload.url || payload.text || '').trim();
    if (!url) throw new Error('URL is required.');
    urls = [url];
    findings.push(...analyzeUrl(url).findings);
  } else if (inputType === 'message') {
    const text = (payload.text || '').trim();
    if (!text) throw new Error('Message text is required.');
    findings.push(...analyzeText(text, 'message'));
    urls = extractUrls(text);
  } else if (inputType === 'email') {
    const sender = (payload.sender||'').trim();
    const subject = (payload.subject||'').trim();
    const body = (payload.body || payload.text || '').trim();
    if (!body && !subject && !sender) throw new Error('Email content is required.');
    const combined = `Subject: ${subject}\nFrom: ${sender}\n\n${body}`;
    extractedText = combined;
    findings.push(...analyzeText(combined, 'email').filter(x => x.title !== 'No obvious scam signals detected'));
    // sender checks
    const emailMatch = sender.match(/([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    if (sender && !emailMatch) findings.push(f('email','medium','Sender is not a normal email address','The sender field could not be parsed as a standard email address.', sender, 8));
    if (emailMatch) {
      const domain = emailMatch[2].toLowerCase();
      const freeDomains = ['gmail.com','yahoo.com','outlook.com','hotmail.com','proton.me','protonmail.com','icloud.com','aol.com'];
      const brandClaim = BRAND_TARGETS.find(b => (subject+' '+body).toLowerCase().includes(b.brand) && !b.legit.some(d => domain===d || domain.endsWith('.'+d)));
      if (freeDomains.includes(domain) && brandClaim) findings.push(f('email','high','Free email account claiming a brand',`The message mentions "${brandClaim.brand}" but was sent from a free mail domain (${domain}), not an official ${brandClaim.brand} domain.`, sender, 18));
      const nameMatch = sender.match(/^"?([^"<]+)"?\s*<([^>]+)>/);
      if (nameMatch) {
        const display = nameMatch[1].toLowerCase();
        for (const b of BRAND_TARGETS) { if (display.includes(b.brand) && !b.legit.some(d => domain===d || domain.endsWith('.'+d))) { findings.push(f('email','high','Display name / sender domain mismatch',`The display name references "${b.brand}" but the actual sender domain is "${domain}".`, sender, 20)); break; } }
      }
      // lookalike sender domain
      const sld = domain.split('.').slice(-2,-1)[0] || '';
      const norm = normalizeLookalike(sld);
      for (const target of BRAND_TARGETS) { const isLegit = target.legit.some(d => domain===d || domain.endsWith('.'+d)); if (isLegit) continue; if ((sld.includes(target.brand) || (levenshtein(norm,target.brand) <= 2 && norm !== target.brand))) { findings.push(f('email','high','Sender domain looks like a brand impersonation',`Sender domain "${domain}" resembles "${target.brand}" but is not official.`, domain, 22)); break; } }
    }
    for (const att of (payload.attachments||[])) {
      const name = String(att.name||'').trim(); if (!name) continue;
      if (/\.(exe|scr|bat|cmd|com|js|vbs|vbe|ps1|jar|apk|iso|img|hta|lnk|msi|dll|chm|reg)$/i.test(name)) findings.push(f('email','critical','Potentially dangerous attachment name',`Attachment "${name}" has a file type commonly used to deliver malware or phishing. Do not open it. (Name/metadata checked only; file was not executed.)`, name, 28));
      else if (/\.(zip|rar|7z|gz|tar|html?|svg|docm|xlsm|pptm)$/i.test(name)) findings.push(f('email','high','Risky attachment type',`Attachment "${name}" is a file type that can carry malicious content. Handle with caution.`, name, 14));
    }
    urls = extractUrls(combined);
    if (findings.length === 0) findings.push(f('email','info','No obvious scam signals detected','The email did not match common phishing patterns. This does NOT guarantee it is safe.', null, 0));
  } else if (inputType === 'offer') {
    const text = (payload.text || '').trim();
    if (!text) throw new Error('Offer/ad text is required.');
    findings.push(...analyzeText(text, 'offer'));
    urls = extractUrls(text);
  } else if (inputType === 'screenshot') {
    const text = (payload.extractedText || payload.text || '').trim();
    if (!text) throw new Error('No readable text was extracted from the screenshot. Please upload a clearer image or enter the text manually.');
    extractedText = text;
    findings.push(...analyzeText(text, 'screenshot'));
    urls = extractUrls(text);
  }

  // analyze found URLs
  const uniqueUrls = [...new Set(urls)].slice(0, 5);
  const urlReports: AnalysisReport['urlReports'] = [];
  for (const u of uniqueUrls) {
    if (inputType === 'url') { urlReports.push({ url: u, valid: true, host: (()=>{try{return new URL(u).hostname}catch{return null}})(), scheme: (()=>{try{return new URL(u).protocol.replace(':','')}catch{return null}})() }); continue; }
    const r = analyzeUrl(u);
    urlReports.push({ url: u, valid: r.valid, host: r.host, scheme: r.scheme });
    for (const ff of r.findings) { if (ff.title === 'No obvious URL red flags detected') continue; findings.push({ ...ff, evidence: ff.evidence || u }); }
  }

  // local mode: no external reputation lookups (honest)
  const reputationResults: ReputationResult[] = uniqueUrls.length > 0 ? [
    { source: 'URLhaus (abuse.ch)', query: uniqueUrls[0], status: 'not_configured', verdict: 'unknown', details: 'Live threat-intelligence lookup is unavailable in local/static mode. Run the ScamShield backend to enable real lookups.' },
    { source: 'Google Safe Browsing', query: uniqueUrls[0], status: 'not_configured', verdict: 'unknown', details: 'Not configured. Run backend with GOOGLE_SAFE_BROWSING_API_KEY to enable.' },
    { source: 'VirusTotal', query: uniqueUrls[0], status: 'not_configured', verdict: 'unknown', details: 'Not configured. Run backend with VIRUSTOTAL_API_KEY to enable.' },
  ] : [];

  findings = dedupe(findings);
  const sevOrder: Record<string,number> = { critical:0, high:1, medium:2, low:3, info:4 };
  findings.sort((a,b)=>(sevOrder[a.severity]??9)-(sevOrder[b.severity]??9) || (b.scoreImpact-a.scoreImpact));
  const riskScore = scoreFrom(findings);
  const level = levelFor(riskScore);
  const evidenceCount = findings.filter(x=>x.severity!=='info').length;
  const confidence = clamp(30 + Math.min(evidenceCount*7, 35) + (uniqueUrls.length?10:0) + (extractedText?10:0), 10, 92);

  const top = findings.filter(x=>x.severity!=='info').slice(0,3).map(x=>x.title);
  const summary = top.length === 0
    ? `${level.label} (${riskScore}/100). No strong scam indicators were detected from the available ${inputType} signals. This is not a guarantee of safety.`
    : `${level.label} (${riskScore}/100). Detected ${top.length} key signal(s): ${top.join('; ')}.`;

  const recs: string[] = [];
  const hasCred = findings.some(ff=>/credential|password|otp/i.test(ff.title));
  const hasPayment = findings.some(ff=>/payment|upfront|hard-to-reverse/i.test(ff.title));
  const hasUrl = findings.some(ff=>ff.category==='url');
  const hasThreat = findings.some(ff=>/threat|urgency/i.test(ff.title));
  if (hasCred) recs.push('Do not share passwords, OTPs, verification codes, or card details. Contact the service using its official app or website.');
  if (hasPayment) recs.push('Do not send money, gift cards, crypto, or wire transfers to this party. Use only verified payment channels.');
  if (hasThreat) recs.push('Pause and verify independently. Urgency and threats are common pressure tactics used by scammers.');
  if (hasUrl) recs.push('Do not click suspicious links. Manually type the official website address or use a bookmarked official link.');
  if (inputType === 'email') recs.push('Verify the sender through a separate official channel. Do not reply to the suspicious email directly.');
  if (inputType === 'offer') recs.push('Research the company/offer independently and be skeptical of guaranteed returns or secret systems.');
  if (level.key === 'low') recs.push('No strong indicators were found, but remain cautious. Verify unexpected requests before taking action.');
  if (recs.length === 0) recs.push('Verify the source through an official channel before taking any action.');

  return {
    inputType,
    extractedText: extractedText ? String(extractedText).slice(0, 10000) : null,
    urls: uniqueUrls,
    urlReports,
    riskScore,
    riskLevel: level.label,
    riskLevelKey: level.key,
    confidence,
    summary,
    findings,
    recommendations: [...new Set(recs)].slice(0,6),
    reputationResults,
    meta: {
      engine: 'scamshield-rules-v1-local',
      analyzedAt: new Date().toISOString(),
      durationMs: Math.round(performance.now() - t0),
      modules: ['input_validation', ...(inputType==='screenshot'?['ocr_text_extraction']:[]), 'rule_based_detection', ...(uniqueUrls.length?['url_domain_intelligence']:[]), 'risk_scoring', 'explainability']
    }
  };
}
