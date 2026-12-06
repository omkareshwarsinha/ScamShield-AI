// Deterministic detection rules. Each rule returns findings with score impacts.
// Findings are evidence; the scorer aggregates them transparently.

const SUSPICIOUS_TLDS = new Set([
  'zip','mov','top','xyz','click','gq','tk','ml','cf','ga','work','support','country','stream','download','loan','win','review','monster','cam','rest','fit','bar'
]);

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
  { brand: 'wellsfargo', legit: ['wellsfargo.com'] },
  { brand: 'dhl', legit: ['dhl.com'] },
  { brand: 'fedex', legit: ['fedex.com'] },
  { brand: 'usps', legit: ['usps.com'] },
];

const URGENCY_PATTERNS = [
  /\b(act now|urgent|immediately|right now|within \d+\s*(minutes?|hours?)|final warning|last chance|limited time|expires? (today|soon|in)|don't delay|asap)\b/i,
];
const CREDENTIAL_PATTERNS = [
  /\b(password|passcode|otp|one[- ]time (code|password)|verification code|2fa code|security code|pin|cvv|ssn|social security|banking details?|card number|login credentials?)\b/i,
];
const PAYMENT_PATTERNS = [
  /\b(gift card|wire transfer|western union|moneygram|crypto(currency)?|bitcoin|btc|eth|usdt|zelle|cashapp|venmo|bank transfer|pay(ment)? (now|immediately|today)|upfront fee|processing fee|activation fee|deposit)\b/i,
];
const THREAT_PATTERNS = [
  /\b(account (will be|has been) (suspended|closed|locked|terminated)|legal action|arrest|fine|penalty|you will lose|permanently (deleted|blocked)|unauthorized (access|transaction)|suspicious activity)\b/i,
];
const IMPERSONATION_PATTERNS = [
  /\b(we are (from|with)|this is (official|support)|customer (support|service)|security team|bank representative|government|irs|tax department|police|microsoft support|apple support|amazon support|your bank)\b/i,
];
const PRIZE_PATTERNS = [
  /\b(you('ve| have)? won|congratulations|selected|winner|lottery|prize|reward|free (gift|iphone|money|crypto)|claim (now|your)|giveaway)\b/i,
];
const OFFER_SCAM_PATTERNS = [
  /\b(guaranteed (profit|return|income)|risk[- ]free|double your (money|investment)|100% (profit|safe|guaranteed)|get rich|passive income|secret (method|system)|no experience needed|earn \$?\d[\d,]* (per|a) (day|week|hour)|limited spots?)\b/i,
];
const SUSPICIOUS_ATTACHMENT = [
  /\.(exe|scr|bat|cmd|com|js|vbs|vbe|ps1|jar|apk|iso|img|hta|lnk|msi|dll|chm|reg)$/i,
  /\.(zip|rar|7z|gz|tar)$/i,
  /\.(html?|svg)$/i,
  /\.(docm|xlsm|pptm)$/i,
];

function makeFinding(category, severity, title, detail, evidence = null, scoreImpact = 0) {
  return { category, severity, title, detail, evidence, scoreImpact };
}

export function extractUrls(text) {
  if (!text) return [];
  const matches = text.match(/https?:\/\/[^\s<>"')\]]+/gi) || [];
  const cleaned = matches.map(u => u.replace(/[.,;:!?]+$/, ''));
  return [...new Set(cleaned)];
}

function hostFromUrl(urlStr) {
  try { return new URL(urlStr).hostname.toLowerCase(); } catch { return null; }
}

function isIpHost(host) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host);
}

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = Math.min(dp[i-1][j]+1, dp[i][j-1]+1, dp[i-1][j-1] + (a[i-1] === b[j-1] ? 0 : 1));
    }
  }
  return dp[m][n];
}

function normalizeLookalike(s) {
  return s
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/@/g, 'a')
    .replace(/\|/g, 'l')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function baseDomain(host) {
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  return parts.slice(-2).join('.');
}

export function analyzeUrl(urlStr, context = 'url') {
  const findings = [];
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    findings.push(makeFinding('url', 'high', 'Malformed URL', 'The URL could not be parsed. Malformed links are commonly used to hide the real destination.', urlStr, 18));
    return { url: urlStr, valid: false, findings };
  }

  const host = parsed.hostname.toLowerCase();
  const full = parsed.href;
  const scheme = parsed.protocol.replace(':', '');
  const tld = host.split('.').pop() || '';
  const base = baseDomain(host);
  const subdomainCount = host.split('.').length - 2;

  if (!['http', 'https'].includes(scheme)) {
    findings.push(makeFinding('url', 'critical', 'Dangerous URL scheme', `The URL uses the "${scheme}:" scheme, which can be used to execute actions or obscure content.`, `${scheme}:`, 35));
  }

  if (scheme === 'http') {
    findings.push(makeFinding('url', 'medium', 'No HTTPS encryption', 'The link uses plain HTTP. Legitimate services handling sensitive actions usually use HTTPS.', full, 10));
  }

  if (isIpHost(host)) {
    findings.push(makeFinding('url', 'high', 'IP address used as host', 'The link points directly to an IP address instead of a domain name, which is common in phishing infrastructure.', host, 20));
  }

  if (parsed.username || parsed.password || full.includes('@')) {
    findings.push(makeFinding('url', 'high', 'Userinfo/deceptive "@" in URL', 'The URL contains user info or an "@" symbol, which can trick users into thinking they are on a trusted domain.', full, 22));
  }

  if (host.startsWith('xn--') || host.includes('.xn--')) {
    findings.push(makeFinding('url', 'high', 'Punycode/IDN domain', 'The domain uses punycode (internationalized encoding), which can be abused for lookalike characters.', host, 18));
  }

  if (full.length > 120) {
    findings.push(makeFinding('url', 'medium', 'Unusually long URL', `The URL is very long (${full.length} characters), which can hide the real destination or suspicious parameters.`, full.slice(0, 140) + '…', 8));
  }

  if (subdomainCount >= 3) {
    findings.push(makeFinding('url', 'medium', 'Excessive subdomains', `The hostname has ${subdomainCount} subdomains, which can be used to make a misleading address like "trusted.brand.evil.com".`, host, 10));
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    findings.push(makeFinding('url', 'medium', 'Higher-risk TLD', `The ".${tld}" TLD is frequently abused in scam campaigns. This is not proof of malice, but it increases risk.`, host, 8));
  }

  if (parsed.port && !['80', '443', ''].includes(parsed.port)) {
    findings.push(makeFinding('url', 'medium', 'Unusual port', `The URL uses a non-standard port (${parsed.port}).`, `${host}:${parsed.port}`, 6));
  }

  const suspiciousPath = /(\b(login|signin|verify|verification|secure|update|account|wallet|confirm|password|billing|suspend|unlock)\b)/i;
  if (suspiciousPath.test(parsed.pathname + parsed.search)) {
    findings.push(makeFinding('url', 'medium', 'Sensitive-action keywords in link', 'The URL path/query contains keywords often used in credential-harvesting pages.', parsed.pathname + parsed.search, 8));
  }

  // Lookalike brand detection
  const hostLabel = host.replace(/^www\./, '');
  const labels = hostLabel.split('.');
  const sld = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
  const normalizedSld = normalizeLookalike(sld);
  for (const target of BRAND_TARGETS) {
    const isLegit = target.legit.some(d => host === d || host.endsWith('.' + d));
    if (isLegit) continue;
    const containsBrand = sld.includes(target.brand) || normalizedSld.includes(target.brand);
    const looksLike = levenshtein(normalizedSld, target.brand) <= 2 && normalizedSld !== target.brand;
    const brandInSubdomain = labels.slice(0, -2).some(l => l.includes(target.brand));
    if (containsBrand && host !== target.brand + '.com') {
      findings.push(makeFinding('url', 'high', 'Possible brand impersonation in domain', `The domain contains "${target.brand}" but is not an official ${target.brand} domain. This is a common phishing pattern.`, host, 24));
      break;
    } else if (looksLike) {
      findings.push(makeFinding('url', 'high', 'Lookalike domain', `The domain "${host}" resembles "${target.brand}" (possible typosquat/lookalike).`, host, 24));
      break;
    } else if (brandInSubdomain) {
      findings.push(makeFinding('url', 'high', 'Brand name used in misleading subdomain', `The brand "${target.brand}" appears in a subdomain, but the real registered domain is "${base}".`, host, 22));
      break;
    }
  }

  // Redirect params
  const redirectParams = ['redirect', 'url', 'next', 'continue', 'return', 'goto', 'dest', 'destination', 'r', 'u'];
  for (const [k, v] of parsed.searchParams.entries()) {
    if (redirectParams.includes(k.toLowerCase()) && /^https?:/i.test(v)) {
      const destHost = hostFromUrl(v);
      if (destHost && baseDomain(destHost) !== base) {
        findings.push(makeFinding('url', 'medium', 'External redirect parameter', `The URL contains a redirect parameter ("${k}") pointing to a different domain.`, `${k}=${v}`, 10));
        break;
      }
    }
  }

  // Query has encoded nested URL
  const nestedUrls = extractUrls(decodeURIComponentSafe(parsed.search));
  const externalNested = nestedUrls.filter(u => { const h = hostFromUrl(u); return h && baseDomain(h) !== base; });
  if (externalNested.length > 0) {
    findings.push(makeFinding('url', 'low', 'Nested URL found in query', 'A URL is embedded inside the query string. This can be legitimate, but is also used to hide destinations.', externalNested[0], 4));
  }

  if (findings.length === 0) {
    findings.push(makeFinding('url', 'info', 'No obvious URL red flags detected', 'Basic structural checks did not find common phishing URL patterns. This does NOT guarantee the site is safe.', host, 0));
  }

  return { url: full, valid: true, host, scheme, tld, findings };
}

function decodeURIComponentSafe(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

function matchPatterns(text, patterns) {
  const hits = [];
  for (const p of patterns) {
    const m = text.match(p);
    if (m) hits.push(m[0]);
  }
  return hits;
}

export function analyzeMessage(text, context = 'message') {
  const findings = [];
  const t = (text || '').trim();
  if (!t) return { findings: [makeFinding(context, 'info', 'No text provided', 'No message content was provided for analysis.', null, 0)] };
  const lower = t.toLowerCase();

  const urgency = matchPatterns(t, URGENCY_PATTERNS);
  if (urgency.length) findings.push(makeFinding(context, 'high', 'Urgency / pressure language', 'The message uses urgency to push you into acting quickly, a common social-engineering tactic.', urgency.slice(0,3).join(', '), 16));

  const creds = matchPatterns(t, CREDENTIAL_PATTERNS);
  if (creds.length) findings.push(makeFinding(context, 'critical', 'Request for sensitive credentials', 'The message asks for or references sensitive credentials (OTP/password/card/SSN). Legitimate services rarely request these over unsolicited messages.', creds.slice(0,4).join(', '), 28));

  const payment = matchPatterns(t, PAYMENT_PATTERNS);
  if (payment.length) findings.push(makeFinding(context, 'high', 'Suspicious payment instruction', 'The message references payment methods often abused by scammers (gift cards, wire, crypto, upfront fees).', payment.slice(0,4).join(', '), 20));

  const threats = matchPatterns(t, THREAT_PATTERNS);
  if (threats.length) findings.push(makeFinding(context, 'high', 'Threat / fear tactic', 'The message uses threats or fear (account suspension, legal action) to coerce a response.', threats.slice(0,3).join(', '), 16));

  const impersonation = matchPatterns(t, IMPERSONATION_PATTERNS);
  if (impersonation.length) findings.push(makeFinding(context, 'medium', 'Possible impersonation language', 'The message claims authority or official identity. Verify the sender through an official channel, not by replying.', impersonation.slice(0,3).join(', '), 12));

  const prize = matchPatterns(t, PRIZE_PATTERNS);
  if (prize.length) findings.push(makeFinding(context, 'medium', 'Prize / reward lure', 'The message promises a prize or reward, which is a common lure.', prize.slice(0,3).join(', '), 12));

  const urls = extractUrls(t);
  if (urls.length > 0) {
    findings.push(makeFinding(context, 'medium', 'Link(s) present in message', `The message contains ${urls.length} link(s). Links in unsolicited messages should be treated with caution.`, urls.slice(0,3).join(' | '), 6 + Math.min(urls.length, 3) * 2));
  }

  // phone numbers asking to call back / short codes
  const phones = t.match(/(\+?\d[\d\s\-().]{7,}\d)/g) || [];
  if (phones.length && (creds.length || payment.length || threats.length)) {
    findings.push(makeFinding(context, 'low', 'Phone number in high-risk context', 'A phone number appears alongside risky content. Caller IDs and numbers can be spoofed.', phones[0], 4));
  }

  // generic greeting + action
  if (/\b(dear (customer|user|sir|madam|friend)|valued customer)\b/i.test(t) && (urgency.length || creds.length || threats.length)) {
    findings.push(makeFinding(context, 'low', 'Generic greeting', 'The message uses a generic greeting instead of your name, which is common in mass phishing.', null, 3));
  }

  // ALL CAPS shouting
  const words = t.split(/\s+/).filter(w => /[A-Z]{4,}/.test(w) && !/^https?:/i.test(w));
  if (words.length >= 3 && t.length > 30) {
    findings.push(makeFinding(context, 'low', 'Aggressive formatting', 'The message contains excessive capitalization, often used to create urgency.', words.slice(0,4).join(', '), 2));
  }

  if (findings.length === 0) {
    findings.push(makeFinding(context, 'info', 'No obvious scam language detected', 'The text did not match common phishing or social-engineering patterns. This does NOT guarantee it is safe.', null, 0));
  }

  return { findings, urls };
}

export function analyzeEmail({ sender = '', subject = '', body = '', attachments = [] }) {
  const findings = [];
  const senderStr = (sender || '').trim();
  const subjectStr = (subject || '').trim();
  const bodyStr = (body || '').trim();
  const combined = `Subject: ${subjectStr}\nFrom: ${senderStr}\n\n${bodyStr}`;

  // Analyze body as message
  const msg = analyzeMessage(combined, 'email');
  findings.push(...msg.findings.filter(f => f.title !== 'No obvious scam language detected'));

  // Sender domain checks
  const emailMatch = senderStr.match(/([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (senderStr && !emailMatch) {
    findings.push(makeFinding('email', 'medium', 'Sender is not a normal email address', 'The sender field could not be parsed as a standard email address.', senderStr, 8));
  } else if (emailMatch) {
    const domain = emailMatch[2].toLowerCase();
    const local = emailMatch[1].toLowerCase();
    const tld = domain.split('.').pop();
    if (SUSPICIOUS_TLDS.has(tld)) {
      findings.push(makeFinding('email', 'medium', 'Sender uses higher-risk TLD', `The sender domain ends with ".${tld}", which is frequently abused.`, domain, 8));
    }
    // free-mail sender claiming to be a business
    const freeDomains = ['gmail.com','yahoo.com','outlook.com','hotmail.com','proton.me','protonmail.com','icloud.com','aol.com'];
    const brandClaim = BRAND_TARGETS.find(b => (subjectStr + ' ' + bodyStr).toLowerCase().includes(b.brand) && !b.legit.some(d => domain === d || domain.endsWith('.'+d)));
    if (freeDomains.includes(domain) && brandClaim) {
      findings.push(makeFinding('email', 'high', 'Free email account claiming a brand', `The message mentions "${brandClaim.brand}" but was sent from a free mail domain (${domain}), not an official ${brandClaim.brand} domain.`, senderStr, 18));
    }
    // display-name / domain mismatch hint (if "Name <email>" format)
    const nameMatch = senderStr.match(/^"?([^"<]+)"?\s*<([^>]+)>/);
    if (nameMatch) {
      const display = nameMatch[1].toLowerCase();
      for (const b of BRAND_TARGETS) {
        if (display.includes(b.brand) && !b.legit.some(d => domain === d || domain.endsWith('.'+d))) {
          findings.push(makeFinding('email', 'high', 'Display name / sender domain mismatch', `The display name references "${b.brand}" but the actual sender domain is "${domain}".`, senderStr, 20));
          break;
        }
      }
    }
    // lookalike sender domain
    const sld = domain.split('.').slice(-2, -1)[0] || '';
    const normalized = normalizeLookalike(sld);
    for (const target of BRAND_TARGETS) {
      const isLegit = target.legit.some(d => domain === d || domain.endsWith('.' + d));
      if (isLegit) continue;
      if ((sld.includes(target.brand) || (levenshtein(normalized, target.brand) <= 2 && normalized !== target.brand)) && !isLegit) {
        findings.push(makeFinding('email', 'high', 'Sender domain looks like a brand impersonation', `Sender domain "${domain}" resembles "${target.brand}" but is not official.`, domain, 22));
        break;
      }
    }
  }

  // Subject cues
  if (/\b(re:|fwd:)\b/i.test(subjectStr) && /urgent|verify|suspend|invoice|payment|password/i.test(subjectStr)) {
    findings.push(makeFinding('email', 'medium', 'Suspicious subject line', 'The subject line combines reply/forward styling with urgent or sensitive keywords.', subjectStr, 8));
  }

  // attachments metadata
  for (const att of (attachments || [])) {
    const name = String(att.name || att).trim();
    if (!name) continue;
    for (const pat of SUSPICIOUS_ATTACHMENT) {
      if (pat.test(name)) {
        const severity = /\.(exe|scr|bat|cmd|com|js|vbs|vbe|ps1|jar|hta|lnk|msi|dll|chm|reg)$/i.test(name) ? 'critical' : 'high';
        findings.push(makeFinding('email', severity, 'Potentially dangerous attachment name', `Attachment "${name}" has a file type commonly used to deliver malware or phishing. Do not open it. (Name/metadata checked only; file was not executed.)`, name, severity === 'critical' ? 28 : 14));
        break;
      }
    }
    if (/invoice|payment|receipt|order|document|statement/i.test(name) && /\.(zip|rar|7z|html?|htm|pdf\.exe|docm|xlsm)$/i.test(name)) {
      findings.push(makeFinding('email', 'high', 'Lure-style attachment name', 'The attachment name mimics a business document, a common malware/phishing lure.', name, 10));
    }
  }

  const urls = extractUrls(combined);
  return { findings: dedupeFindings(findings), urls };
}

export function analyzeOffer(text) {
  const findings = [];
  const t = (text || '').trim();
  if (!t) return { findings: [makeFinding('offer', 'info', 'No offer text provided', 'No offer content was provided for analysis.', null, 0)] };

  const msg = analyzeMessage(t, 'offer');
  findings.push(...msg.findings.filter(f => f.title !== 'No obvious scam language detected'));

  const offerHits = matchPatterns(t, OFFER_SCAM_PATTERNS);
  if (offerHits.length) {
    findings.push(makeFinding('offer', 'high', 'Unrealistic or manipulative offer claims', 'The offer uses unrealistic promises or manipulative marketing patterns commonly seen in scams.', offerHits.slice(0,4).join(', '), 22));
  }

  if (/\b(upfront|advance|registration|activation|processing|release)\b.{0,30}\b(fee|payment|deposit|charge)\b/i.test(t)) {
    findings.push(makeFinding('offer', 'high', 'Upfront fee request', 'The offer asks for an upfront/processing fee. This is a common advance-fee fraud pattern.', null, 20));
  }

  if (/\b(guaranteed|no risk|risk free|sure profit)\b/i.test(t) && /\b(invest|return|profit|crypto|forex|trading)\b/i.test(t)) {
    findings.push(makeFinding('offer', 'critical', 'Guaranteed investment return claim', 'Legitimate investments do not guarantee risk-free profits. This is a strong scam indicator.', null, 28));
  }

  if (/\b(send|pay|deposit)\b/i.test(t) && /\b(gift card|crypto|bitcoin|usdt|wire|western union)\b/i.test(t)) {
    findings.push(makeFinding('offer', 'critical', 'Payment via hard-to-reverse method', 'The offer requests payment via a hard-to-reverse method (gift cards/crypto/wire).', null, 26));
  }

  if (/\b(dm me|whatsapp|telegram)\b/i.test(t) && /\b(invest|profit|income|giveaway|crypto)\b/i.test(t)) {
    findings.push(makeFinding('offer', 'medium', 'Push to private/off-platform contact', 'The offer pushes you to a private messaging channel, which reduces accountability.', null, 8));
  }

  if (/\b(celebrity|elon|musk|bill gates|government grant)\b/i.test(t) && /\b(giveaway|invest|double|send)\b/i.test(t)) {
    findings.push(makeFinding('offer', 'high', 'Impersonation / fake endorsement lure', 'The offer uses a famous name or authority to build trust.', null, 16));
  }

  const urls = extractUrls(t);
  if (findings.length === 0) {
    findings.push(makeFinding('offer', 'info', 'No obvious scam offer patterns detected', 'The text did not match common fraudulent-offer patterns. This does NOT guarantee it is safe.', null, 0));
  }
  return { findings: dedupeFindings(findings), urls };
}

function dedupeFindings(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const key = `${f.category}|${f.title}|${f.evidence || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

export { dedupeFindings };
