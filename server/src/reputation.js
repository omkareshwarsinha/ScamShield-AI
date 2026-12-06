import dns from 'node:dns/promises';
import net from 'node:net';

const TIMEOUT_MS = 5000;

function withTimeout(promise, ms = TIMEOUT_MS) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), ms))
  ]);
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 0) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
  }
  return true;
}

export async function resolveAndValidateHost(hostname) {
  // Block obvious local targets
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower.endsWith('.local') || lower.endsWith('.internal')) {
    return { ok: false, reason: 'Local/internal hostname blocked.' };
  }
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) return { ok: false, reason: 'Private/internal IP blocked.' };
    return { ok: true, addresses: [hostname] };
  }
  try {
    const addrs = await withTimeout(dns.resolve4(hostname), 3000);
    if (!addrs || addrs.length === 0) return { ok: false, reason: 'No DNS A records found.' };
    if (addrs.some(isPrivateIp)) return { ok: false, reason: 'Hostname resolves to a private/internal IP (blocked for SSRF safety).' };
    return { ok: true, addresses: addrs };
  } catch (e) {
    // try AAAA
    try {
      const addrs6 = await withTimeout(dns.resolve6(hostname), 2000);
      if (addrs6.some(isPrivateIp)) return { ok: false, reason: 'Hostname resolves to a private/internal IP (blocked for SSRF safety).' };
      return { ok: true, addresses: addrs6 };
    } catch {
      return { ok: false, reason: `DNS resolution failed: ${e.message}` };
    }
  }
}

async function safeFetch(url, options = {}) {
  const parsed = new URL(url);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Only http/https allowed.');
  const check = await resolveAndValidateHost(parsed.hostname);
  if (!check.ok) throw new Error(check.reason);
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), options.timeout || TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      redirect: options.redirect || 'manual',
      headers: { 'user-agent': 'ScamShield-AI/1.0 (+security-scan)', ...(options.headers || {}) }
    });
    return res;
  } finally {
    clearTimeout(t);
  }
}

export async function checkRedirects(urlStr) {
  const chain = [];
  let current = urlStr;
  for (let i = 0; i < 4; i++) {
    let parsed;
    try { parsed = new URL(current); } catch { break; }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      chain.push({ url: current, error: 'Unsupported scheme' });
      break;
    }
    const check = await resolveAndValidateHost(parsed.hostname);
    if (!check.ok) {
      chain.push({ url: current, error: check.reason });
      break;
    }
    try {
      const res = await safeFetch(current, { method: 'HEAD', redirect: 'manual', timeout: 4000 });
      const location = res.headers.get('location');
      chain.push({ url: current, status: res.status, location: location || null });
      if (location && res.status >= 300 && res.status < 400) {
        const next = new URL(location, current).href;
        // prevent loop
        if (chain.some(c => c.url === next)) { chain.push({ url: next, error: 'Redirect loop detected' }); break; }
        current = next;
        continue;
      }
      break;
    } catch (e) {
      // try GET as fallback
      try {
        const res = await safeFetch(current, { method: 'GET', redirect: 'manual', timeout: 4000, headers: { range: 'bytes=0-0' } });
        const location = res.headers.get('location');
        chain.push({ url: current, status: res.status, location: location || null });
        if (location && res.status >= 300 && res.status < 400) {
          current = new URL(location, current).href;
          continue;
        }
        break;
      } catch (e2) {
        chain.push({ url: current, error: e2.message || String(e2) });
        break;
      }
    }
  }
  return chain;
}

async function lookupUrlhaus(urlStr) {
  const source = 'URLhaus (abuse.ch)';
  try {
    const body = new URLSearchParams({ url: urlStr });
    const res = await withTimeout(fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'ScamShield-AI/1.0' },
      body
    }), 6000);
    if (!res.ok) return { source, query: urlStr, status: 'error', verdict: 'unknown', details: `HTTP ${res.status} from URLhaus.` };
    const data = await res.json();
    if (data.query_status === 'no_results') {
      return { source, query: urlStr, status: 'clean', verdict: 'clean', details: 'No URLhaus record found for this exact URL. Not a guarantee of safety.' };
    }
    if (data.query_status === 'ok') {
      const status = data.url_status || 'unknown';
      const threat = data.threat || 'malicious content';
      const tags = Array.isArray(data.tags) ? data.tags.join(', ') : '';
      const verdict = status === 'online' ? 'malicious' : 'suspicious';
      return {
        source,
        query: urlStr,
        status: 'hit',
        verdict,
        details: `URLhaus match: status=${status}, threat=${threat}${tags ? `, tags=${tags}` : ''}. Reference: ${data.urlhaus_reference || 'n/a'}.`
      };
    }
    return { source, query: urlStr, status: 'error', verdict: 'unknown', details: `URLhaus response: ${data.query_status || 'unknown'}` };
  } catch (e) {
    return { source, query: urlStr, status: e.message === 'timeout' ? 'timeout' : 'error', verdict: 'unknown', details: `Lookup failed: ${e.message}` };
  }
}

async function lookupGoogleSafeBrowsing(urlStr) {
  const source = 'Google Safe Browsing';
  const key = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!key) return { source, query: urlStr, status: 'not_configured', verdict: 'unknown', details: 'API key not configured (GOOGLE_SAFE_BROWSING_API_KEY).' };
  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`;
    const body = {
      client: { clientId: 'scamshield-ai', clientVersion: '1.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE','POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url: urlStr }]
      }
    };
    const res = await withTimeout(fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }), 6000);
    if (!res.ok) return { source, query: urlStr, status: 'error', verdict: 'unknown', details: `HTTP ${res.status} from Safe Browsing API.` };
    const data = await res.json();
    if (data && Array.isArray(data.matches) && data.matches.length > 0) {
      const types = [...new Set(data.matches.map(m => m.threatType))].join(', ');
      return { source, query: urlStr, status: 'hit', verdict: 'malicious', details: `Google Safe Browsing match: ${types}.` };
    }
    return { source, query: urlStr, status: 'clean', verdict: 'clean', details: 'No Safe Browsing threat match returned. Not a guarantee of safety.' };
  } catch (e) {
    return { source, query: urlStr, status: e.message === 'timeout' ? 'timeout' : 'error', verdict: 'unknown', details: `Lookup failed: ${e.message}` };
  }
}

async function lookupVirusTotal(urlStr) {
  const source = 'VirusTotal';
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key) return { source, query: urlStr, status: 'not_configured', verdict: 'unknown', details: 'API key not configured (VIRUSTOTAL_API_KEY).' };
  try {
    // VT v3 URL lookup uses base64url of URL as id
    const urlId = Buffer.from(urlStr).toString('base64url');
    const res = await withTimeout(fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { 'x-apikey': key }
    }), 6000);
    if (res.status === 404) {
      return { source, query: urlStr, status: 'clean', verdict: 'unknown', details: 'URL not found in VirusTotal dataset (not previously scanned). Not a guarantee of safety.' };
    }
    if (!res.ok) return { source, query: urlStr, status: 'error', verdict: 'unknown', details: `HTTP ${res.status} from VirusTotal.` };
    const data = await res.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    if (malicious > 0) {
      return { source, query: urlStr, status: 'hit', verdict: 'malicious', details: `VirusTotal: ${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless engine verdicts.` };
    }
    if (suspicious > 0) {
      return { source, query: urlStr, status: 'hit', verdict: 'suspicious', details: `VirusTotal: ${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless engine verdicts.` };
    }
    return { source, query: urlStr, status: 'clean', verdict: 'clean', details: `VirusTotal: no malicious/suspicious verdicts (${harmless} harmless). Not a guarantee of safety.` };
  } catch (e) {
    return { source, query: urlStr, status: e.message === 'timeout' ? 'timeout' : 'error', verdict: 'unknown', details: `Lookup failed: ${e.message}` };
  }
}

export async function lookupReputation(urlStr) {
  // Run configured/available lookups in parallel. URLhaus is always attempted (public).
  const tasks = [lookupUrlhaus(urlStr), lookupGoogleSafeBrowsing(urlStr), lookupVirusTotal(urlStr)];
  const results = await Promise.all(tasks);
  return results;
}

export function getThreatIntelStatus() {
  const gsb = !!process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  const vt = !!process.env.VIRUSTOTAL_API_KEY;
  return [
    {
      id: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      type: 'Malicious URL feed',
      configured: true,
      mode: 'public',
      description: 'Checks exact URL against URLhaus threat database. No API key required.',
      envVar: null
    },
    {
      id: 'google_safe_browsing',
      name: 'Google Safe Browsing',
      type: 'URL reputation API',
      configured: gsb,
      mode: 'api_key',
      description: 'Checks URLs against Google threat lists (malware/social engineering).',
      envVar: 'GOOGLE_SAFE_BROWSING_API_KEY'
    },
    {
      id: 'virustotal',
      name: 'VirusTotal',
      type: 'Multi-engine URL reputation',
      configured: vt,
      mode: 'api_key',
      description: 'Aggregated scanner verdicts for URLs.',
      envVar: 'VIRUSTOTAL_API_KEY'
    }
  ];
}
