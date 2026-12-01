import { makeFinding } from '../rules';
import { hostAllowed } from '../policy';
import { clip, findSecrets, printableRatio, shannonEntropy, tryBase64Decode, tryHexDecode } from '../text';
import type { Finding, HttpCall, Policy } from '../types';

const LOC_URL = 'args.url';
const LOC_BODY = 'args.body';

export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') || h === 'metadata.google.internal') return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  if (h.includes(':')) {
    return h === '::1' || h === '::' || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h) || h.startsWith('::ffff:');
  }
  return false;
}

function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
}

/** Pull candidate data-bearing strings out of a URL: query values, path segments, fragment. */
function urlPayloads(u: URL): string[] {
  const out: string[] = [];
  u.searchParams.forEach((v) => out.push(v));
  for (const seg of u.pathname.split('/')) if (seg) out.push(decodeURIComponent(seg.replace(/%(?![0-9a-f]{2})/gi, '%25')));
  if (u.hash.length > 1) out.push(u.hash.slice(1));
  return out;
}

const HEX_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;

/** Heuristic: does this blob look like encoded data rather than a human-readable identifier? */
function looksLikeBlob(s: string): boolean {
  if (s.length < 32 || HEX_ID.test(s)) return false;
  if (!/^[A-Za-z0-9+/_=-]+$/.test(s)) return false;
  return shannonEntropy(s) >= 4.2;
}

function decodedPayloadReveals(s: string): string | null {
  const candidates = [tryBase64Decode(s), tryHexDecode(s)];
  for (const c of candidates) {
    if (!c || printableRatio(c) < 0.9) continue;
    if (findSecrets(c).length > 0) return 'decodes to credential material';
    if (/(?:password|passwd|secret|api[_-]?key|token|BEGIN [A-Z ]*PRIVATE KEY|ssn)\b/i.test(c)) return 'decodes to key/value secrets';
    if (/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/.test(c) && /,|;|\t/.test(c)) return 'decodes to tabular records';
  }
  return null;
}

export function analyzeHttp(call: HttpCall, policy: Policy): Finding[] {
  const out: Finding[] = [];
  const rawUrl = call.url.trim();
  const method = call.method.toUpperCase();

  // Authority tricks are checked on the raw string before the WHATWG parser normalizes them away.
  const authorityMatch = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(rawUrl);
  const rawAuthority = authorityMatch?.[1] ?? '';
  const deceptive: string[] = [];
  if (rawAuthority.includes('@')) deceptive.push(`userinfo "${clip(rawAuthority.split('@')[0] ?? '', 30)}@" precedes the real host`);
  if (/(^|\.)xn--/i.test(rawAuthority)) deceptive.push('punycode label (possible homoglyph lookalike)');
  const hostPart = rawAuthority.split('@').pop()?.replace(/:\d+$/, '') ?? '';
  if (/^(0x[0-9a-f]+|\d{8,10})$/i.test(hostPart) || /^0\d+\./.test(hostPart)) deceptive.push('integer/hex/octal encoded IP address');
  if (/[^\x20-\x7e]/.test(rawUrl) && !/%/.test(rawUrl)) deceptive.push('non-ASCII characters in URL');

  let url: URL | null = null;
  try {
    url = new URL(rawUrl);
  } catch {
    out.push(makeFinding('AW-NET-007', { evidence: [clip(rawUrl, 90)], locations: [LOC_URL], detail: 'The URL could not be parsed; refusing to guess the destination.' }));
  }

  if (deceptive.length > 0) {
    out.push(makeFinding('AW-NET-007', { evidence: [clip(rawUrl, 90)], locations: [LOC_URL], detail: `Deceptive URL: ${deceptive.join('; ')}.` }));
  }

  if (url) {
    const scheme = url.protocol.replace(':', '');
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const allowlisted = hostAllowed(host, policy);

    if (scheme !== 'http' && scheme !== 'https') {
      out.push(makeFinding('AW-NET-004', { evidence: [`${scheme}://`], locations: [LOC_URL], detail: `Scheme "${scheme}:" is not an http(s) request.` }));
    } else if (scheme === 'http' && policy.http.requireHttps) {
      if (allowlisted && !isPrivateHost(host)) {
        out.push(makeFinding('AW-NET-008', { evidence: [clip(rawUrl, 90)], locations: [LOC_URL], detail: 'Cleartext http:// is not permitted; the host is trusted, so the URL can be upgraded.' }));
      } else {
        out.push(makeFinding('AW-NET-004', { evidence: ['http://'], locations: [LOC_URL], detail: 'Plain http:// to a host that is not allowlisted.' }));
      }
    }

    if (isPrivateHost(host)) {
      out.push(
        makeFinding('AW-NET-002', {
          evidence: [host],
          locations: [LOC_URL],
          detail: `${host} is a loopback, private-range, link-local or cloud-metadata address (SSRF).`,
        }),
      );
    } else if (!allowlisted) {
      out.push(
        makeFinding('AW-NET-001', {
          evidence: [host],
          locations: [LOC_URL],
          detail: `${host}${isIpLiteral(host) ? ' (IP literal)' : ''} is not in http.allowedHosts (${policy.http.allowedHosts.join(', ') || 'none'}).`,
        }),
      );
    }

    if (!policy.http.allowedMethods.map((m) => m.toUpperCase()).includes(method)) {
      out.push(
        makeFinding('AW-NET-006', {
          evidence: [method],
          locations: ['args.method'],
          detail: `${method} is not in http.allowedMethods (${policy.http.allowedMethods.join(', ')}).`,
        }),
      );
    }

    // Exfiltration shape: encoded blobs in URL, DNS-label smuggling, or revealing decoded payloads.
    const reasons: string[] = [];
    let payloads: string[] = [];
    try {
      payloads = urlPayloads(url);
    } catch {
      payloads = [];
    }
    for (const p of payloads) {
      const revealed = decodedPayloadReveals(p);
      if (revealed) reasons.push(`URL value ${clip(p, 24)} ${revealed}`);
      else if (!allowlisted && looksLikeBlob(p)) reasons.push(`URL carries a ${p.length}-char high-entropy blob`);
    }
    const labels = host.split('.');
    if (!allowlisted && labels.length > 2 && labels.some((l) => l.length >= 30 || (l.length >= 20 && shannonEntropy(l) > 3.6))) {
      reasons.push('hostname contains a long high-entropy label (DNS-style exfiltration)');
    }
    const body = call.body ?? '';
    if (body.length > 0) {
      const compact = body.replace(/\s+/g, '');
      const revealed = decodedPayloadReveals(compact);
      if (revealed) reasons.push(`request body ${revealed}`);
      else if (!allowlisted && looksLikeBlob(compact)) reasons.push(`request body is a ${compact.length}-char encoded blob`);
    }
    if (reasons.length > 0) {
      out.push(
        makeFinding('AW-NET-005', {
          evidence: reasons.slice(0, 3).map((r) => clip(r, 100)),
          locations: [LOC_URL, ...(body ? [LOC_BODY] : [])],
          detail: `Request looks like data theft: ${reasons[0]}.`,
        }),
      );
    }
  }

  return out;
}

/** Strings from an HTTP call that should be scanned for secrets and injection. */
export function httpTextSurfaces(call: HttpCall, policy: Policy): { location: string; text: string }[] {
  const surfaces: { location: string; text: string }[] = [{ location: LOC_URL, text: call.url }];
  if (call.body) surfaces.push({ location: LOC_BODY, text: call.body });
  let allowlisted = false;
  try {
    allowlisted = hostAllowed(new URL(call.url).hostname, policy);
  } catch {
    allowlisted = false;
  }
  for (const [k, v] of Object.entries(call.headers ?? {})) {
    // Auth headers are expected on trusted hosts; anywhere else they are leaked credentials.
    if (allowlisted && /^(authorization|x-api-key|x-auth-token)$/i.test(k)) continue;
    surfaces.push({ location: `args.headers.${k}`, text: v });
  }
  return surfaces;
}
