import dns from 'dns/promises';
import net from 'net';

export interface ValidateOutboundUrlOptions {
  allowPrivate?: boolean;
  allowHttp?: boolean;
}

const ALWAYS_BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
]);

function parseIpv4(ip: string): [number, number, number, number] | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return [parts[0], parts[1], parts[2], parts[3]];
}

function parseIpv6Groups(ip: string): number[] | null {
  const clean = ip.split('%')[0];
  if (net.isIPv6(clean) === false) return null;

  const halves = clean.split('::');
  if (halves.length > 2) return null;

  const expandSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        const val = parseInt(tok, 16);
        if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
        out.push(val);
      }
    }
    return out;
  };

  const left = expandSide(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = expandSide(halves[1]);
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function checkIpv4Bytes(
  [a, b]: [number, number, number, number],
  allowPrivate: boolean,
  rawHost: string
): void {
  // Always block 0.0.0.0/8 ("this" network) and 169.254.0.0/16 (link-local / cloud IMDS)
  if (a === 0 || (a === 169 && b === 254)) {
    throw new Error(`Outbound URL blocked: "${rawHost}" is in a restricted link-local or unspecified range.`);
  }

  if (!allowPrivate) {
    const isLoopback = a === 127;
    const isRfc1918 =
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168);

    if (isLoopback || isRfc1918) {
      throw new Error(`Outbound URL blocked: "${rawHost}" resolves to a private or loopback IP address.`);
    }
  }
}

function validateIpAddress(ip: string, allowPrivate: boolean, rawHost: string): void {
  const v4 = parseIpv4(ip);
  if (v4) {
    checkIpv4Bytes(v4, allowPrivate, rawHost);
    return;
  }

  const v6 = parseIpv6Groups(ip);
  if (v6) {
    const isAllZero = v6.every((g) => g === 0);
    const isLinkLocal = (v6[0] & 0xffc0) === 0xfe80; // fe80::/10
    if (isAllZero || isLinkLocal) {
      throw new Error(`Outbound URL blocked: "${rawHost}" is in a restricted IPv6 range.`);
    }

    // Check IPv4-mapped IPv6 (::ffff:0:0/96)
    const isIpv4Mapped =
      v6[0] === 0 &&
      v6[1] === 0 &&
      v6[2] === 0 &&
      v6[3] === 0 &&
      v6[4] === 0 &&
      v6[5] === 0xffff;

    if (isIpv4Mapped) {
      const mappedV4: [number, number, number, number] = [
        (v6[6] >> 8) & 0xff,
        v6[6] & 0xff,
        (v6[7] >> 8) & 0xff,
        v6[7] & 0xff,
      ];
      checkIpv4Bytes(mappedV4, allowPrivate, rawHost);
      return;
    }

    if (!allowPrivate) {
      const isLoopback =
        v6[0] === 0 &&
        v6[1] === 0 &&
        v6[2] === 0 &&
        v6[3] === 0 &&
        v6[4] === 0 &&
        v6[5] === 0 &&
        v6[6] === 0 &&
        v6[7] === 1;
      const isUla = (v6[0] & 0xfe00) === 0xfc00; // fc00::/7
      if (isLoopback || isUla) {
        throw new Error(`Outbound URL blocked: "${rawHost}" is a private or loopback IPv6 address.`);
      }
    }
  }
}

/**
 * Strictly validates an outbound HTTP/HTTPS URL against SSRF targets.
 * - Requires `https:` (or `http:` only if `allowHttp` is true).
 * - Always blocks cloud metadata / link-local (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `0.0.0.0/8`).
 * - Blocks loopback and RFC1918/ULA private addresses unless `allowPrivate` is true.
 */
export function validateOutboundUrl(
  rawUrl: string,
  options: ValidateOutboundUrlOptions = {}
): URL {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    throw new Error('Outbound URL is required.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid outbound URL: "${trimmed}"`);
  }

  const allowHttp = Boolean(options.allowHttp);
  const allowPrivate = Boolean(options.allowPrivate);

  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
    throw new Error(
      `Unsupported URL protocol "${parsed.protocol}". ${allowHttp ? 'Only https: and http: are allowed.' : 'Only https: is allowed.'}`
    );
  }

  let hostname = parsed.hostname.toLowerCase();
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    hostname = hostname.slice(1, -1);
  }
  hostname = hostname.replace(/\.+$/, '');

  if (!hostname) {
    throw new Error('Outbound URL must include a valid hostname.');
  }

  if (
    ALWAYS_BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.metadata.google.internal')
  ) {
    throw new Error(`Outbound URL blocked: "${hostname}" is a restricted metadata host.`);
  }

  if (!allowPrivate && (hostname === 'localhost' || hostname.endsWith('.localhost'))) {
    throw new Error(`Outbound URL blocked: "${hostname}" is a loopback hostname.`);
  }

  validateIpAddress(hostname, allowPrivate, hostname);
  return parsed;
}

/**
 * Resolves the target hostname via DNS and validates every resolved IP address
 * against the same SSRF rules as `validateOutboundUrl` to prevent DNS rebinding
 * or public domain names resolving to cloud metadata / private IP ranges.
 */
export async function resolveAndValidateOutboundUrl(
  rawUrl: string,
  options: ValidateOutboundUrlOptions = {}
): Promise<URL> {
  const parsed = validateOutboundUrl(rawUrl, options);
  let hostname = parsed.hostname.toLowerCase();
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    hostname = hostname.slice(1, -1);
  }
  hostname = hostname.replace(/\.+$/, '');

  if (net.isIP(hostname) !== 0) {
    return parsed;
  }

  const allowPrivate = Boolean(options.allowPrivate);
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!records || records.length === 0) {
    throw new Error(`Outbound URL blocked: "${hostname}" did not resolve to any IP address.`);
  }

  for (const record of records) {
    validateIpAddress(record.address, allowPrivate, `${hostname} (${record.address})`);
  }

  return parsed;
}
