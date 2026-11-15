// Pattern-based detection of personal data in free text.
// Deliberately conservative: OIDs (urn:oid:2.5.4.42) and timestamps (10:00:00) must survive.

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;

// Four dotted octets; not part of a longer dotted number and not an OID.
const IPV4_RE =
  /(?<![\d.])(?<!oid:)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)/gi;

// Candidate IPv6: hex groups separated by ":" with optional "::". Validated in the callback.
const IPV6_RE = /(?<![\w:.])[0-9a-f]{0,4}(?::{1,2}[0-9a-f]{1,4}){1,7}(?::{2})?(?![\w:]|\.\w)|(?<![\w:.])::(?![\w:]|\.\w)/gi;

// Leading "+", 8-15 digits in total, optional single separators between digits.
const PHONE_RE = /(?<![\w+])\+(?:[\s().-]?\d){8,15}(?!\d)/g;

export function maskEmail(email: string): string {
  const at = email.lastIndexOf("@");
  if (at <= 0) return email;
  return `${email.charAt(0)}***${email.slice(at)}`;
}

function isIpv6(candidate: string): boolean {
  const lower = candidate.toLowerCase();
  if (!/^[0-9a-f:]+$/.test(lower)) return false;
  const doubleColons = lower.split("::").length - 1;
  if (doubleColons > 1 || lower.includes(":::")) return false;
  const groups = lower.split(":").filter((g) => g.length > 0);
  if (groups.some((g) => g.length > 4)) return false;
  if (doubleColons === 0) return groups.length === 8 && lower.split(":").length === 8;
  return groups.length >= 2 && groups.length <= 7;
}

export function maskPatterns(
  text: string,
  onMatch: (kind: "email" | "ip" | "phone", raw: string) => string,
): string {
  let out = text.replace(EMAIL_RE, (m) => onMatch("email", m));
  out = out.replace(IPV4_RE, (m) => onMatch("ip", m));
  out = out.replace(IPV6_RE, (m) => (isIpv6(m) ? onMatch("ip", m) : m));
  out = out.replace(PHONE_RE, (m) => onMatch("phone", m));
  return out;
}
