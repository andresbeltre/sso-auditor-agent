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

// URL and URN spans (ACS/SSO/SLO URLs, entity IDs) are structure: kept out of IP and phone masking.
const PROTECTED_SPAN_RE = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+|\burn:[^\s"'<>]+/gi;
const NAME_ATTR_BEFORE_RE = /(?:Friendly)?Name=["']$/i;

function maskIpAndPhone(
  segment: string,
  onMatch: (kind: "email" | "ip" | "phone", raw: string) => string,
): string {
  // A bare dotted number right after Name=" is an attribute OID, not an address.
  let out = segment.replace(IPV4_RE, (m, ...rest) => {
    const offset = rest[rest.length - 2] as number;
    return NAME_ATTR_BEFORE_RE.test(segment.slice(0, offset)) ? m : onMatch("ip", m);
  });
  out = out.replace(IPV6_RE, (m) => (isIpv6(m) ? onMatch("ip", m) : m));
  return out.replace(PHONE_RE, (m) => onMatch("phone", m));
}

export function maskPatterns(
  text: string,
  onMatch: (kind: "email" | "ip" | "phone", raw: string) => string,
): string {
  const withEmails = text.replace(EMAIL_RE, (m) => onMatch("email", m));
  let out = "";
  let last = 0;
  for (const span of withEmails.matchAll(PROTECTED_SPAN_RE)) {
    out += maskIpAndPhone(withEmails.slice(last, span.index), onMatch) + span[0];
    last = span.index + span[0].length;
  }
  return out + maskIpAndPhone(withEmails.slice(last), onMatch);
}
