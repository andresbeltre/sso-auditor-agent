export type ValueMatch = "exact" | "case_only" | "whitespace_only" | "case_and_whitespace" | "different";

export type IdentityMatch = ValueMatch | "same_local_part_different_domain" | "different_user_same_domain";

const strip = (s: string): string => s.replace(/\s+/g, "");

/** Compares two values and says how they differ (letter case, whitespace), never what they contain. */
export function compareValues(expected: string, actual: string): ValueMatch {
  if (expected === actual) return "exact";
  if (expected.toLowerCase() === actual.toLowerCase()) return "case_only";
  const e = strip(expected);
  const a = strip(actual);
  if (e === a) return "whitespace_only";
  if (e.toLowerCase() === a.toLowerCase()) return "case_and_whitespace";
  return "different";
}

const EMAIL = /^([^@\s]+)@([^@\s]+)$/;

export function compareIdentity(expected: string, actual: string): IdentityMatch {
  const base = compareValues(expected, actual);
  if (base !== "different") return base;
  const e = EMAIL.exec(strip(expected).toLowerCase());
  const a = EMAIL.exec(strip(actual).toLowerCase());
  if (!e || !a) return "different";
  if (e[1] === a[1]) return "same_local_part_different_domain";
  if (e[2] === a[2]) return "different_user_same_domain";
  return "different";
}
