import { decodeBase64Saml, parseSamlXml } from "../parsers/saml.js";
import { decodeJwt } from "../parsers/jwt.js";
import { classifyAttribute } from "../masking/masker.js";
import { compareIdentity, compareValues, type IdentityMatch, type ValueMatch } from "../validators/value-compare.js";
import { ARTIFACT_INPUT_PROPERTIES, resolveArtifactInput, withArtifact, type ToolModule } from "./context.js";
import type { Masker } from "../masking/masker.js";

const AMBIGUOUS = "ambiguous_masked_input" as const;
const UNKNOWN = "unknown_masked_input" as const;
const UNKNOWN_VERDICT =
  "A masked value was not recognised in this session; reload the artifact or pass the raw value.";
type UserMatch = IdentityMatch | typeof AMBIGUOUS | typeof UNKNOWN;
type GroupMatch = ValueMatch | "missing" | typeof AMBIGUOUS | typeof UNKNOWN;

const MASK_TOKEN_RE = /^(user|person|group|role|ip|phone|value)_[0-9a-f]{8}$/;
const MASKED_EMAIL_RE = /^.\*\*\*@/;

/** A mask-shaped input that this session never produced (stale or from another session). */
function isUnknownMasked(input: string, m: Masker, r: { value: string; ambiguous: boolean }): boolean {
  return m.enabled && !r.ambiguous && r.value === input && (MASK_TOKEN_RE.test(input) || MASKED_EMAIL_RE.test(input));
}

// An OID-like attribute name would be read as an IP by free-text masking; urn:oid: keeps it intact.
function attrLabel(name: string): string {
  return /^\d+(\.\d+)+$/.test(name) ? `urn:oid:${name}` : name;
}

const RANK: ValueMatch[] = ["exact", "case_only", "whitespace_only", "case_and_whitespace", "different"];

const MATCH_WORDS: Record<string, string> = {
  case_only: "only by letter case",
  whitespace_only: "only by whitespace",
  case_and_whitespace: "only by letter case and whitespace",
};

function best(expected: string, present: string[]): ValueMatch {
  let result: ValueMatch = "different";
  for (const p of present) {
    const m = compareValues(expected, p);
    if (RANK.indexOf(m) < RANK.indexOf(result)) result = m;
  }
  return result;
}

function userVerdict(label: string, m: UserMatch): string | null {
  switch (m) {
    case "exact":
      return `Expected user matches ${label} exactly.`;
    case "case_only":
    case "whitespace_only":
    case "case_and_whitespace":
      return `Expected user differs from ${label} ${MATCH_WORDS[m]}.`;
    case "same_local_part_different_domain":
      return `Expected user has the same local part as ${label} but a different domain.`;
    case "different_user_same_domain":
      return `Expected user has the same domain as ${label} but a different local part.`;
    case "different":
      return `Expected user does not match ${label}.`;
    case AMBIGUOUS:
      return `Expected user is a masked value that matches more than one real value; pass the raw value instead (compared to ${label}).`;
    case UNKNOWN:
      return null;
  }
}

function groupVerdict(token: string, source: string, m: GroupMatch): string | null {
  switch (m) {
    case "exact":
      return null;
    case "missing":
      return `Group ${token} is missing from the '${source}' attribute.`;
    case "case_only":
    case "whitespace_only":
    case "case_and_whitespace":
      return `Group ${token} matches the '${source}' attribute ${MATCH_WORDS[m]}.`;
    case AMBIGUOUS:
      return `Group ${token} is a masked value that matches more than one real value; pass the raw value instead.`;
    case UNKNOWN:
      return null;
    default:
      return null;
  }
}

interface Facts {
  userCandidates: { comparedTo: string; value: string }[];
  groupSource: string | null;
  groupValues: string[];
}

function groupsOf(
  expectedGroups: string[],
  source: string | null,
  present: string[],
  m: Masker,
  verdicts: string[],
  unknownSeen: { value: boolean },
) {
  const expected = expectedGroups.map((raw) => {
    const r = m.resolve(raw);
    const unknown = isUnknownMasked(raw, m, r);
    if (unknown) unknownSeen.value = true;
    // A token the session produced (group_, role_, ...) is echoed as given, keeping its kind.
    const token = unknown || r.value !== raw || r.ambiguous ? raw : m.token("group", r.value);
    const match: GroupMatch = unknown
      ? UNKNOWN
      : r.ambiguous
        ? AMBIGUOUS
        : ((x) => (x === "different" ? "missing" : x))(best(r.value, present));
    const v = source === null ? null : groupVerdict(token, source, match);
    if (v) verdicts.push(v);
    return { group: token, match, raw: r.ambiguous ? null : r.value };
  });
  const unmatched = present.filter(
    (p) => !expected.some((e) => e.raw !== null && compareValues(e.raw, p) !== "different"),
  ).length;
  if (source === null) verdicts.push("No group attribute or claim was found to compare against.");
  return {
    source,
    expected: expected.map(({ group, match }) => ({ group, match })),
    presentCount: present.length,
    unmatchedPresentCount: unmatched,
  };
}

function strings(v: unknown): string[] {
  if (typeof v === "string") return [v];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string");
  return [];
}

export const checkIdentityValuesTool: ToolModule = {
  definition: {
    name: "check_identity_values",
    description:
      "Compare the identity values in a SAML response or JWT with what the application expects (user, groups), using the raw values locally. Returns verdicts such as 'differs only by letter case' or 'group is missing', never the values themselves. Expected values may be raw or masked tokens seen in earlier results.",
    input_schema: {
      type: "object",
      properties: {
        content: {
          type: "string",
          description: "Pasted SAML XML, base64 SAML or JWT. Prefer artifact_id or path so raw data stays local.",
        },
        ...ARTIFACT_INPUT_PROPERTIES,
        expectedUser: {
          type: "string",
          description: "The user identifier the application expects (raw value or masked token).",
        },
        expectedGroups: {
          type: "array",
          items: { type: "string" },
          description: "Group or role values the application's role mapping expects (raw values or masked tokens).",
        },
        groupAttribute: {
          type: "string",
          description: "Attribute (SAML) or claim (OIDC) that carries the groups. Detected when omitted.",
        },
      },
    },
  },
  handler: async (input, ctx) => {
    const r = await resolveArtifactInput(input, ctx, "content");
    if ("error" in r) return { success: false, error: r.error };
    const m = ctx.session.masker;

    const expectedUserRaw = input["expectedUser"];
    const expectedUser =
      typeof expectedUserRaw === "string" && expectedUserRaw !== "" ? m.resolve(expectedUserRaw) : null;
    const expectedGroups = Array.isArray(input["expectedGroups"])
      ? (input["expectedGroups"] as unknown[]).filter((g): g is string => typeof g === "string")
      : [];
    const groupAttribute =
      typeof input["groupAttribute"] === "string" && input["groupAttribute"] !== ""
        ? input["groupAttribute"]
        : null;
    const wantGroups = expectedGroups.length > 0 || groupAttribute !== null;

    const verdicts: string[] = [];
    const unknownSeen = { value: false };
    const out: Record<string, unknown> = {};
    const facts: Facts = { userCandidates: [], groupSource: null, groupValues: [] };

    if (r.artifact.type === "jwt_token") {
      const d = decodeJwt(r.content.trim());
      if (d.decodeError !== null) {
        return { success: false, error: `Artifact is not a decodable JWT: ${d.decodeError.split(": ")[0]}` };
      }
      out["protocol"] = "oidc";
      const claims = d.payload as Record<string, unknown>;
      for (const k of ["sub", "email", "upn", "preferred_username", "unique_name"]) {
        for (const v of strings(claims[k])) facts.userCandidates.push({ comparedTo: k, value: v });
      }
      const names = groupAttribute !== null ? [groupAttribute] : ["groups", "roles"];
      const found = names.find((n) => strings(claims[n]).length > 0);
      facts.groupSource = found ?? (groupAttribute !== null ? groupAttribute : null);
      facts.groupValues = found ? strings(claims[found]) : [];
    } else if (r.artifact.type === "saml_response_xml" || r.artifact.type === "saml_assertion_b64") {
      let xml: string;
      try {
        xml = r.artifact.type === "saml_assertion_b64" ? decodeBase64Saml(r.content) : r.content;
      } catch (err) {
        return { success: false, error: `Base64 decode failed: ${String(err)}` };
      }
      const parsed = parseSamlXml(xml);
      const assertion = parsed.assertions[0];
      out["protocol"] = "saml";
      const attrs = assertion?.attributes ?? {};
      const subject = assertion?.subject;
      let actual: string | null = null;
      let hasWs = false;
      if (subject?.nameId != null) {
        const rawText = /<(?:[\w.-]+:)?NameID\b[^>]*>([\s\S]*?)<\/(?:[\w.-]+:)?NameID>/.exec(xml)?.[1] ?? "";
        const lead = /^\s*/.exec(rawText)?.[0] ?? "";
        const trail = /\s*$/.exec(rawText)?.[0] ?? "";
        actual = `${lead}${subject.nameId}${trail}`;
        hasWs = lead !== "" || trail !== "";
        facts.userCandidates.push({ comparedTo: "NameID", value: actual });
      }
      const matchesAttributes: { attribute: string; match: ValueMatch }[] = [];
      for (const [name, values] of Object.entries(attrs)) {
        const cls = classifyAttribute(name);
        if (cls === "email" || cls === "user") {
          for (const v of values) facts.userCandidates.push({ comparedTo: name, value: v });
        }
        if (actual !== null && values.length > 0) {
          const match = best(actual, values);
          if (match !== "different") matchesAttributes.push({ attribute: name, match });
        }
      }
      out["nameId"] = {
        format: subject?.nameIdFormat ?? null,
        hasSurroundingWhitespace: hasWs,
        hasUppercase: actual !== null && /[A-Z]/.test(actual),
        matchesAttributes,
      };
      if (hasWs) verdicts.push("NameID has leading or trailing whitespace.");
      for (const a of matchesAttributes) {
        verdicts.push(`NameID is fed by attribute '${attrLabel(a.attribute)}' (${a.match.replace(/_/g, " ")} match).`);
      }
      if (groupAttribute !== null) {
        facts.groupSource = groupAttribute;
        facts.groupValues = attrs[groupAttribute] ?? [];
      } else {
        const found = Object.keys(attrs).find((n) => classifyAttribute(n) === "group");
        facts.groupSource = found ?? null;
        facts.groupValues = found ? (attrs[found] ?? []) : [];
      }
    } else {
      return {
        success: false,
        error: "Input is not a SAML response, base64 SAML assertion or JWT, so identity values cannot be compared.",
      };
    }

    if (expectedUser !== null) {
      const expectedUserUnknown = isUnknownMasked(expectedUserRaw as string, m, expectedUser);
      if (expectedUserUnknown) unknownSeen.value = true;
      const entries = facts.userCandidates.map((c) => {
        const match: UserMatch = expectedUserUnknown
          ? UNKNOWN
          : expectedUser.ambiguous
            ? AMBIGUOUS
            : compareIdentity(expectedUser.value, c.value);
        const v = userVerdict(c.comparedTo === "NameID" ? "NameID" : `'${attrLabel(c.comparedTo)}'`, match);
        if (v) verdicts.push(v);
        return { comparedTo: c.comparedTo, match };
      });
      out["expectedUser"] = entries;
      if (entries.length === 0) verdicts.push("No NameID, email or user claim was found to compare the expected user against.");
    }

    if (wantGroups) {
      out["groups"] = groupsOf(expectedGroups, facts.groupSource, facts.groupValues, m, verdicts, unknownSeen);
    }

    if (unknownSeen.value) verdicts.push(UNKNOWN_VERDICT);
    return { success: true, data: withArtifact({ ...out, verdicts }, r) };
  },
};
