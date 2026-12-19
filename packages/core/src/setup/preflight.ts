import type { ParsedSpMetadata } from "../parsers/metadata.js";
import type { AppField, AppSpec, SetupGuide, VendorRule } from "./types.js";
import { NAME_ID_FORMATS, normalizeNameIdFormat } from "./nameid.js";

export interface PreflightFinding {
  severity: "error" | "warning";
  field: AppField;
  message: string;
  sourceUrl?: string;
}

function parseUrl(v: string): URL | null {
  try {
    return new URL(v);
  } catch {
    return null;
  }
}

function isLoopback(u: URL): boolean {
  return ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
}

function values(app: AppSpec, field: AppField): string[] {
  const v = app[field];
  if (Array.isArray(v)) return v;
  return typeof v === "string" && v.trim() !== "" ? [v] : [];
}

function ruleFails(rule: VendorRule, value: string): boolean {
  switch (rule.check) {
    case "https":
      return parseUrl(value)?.protocol !== "https:";
    case "no-underscore":
      return value.includes("_");
    case "absolute-uri":
      return parseUrl(value) === null;
    case "no-wildcard":
      return value.includes("*");
  }
}

/** Two values that differ only by a trailing slash or letter case. */
function nearMiss(a: string, b: string): boolean {
  const n = (s: string) => s.trim().replace(/\/+$/, "").toLowerCase();
  return a !== b && n(a) === n(b);
}

/**
 * Check the app's values before anyone types them into a console: vendor rules
 * stated in the guide's sources, plus protocol checks that catch the mismatches
 * SSO Auditor's catalog sees most after go-live.
 */
export function preflight(
  guide: SetupGuide,
  app: AppSpec,
  input: AppSpec,
  spMetadata?: ParsedSpMetadata,
): PreflightFinding[] {
  const out: PreflightFinding[] = [];
  const add = (f: PreflightFinding) => out.push(f);

  if (guide.protocol === "saml") {
    for (const v of values(app, "acsUrl")) {
      const u = parseUrl(v);
      if (!u) add({ severity: "error", field: "acsUrl", message: `ACS URL "${v}" is not an absolute URL.` });
      else if (u.protocol !== "https:" && !isLoopback(u))
        add({ severity: "warning", field: "acsUrl", message: `ACS URL "${v}" is not HTTPS: assertions would cross the network in clear text.` });
    }
    for (const v of values(app, "spEntityId")) {
      if (!parseUrl(v) && !/^urn:/i.test(v))
        add({ severity: "warning", field: "spEntityId", message: `SP entity ID "${v}" is neither a URL nor a URN. Check it against the app's documentation or metadata.` });
    }
    for (const v of values(app, "signOnUrl")) {
      if (!parseUrl(v)) add({ severity: "error", field: "signOnUrl", message: `Sign-on URL "${v}" is not an absolute URL.` });
    }
    const fmt = app.nameIdFormat;
    if (fmt && !Object.values(NAME_ID_FORMATS).includes(normalizeNameIdFormat(fmt)) && !/^urn:oasis:names:tc:SAML:/i.test(fmt))
      add({ severity: "warning", field: "nameIdFormat", message: `NameID format "${fmt}" is not a SAML NameID format URN. Use emailAddress, persistent, transient or unspecified unless the app names another.` });
    if (!fmt)
      add({ severity: "warning", field: "nameIdFormat", message: "No NameID format given. Most apps match users on email (emailAddress); a mismatch here makes the user lookup fail after a successful sign-in. Check the app's documentation." });

    if (spMetadata) {
      if (spMetadata.parseErrors.length > 0)
        add({ severity: "warning", field: "spEntityId", message: `SP metadata had parse errors: ${spMetadata.parseErrors.join("; ")}` });
      const mdId = spMetadata.entityId;
      const given = input.spEntityId;
      if (mdId && given && given !== mdId)
        add({
          severity: "error",
          field: "spEntityId",
          message: nearMiss(given, mdId)
            ? `SP entity ID "${given}" differs from the SP metadata's entityID "${mdId}" only by a trailing slash or letter case. The audience check is exact: use "${mdId}".`
            : `SP entity ID "${given}" is not the SP metadata's entityID "${mdId}". The IdP must send the metadata's value as the audience.`,
        });
      const acsList = spMetadata.acsServices.map((s) => s.location);
      if (input.acsUrl && acsList.length > 0 && !acsList.includes(input.acsUrl))
        add({
          severity: "error",
          field: "acsUrl",
          message: `ACS URL "${input.acsUrl}" is not one of the SP metadata's AssertionConsumerService URLs (${acsList.join(", ")}).`,
        });
      if (spMetadata.acsServices.length > 0 && !spMetadata.acsServices.some((s) => /HTTP-POST/i.test(s.binding)))
        add({ severity: "warning", field: "acsUrl", message: "The SP metadata lists no HTTP-POST ACS. Most IdP consoles send responses by HTTP-POST only." });
      if (spMetadata.wantAssertionsSigned)
        add({ severity: "warning", field: "spEntityId", message: "The SP metadata sets WantAssertionsSigned: make sure the IdP signs the assertion, not only the response." });
    }
  } else {
    for (const v of values(app, "redirectUris")) {
      const u = parseUrl(v);
      if (!u) continue; // the vendor rule reports it where one exists
      if (u.protocol === "http:" && !isLoopback(u))
        add({ severity: "error", field: "redirectUris", message: `Redirect URI "${v}" uses http:// on a non-local host. Authorization codes and tokens would cross the network in clear text.` });
      if (u.hash) add({ severity: "error", field: "redirectUris", message: `Redirect URI "${v}" has a #fragment, which OAuth redirect URIs must not have.` });
    }
    const noRuleForAbsolute = !guide.rules.some((r) => r.field === "redirectUris" && r.check === "absolute-uri");
    if (noRuleForAbsolute)
      for (const v of values(app, "redirectUris"))
        if (!parseUrl(v)) add({ severity: "error", field: "redirectUris", message: `Redirect URI "${v}" is not an absolute URI.` });
  }

  for (const rule of guide.rules) {
    for (const v of values(app, rule.field)) {
      if (ruleFails(rule, v))
        add({
          severity: rule.check === "no-wildcard" ? "warning" : "error",
          field: rule.field,
          message: `${rule.message} Value: "${v}".`,
          sourceUrl: rule.sourceUrl ?? guide.sourceUrl,
        });
    }
  }
  return out;
}
