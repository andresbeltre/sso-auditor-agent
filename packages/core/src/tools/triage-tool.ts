import { IDP_INFO, extractErrorCodes, findEntries, matchMessage, detectIdp, getEvidence, vendorOfCode } from "../catalog/index.js";
import type { CatalogEntry, EvidenceInstructions, EvidenceKind, FixSide, FixStep, IdpId, Verification, VendorIdp } from "../catalog/types.js";
import { evidenceFor, harKindFor } from "./evidence-tool.js";
import type { Browser } from "./evidence-tool.js";
import type { ToolResult } from "./types.js";
import type { ToolModule } from "./context.js";

export interface TriageFacts {
  error_code?: string;
  message_text?: string;
  idp?: VendorIdp | "unknown";
  url?: string;
  correlation_id?: string;
  timestamp?: string;
  browser?: Browser;
}

export interface TriageResult {
  match: "exact" | "message" | "none";
  confidence: "high" | "medium" | "low";
  idp: IdpId | "unknown";
  idpSource: "input" | "url" | "code" | "entry" | "none";
  code?: string;
  entry?: CatalogEntry;
  alternatives: { code: string; idp: IdpId; title: string }[];
  causes: string[];
  fixSide: FixSide | "unknown";
  fixSteps: FixStep[];
  sourceUrl?: string;
  verification?: Verification;
  unconfirmed?: string;
  solvableNow: boolean;
  reason: string;
  nextEvidence: EvidenceInstructions[];
  identifiers: { correlationId?: string; timestamp?: string; howToUse?: string };
  notes: string[];
}

const clean = (s: string | undefined): string | undefined => {
  const t = s?.trim();
  return t ? t : undefined;
};

const alt = (e: CatalogEntry) => ({ code: e.code, idp: e.idp, title: e.title });

const dedupe = (xs: string[]): string[] => {
  const seen = new Set<string>();
  return xs.filter((x) => {
    const k = x.toLowerCase();
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
};

/** IdP log evidence kinds (an IdP's own log is only useful once the IdP is known). */
const IDP_LOG_KINDS = new Set<EvidenceKind>(
  Object.values(IDP_INFO).flatMap((i) => (i.logEvidence ? [i.logEvidence] : [])),
);

/** Codes any IdP may return (RFC 6749 errors, or our message-only keys); never attribute them to another IdP. */
const isGeneric = (e: CatalogEntry): boolean => e.codeKind === "oauth-error" || e.codeKind === "message-only";

export function triageError(facts: TriageFacts): TriageResult {
  const errorCode = clean(facts.error_code);
  const message = clean(facts.message_text);
  const url = clean(facts.url);
  const extracted = dedupe([...(errorCode ? extractErrorCodes(errorCode) : []), ...(message ? extractErrorCodes(message) : [])]);
  const codes = dedupe([...(errorCode ? [errorCode] : []), ...extracted]);
  const notes: string[] = [];

  let hint: { idp: VendorIdp; source: "input" | "url" | "code" } | null = null;
  let hintCode: string | undefined; // the code the hint came from, when source is "code"
  if (facts.idp && facts.idp !== "unknown") hint = { idp: facts.idp, source: "input" };
  else {
    hint = url ? detectIdp({ url }) : null;
    if (!hint) {
      for (const c of codes) {
        const byCode = detectIdp({ code: c });
        if (byCode) {
          hint = byCode;
          hintCode = extractErrorCodes(c)[0] ?? c.trim();
          break;
        }
      }
    }
  }

  let entry: CatalogEntry | undefined;
  let match: TriageResult["match"] = "none";
  let confidence: TriageResult["confidence"] = "low";
  let others: CatalogEntry[] = [];
  let hits: CatalogEntry[] = [];
  let unknownVendorCode: { code: string; idp: VendorIdp } | null = null;
  // First code whose only catalog entries are other IdPs' generic entries (dropped because the IdP is known).
  let otherIdpCode: { code: string; idps: IdpId[]; oauth: boolean } | null = null;

  for (const c of codes) {
    hits = findEntries(c, hint?.idp);
    if (hint) {
      const h = hint.idp;
      const all = hits;
      hits = hits.filter((e) => !isGeneric(e) || e.idp === h || e.idp === "saml");
      if (hits.length === 0 && all.length > 0 && !otherIdpCode) {
        const first = all[0]!;
        otherIdpCode = {
          code: first.codeKind === "message-only" ? c.trim() : first.code,
          idps: [...new Set(all.map((e) => e.idp))],
          oauth: all.some((e) => e.codeKind === "oauth-error"),
        };
      }
    }
    if (hits.length > 0) {
      entry = hits[0];
      others = hits.slice(1);
      match = "exact";
      confidence = "high";
      break;
    }
    // A vendor-format code that is not catalogued is the authoritative error: do not let a later generic code replace it.
    const vendor = vendorOfCode(c);
    if (vendor) {
      unknownVendorCode = { code: c.trim(), idp: vendor };
      break;
    }
  }
  if (!entry && !unknownVendorCode && message) {
    const msgHits = matchMessage(message, hint?.idp);
    if (msgHits.length > 0) {
      entry = msgHits[0];
      others = msgHits.slice(1);
      match = "message";
      confidence = msgHits.length === 1 ? "medium" : "low";
    }
  }

  let idp: IdpId | "unknown" = hint?.idp ?? "unknown";
  let idpSource: TriageResult["idpSource"] = hint?.source ?? "none";
  // When the facts do not identify the IdP, the entry is shown as a guess but the IdP stays unknown.
  let guessed = false;
  if (entry && entry.idp !== "saml") {
    const sharedIdps = new Set(hits.filter((e) => e.idp !== "saml").map((e) => e.idp));
    if (!hint && match === "exact" && (entry.codeKind === "oauth-error" || sharedIdps.size > 1)) {
      guessed = true;
      confidence = "low";
      notes.push(
        entry.codeKind === "oauth-error"
          ? `${entry.code} is a standard OAuth error used by many IdPs; the steps shown are ${entry.idp}-specific.`
          : `${entry.code} is used by more than one IdP (${[...sharedIdps].join(", ")}); the steps shown are ${entry.idp}-specific.`,
      );
    } else if (!hint && match === "message") {
      guessed = true;
      confidence = "low";
      notes.push(`IdP guessed from message text only (${entry.idp}); confirm which IdP showed this page.`);
    } else {
      if (hint && hint.idp !== entry.idp) {
        if (match === "exact") confidence = "medium";
        if (hint.source === "input") {
          notes.push(`You said the IdP is ${hint.idp}, but code ${entry.code} belongs to ${entry.idp}; check which IdP actually showed this error.`);
        } else if (hint.source === "url") {
          notes.push(`The page host suggests ${hint.idp}; code ${entry.code} is ${entry.idp} (federation chain?). Check which IdP actually showed this error.`);
        } else {
          notes.push(
            `Code ${hintCode ?? "(unknown)"} on this page is from ${IDP_INFO[hint.idp].name}; code ${entry.code} is from ${IDP_INFO[entry.idp].name}. Check which IdP showed this error.`,
          );
        }
      }
      if (!(hint && hint.idp === entry.idp)) idpSource = "entry";
      idp = entry.idp;
    }
  }
  if (guessed) {
    idp = "unknown";
    idpSource = "none";
  }

  const evidenceIdp: VendorIdp | "unknown" = (idp as IdpId | "unknown") === "saml" || idp === "unknown" ? "unknown" : (idp as VendorIdp);

  if (!entry) {
    if (unknownVendorCode) {
      notes.push(`Code ${unknownVendorCode.code} is not in the catalog; check ${IDP_INFO[unknownVendorCode.idp].errorReferenceUrl}`);
    } else if (otherIdpCode && hint) {
      const info = IDP_INFO[hint.idp];
      notes.push(
        `${otherIdpCode.code} is ${otherIdpCode.oauth ? "a standard OAuth error code" : "another IdP's error code"}; the catalog has no ${info.name} entry for it (entries exist for ${otherIdpCode.idps.join(", ")}, not shown because they apply to other IdPs). Check ${info.errorReferenceUrl}.`,
      );
    } else {
      const noteCode = extracted[0] ?? errorCode;
      if (noteCode) {
        const ref = evidenceIdp !== "unknown" ? IDP_INFO[evidenceIdp].errorReferenceUrl : undefined;
        notes.push(
          ref
            ? `Code ${noteCode} is not in the catalog; check ${ref}`
            : `Code ${noteCode} is not in the catalog and the IdP is unknown; identify the IdP, then check its error reference.`,
        );
      }
    }
  }

  const solvableNow = !!entry && confidence === "high" && entry.solvableFromScreenshot;
  let reason: string;
  if (!entry) reason = "No catalog entry matches the facts given, so no cause or fix is stated; collect the evidence below.";
  else if (solvableNow) reason = `Exact match for ${entry.code}, and the vendor documentation gives a fix that does not need more evidence.`;
  else if (guessed && match === "exact") reason = `${entry.code} is used by more than one IdP and the IdP is not known, so confirm which IdP showed this page before using the steps.`;
  else if (confidence !== "high") reason = `The match for ${entry.code} is ${match === "exact" ? "uncertain because of an IdP conflict" : "from the message text only"}, so confirm it with the evidence below.`;
  else reason = `${entry.code} usually needs evidence from logs or a capture to find the specific cause.`;

  let kinds: EvidenceKind[] = [];
  if (!solvableNow) {
    const fromEntry = (entry?.evidenceIfUnsolved ?? []).flatMap((k) => {
      const e = getEvidence(k);
      return e ? [e] : [];
    });
    let list: EvidenceInstructions[];
    if (guessed) {
      // IdP unknown: generic captures, plus the entry's evidence that is not some IdP's own log.
      list = [...evidenceFor({ idp: "unknown", browser: facts.browser }), ...fromEntry.filter((e) => !IDP_LOG_KINDS.has(e.kind))];
    } else {
      list = fromEntry.length > 0 ? fromEntry : evidenceFor({ idp: evidenceIdp, browser: facts.browser });
    }
    kinds = list.map((e) => (facts.browser && e.kind.startsWith("har-") ? harKindFor(facts.browser) : e.kind));
  }
  const nextEvidence: EvidenceInstructions[] = [];
  for (const k of new Set(kinds)) {
    const e = getEvidence(k);
    if (e) nextEvidence.push(e);
  }

  const identifiers: TriageResult["identifiers"] = {};
  const correlationId = clean(facts.correlation_id);
  const timestamp = clean(facts.timestamp);
  if (correlationId) identifiers.correlationId = correlationId;
  if (timestamp) identifiers.timestamp = timestamp;
  if ((correlationId || timestamp) && evidenceIdp !== "unknown") {
    const logKind = IDP_INFO[evidenceIdp].logEvidence;
    const logEv = logKind ? getEvidence(logKind) : undefined;
    if (logKind && logEv) {
      identifiers.howToUse = `Search the ${logEv.title} for this ID/time; see nextEvidence or collect_evidence_instructions kind ${logKind}.`;
    }
  }

  if (entry?.verification === "vendor-docs") notes.push("Fix steps are from vendor documentation and not yet verified in a live tenant.");
  if (entry?.fixSteps.some((s) => !s.pathConfirmed)) notes.push("Some fix steps have a menu path that is not confirmed in the vendor documentation; say so when relaying them.");

  const result: TriageResult = {
    match,
    confidence,
    idp,
    idpSource,
    alternatives: others.slice(0, 3).map(alt),
    causes: entry ? [...entry.causes] : [],
    fixSide: entry ? entry.fixSide : "unknown",
    fixSteps: entry ? entry.fixSteps.map((s) => ({ ...s })) : [],
    solvableNow,
    reason,
    nextEvidence,
    identifiers,
    notes,
  };
  if (entry) {
    result.code = entry.code;
    result.entry = structuredClone(entry);
    result.sourceUrl = entry.sourceUrl;
    result.verification = entry.verification;
    if (entry.unconfirmed) result.unconfirmed = entry.unconfirmed;
  }
  return result;
}

export const TRIAGE_ERROR_TOOL: ToolModule = {
  definition: {
    name: "triage_error",
    description:
      "Call this with facts read from a screenshot of an SSO error page (error code, message text, page URL, correlation/request ID, timestamp, IdP, browser). Returns the matching catalog entry with causes, who must fix it and fix steps, or says what evidence to collect when the error cannot be solved from the screenshot. Use the result's fix steps verbatim and its verification label; never add causes or menu paths of your own.",
    input_schema: {
      type: "object",
      properties: {
        error_code: { type: "string", description: "Error code shown on the page, e.g. AADSTS50105" },
        message_text: { type: "string", description: "Error message text from the page, copied as shown" },
        url: { type: "string", description: "URL or host of the error page" },
        correlation_id: { type: "string", description: "Correlation, request or trace ID shown on the page" },
        timestamp: { type: "string", description: "Timestamp shown on the error page" },
        idp: {
          type: "string",
          enum: ["entra", "okta", "google", "adfs", "ping", "unknown"],
          description: "The identity provider, if known",
        },
        browser: {
          type: "string",
          enum: ["chrome", "firefox", "edge", "safari", "other"],
          description: "The browser the user signed in with",
        },
      },
    },
  },
  handler: (input): ToolResult => {
    const s = (k: string): string | undefined => (typeof input[k] === "string" ? (input[k] as string) : undefined);
    if (!clean(s("error_code")) && !clean(s("message_text")) && !clean(s("url"))) {
      return { success: false, error: "Provide at least one of error_code, message_text or url." };
    }
    const facts: TriageFacts = {};
    for (const k of ["error_code", "message_text", "url", "correlation_id", "timestamp"] as const) {
      const v = s(k);
      if (v !== undefined) facts[k] = v;
    }
    if (input["idp"] !== undefined) facts.idp = input["idp"] as VendorIdp | "unknown";
    if (input["browser"] !== undefined) facts.browser = input["browser"] as Browser;
    return { success: true, data: triageError(facts) };
  },
};
