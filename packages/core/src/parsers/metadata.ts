import { XMLParser } from "fast-xml-parser";

// ── Result types ──────────────────────────────────────────────────────────────

export interface SamlService {
  binding: string;
  location: string;
  index?: number;
  isDefault?: boolean;
}

export interface ParsedIdpMetadata {
  entityId: string | null;
  ssoServices: SamlService[];       // SingleSignOnService
  sloServices: SamlService[];       // SingleLogoutService
  certificates: string[];           // X509Certificate (signing/encryption)
  signingCertificates: string[];    // use="signing" only
  encryptionCertificates: string[]; // use="encryption" only
  nameIdFormats: string[];
  wantAuthnRequestsSigned: boolean;
  parseErrors: string[];
}

export interface ParsedSpMetadata {
  entityId: string | null;
  acsServices: SamlService[];       // AssertionConsumerService
  sloServices: SamlService[];
  certificates: string[];
  signingCertificates: string[];
  encryptionCertificates: string[];
  nameIdFormats: string[];
  requiredAttributes: { name: string; friendlyName: string | null; isRequired: boolean }[];
  wantAssertionsSigned: boolean;
  authnRequestsSigned: boolean;
  parseErrors: string[];
}

// ── XML parser config ─────────────────────────────────────────────────────────

const ALWAYS_ARRAY = new Set([
  "KeyDescriptor",
  "SingleSignOnService",
  "SingleLogoutService",
  "AssertionConsumerService",
  "NameIDFormat",
  "RequestedAttribute",
  "AttributeConsumingService",
]);

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  parseAttributeValue: false,
  trimValues: true,
  isArray: (name) => ALWAYS_ARRAY.has(name),
});

// ── Helpers ───────────────────────────────────────────────────────────────────

function getText(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  if (typeof val === "string") return val.trim() || null;
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    if ("#text" in obj) return getText(obj["#text"]);
  }
  return null;
}

/** Extract X509Certificate strings from KeyDescriptor[] nodes */
function extractCerts(
  keyDescriptors: unknown[],
  useFilter?: "signing" | "encryption"
): string[] {
  const certs: string[] = [];
  for (const kd of keyDescriptors) {
    if (typeof kd !== "object" || kd === null) continue;
    const descriptor = kd as Record<string, unknown>;
    const use = descriptor["@_use"] as string | undefined;
    if (useFilter && use && use !== useFilter) continue;

    const keyInfo = descriptor["KeyInfo"] as Record<string, unknown> | undefined;
    const x509Data = keyInfo?.["X509Data"] as Record<string, unknown> | undefined;
    const cert = getText(x509Data?.["X509Certificate"]);
    if (cert) certs.push(cert.replace(/\s/g, ""));
  }
  return certs;
}

function parseService(node: Record<string, unknown>): SamlService {
  const svc: SamlService = {
    binding: (node["@_Binding"] as string | undefined) ?? "",
    location: (node["@_Location"] as string | undefined) ?? "",
  };
  if (node["@_index"] !== undefined) svc.index = Number(node["@_index"]);
  if (node["@_isDefault"] === "true") svc.isDefault = true;
  return svc;
}

// ── Public API ────────────────────────────────────────────────────────────────

/** Parse an IdP metadata XML document. Never throws. */
export function parseIdpMetadata(xml: string): ParsedIdpMetadata {
  const errors: string[] = [];
  let parsed: Record<string, unknown>;

  try {
    parsed = parser.parse(xml) as Record<string, unknown>;
  } catch (err) {
    return {
      entityId: null, ssoServices: [], sloServices: [],
      certificates: [], signingCertificates: [], encryptionCertificates: [],
      nameIdFormats: [], wantAuthnRequestsSigned: false,
      parseErrors: [`XML parse failed: ${String(err)}`],
    };
  }

  const entityDescriptor = (parsed["EntityDescriptor"] ??
    parsed["EntitiesDescriptor"]) as Record<string, unknown> | undefined;

  if (!entityDescriptor) {
    errors.push("No <EntityDescriptor> root element found");
    return {
      entityId: null, ssoServices: [], sloServices: [],
      certificates: [], signingCertificates: [], encryptionCertificates: [],
      nameIdFormats: [], wantAuthnRequestsSigned: false,
      parseErrors: errors,
    };
  }

  const entityId = (entityDescriptor["@_entityID"] as string | undefined) ?? null;
  const idpDescriptor = entityDescriptor["IDPSSODescriptor"] as
    | Record<string, unknown>
    | undefined;

  if (!idpDescriptor) {
    errors.push("No <IDPSSODescriptor> found — this may be SP metadata, not IdP metadata");
  }

  const keyDescriptors = (idpDescriptor?.["KeyDescriptor"] as unknown[]) ?? [];
  const ssoRaw = (idpDescriptor?.["SingleSignOnService"] as unknown[]) ?? [];
  const sloRaw = (idpDescriptor?.["SingleLogoutService"] as unknown[]) ?? [];
  const nameIdRaw = (idpDescriptor?.["NameIDFormat"] as unknown[]) ?? [];

  return {
    entityId,
    ssoServices: ssoRaw.map((n) => parseService(n as Record<string, unknown>)),
    sloServices: sloRaw.map((n) => parseService(n as Record<string, unknown>)),
    certificates: extractCerts(keyDescriptors),
    signingCertificates: extractCerts(keyDescriptors, "signing"),
    encryptionCertificates: extractCerts(keyDescriptors, "encryption"),
    nameIdFormats: nameIdRaw.map((f) => getText(f) ?? "").filter(Boolean),
    wantAuthnRequestsSigned:
      (idpDescriptor?.["@_WantAuthnRequestsSigned"] as string | undefined) === "true",
    parseErrors: errors,
  };
}

/** Parse an SP metadata XML document. Never throws. */
export function parseSpMetadata(xml: string): ParsedSpMetadata {
  const errors: string[] = [];
  let parsed: Record<string, unknown>;

  try {
    parsed = parser.parse(xml) as Record<string, unknown>;
  } catch (err) {
    return {
      entityId: null, acsServices: [], sloServices: [],
      certificates: [], signingCertificates: [], encryptionCertificates: [],
      nameIdFormats: [], requiredAttributes: [],
      wantAssertionsSigned: false, authnRequestsSigned: false,
      parseErrors: [`XML parse failed: ${String(err)}`],
    };
  }

  const entityDescriptor = parsed["EntityDescriptor"] as
    | Record<string, unknown>
    | undefined;

  if (!entityDescriptor) {
    errors.push("No <EntityDescriptor> root element found");
    return {
      entityId: null, acsServices: [], sloServices: [],
      certificates: [], signingCertificates: [], encryptionCertificates: [],
      nameIdFormats: [], requiredAttributes: [],
      wantAssertionsSigned: false, authnRequestsSigned: false,
      parseErrors: errors,
    };
  }

  const entityId = (entityDescriptor["@_entityID"] as string | undefined) ?? null;
  const spDescriptor = entityDescriptor["SPSSODescriptor"] as
    | Record<string, unknown>
    | undefined;

  if (!spDescriptor) {
    errors.push("No <SPSSODescriptor> found — this may be IdP metadata, not SP metadata");
  }

  const keyDescriptors = (spDescriptor?.["KeyDescriptor"] as unknown[]) ?? [];
  const acsRaw = (spDescriptor?.["AssertionConsumerService"] as unknown[]) ?? [];
  const sloRaw = (spDescriptor?.["SingleLogoutService"] as unknown[]) ?? [];
  const nameIdRaw = (spDescriptor?.["NameIDFormat"] as unknown[]) ?? [];

  // Requested attributes come from AttributeConsumingService
  const attrServices = (spDescriptor?.["AttributeConsumingService"] as unknown[]) ?? [];
  const requiredAttributes: ParsedSpMetadata["requiredAttributes"] = [];
  for (const svc of attrServices) {
    if (typeof svc !== "object" || svc === null) continue;
    const s = svc as Record<string, unknown>;
    const reqAttrs = (s["RequestedAttribute"] as unknown[]) ?? [];
    for (const ra of reqAttrs) {
      if (typeof ra !== "object" || ra === null) continue;
      const r = ra as Record<string, unknown>;
      requiredAttributes.push({
        name: (r["@_Name"] as string | undefined) ?? "(unnamed)",
        friendlyName: (r["@_FriendlyName"] as string | undefined) ?? null,
        isRequired: (r["@_isRequired"] as string | undefined) === "true",
      });
    }
  }

  return {
    entityId,
    acsServices: acsRaw.map((n) => parseService(n as Record<string, unknown>)),
    sloServices: sloRaw.map((n) => parseService(n as Record<string, unknown>)),
    certificates: extractCerts(keyDescriptors),
    signingCertificates: extractCerts(keyDescriptors, "signing"),
    encryptionCertificates: extractCerts(keyDescriptors, "encryption"),
    nameIdFormats: nameIdRaw.map((f) => getText(f) ?? "").filter(Boolean),
    requiredAttributes,
    wantAssertionsSigned:
      (spDescriptor?.["@_WantAssertionsSigned"] as string | undefined) === "true",
    authnRequestsSigned:
      (spDescriptor?.["@_AuthnRequestsSigned"] as string | undefined) === "true",
    parseErrors: errors,
  };
}
