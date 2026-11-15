import type { CatalogEntry, FixSide } from "./types.js";
import type { Severity } from "../types.js";

// Source: OASIS SAML 2.0 Core (saml-core-2.0-os), section 3.2.2.2 "Element <StatusCode>".
// Descriptions follow the spec wording. The URN alone does not name any console setting,
// so fix steps never carry a menuPath and point the reader to the IdP-specific error.
const SOURCE = "https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf";
const NS = "urn:oasis:names:tc:SAML:2.0:status:";

interface Row {
  name: string;
  title: string;
  description: string;
  cause: string;
  fixSide: FixSide;
  severity: Severity;
  action: string;
}

const LOOKUP =
  "Open the IdP's sign-in or audit log for this attempt and read the vendor-specific error that accompanies this status URN; the URN alone does not identify the setting to change.";

const ROWS: Row[] = [
  { name: "Success", title: "Success: the request succeeded", description: "The request succeeded. Additional information MAY be returned in the <StatusMessage> and/or <StatusDetail> elements.", cause: "The IdP reports the request succeeded, so the failure is not on the IdP side of this exchange.", fixSide: "sp", severity: "LOW", action: "Treat the IdP side as successful and investigate the service provider: check the SP's logs for why it rejected or could not use the response (for example signature, audience, or time checks)." },
  { name: "Requester", title: "Requester error", description: "The request could not be performed due to an error on the part of the requester.", cause: "The request sent by the service provider was wrong or not acceptable to the responder.", fixSide: "sp", severity: "HIGH", action: LOOKUP },
  { name: "Responder", title: "Responder error", description: "The request could not be performed due to an error on the part of the SAML responder or SAML authority.", cause: "The IdP (SAML responder) failed while processing the request.", fixSide: "idp", severity: "HIGH", action: LOOKUP },
  { name: "VersionMismatch", title: "Request version incorrect", description: "The SAML responder could not process the request because the version of the request message was incorrect.", cause: "The version of the request message was incorrect.", fixSide: "sp", severity: "HIGH", action: "Check the SAML version in the request the SP sent (it must be a version the IdP supports). " + LOOKUP },
  { name: "AuthnFailed", title: "Authentication failed", description: "The responding provider was unable to successfully authenticate the principal.", cause: "The responding provider could not authenticate the user.", fixSide: "idp", severity: "HIGH", action: LOOKUP },
  { name: "InvalidAttrNameOrValue", title: "Invalid attribute name or value", description: "Unexpected or invalid content was encountered within a <saml:Attribute> or <saml:AttributeValue> element.", cause: "A <saml:Attribute> or <saml:AttributeValue> element contained unexpected or invalid content.", fixSide: "idp-or-sp", severity: "MEDIUM", action: LOOKUP },
  { name: "InvalidNameIDPolicy", title: "Name identifier policy not supported", description: "The responding provider cannot or will not support the requested name identifier policy.", cause: "The SP requested a NameID policy the IdP cannot or will not support.", fixSide: "idp-or-sp", severity: "HIGH", action: "Compare the NameIDPolicy in the SP's AuthnRequest with the NameID format the IdP is configured to send. " + LOOKUP },
  { name: "NoAuthnContext", title: "Authentication context requirements cannot be met", description: "The specified authentication context requirements cannot be met by the responder.", cause: "The SP requested an authentication context the IdP cannot satisfy.", fixSide: "idp-or-sp", severity: "HIGH", action: "Compare the RequestedAuthnContext in the SP's AuthnRequest with the authentication methods the IdP offers. " + LOOKUP },
  { name: "NoAvailableIDP", title: "No available identity provider", description: "Used by an intermediary to indicate that none of the supported identity provider <Loc> elements in an <IDPList> can be resolved or that none of the supported identity providers are available.", cause: "An intermediary could not resolve or reach any identity provider in the <IDPList>.", fixSide: "idp-or-sp", severity: "HIGH", action: LOOKUP },
  { name: "NoPassive", title: "Passive authentication not possible", description: "Indicates the responding provider cannot authenticate the principal passively, as has been requested.", cause: "The SP asked for passive authentication (no user interaction) and the IdP cannot authenticate the user that way.", fixSide: "sp", severity: "MEDIUM", action: LOOKUP },
  { name: "NoSupportedIDP", title: "No supported identity provider", description: "Used by an intermediary to indicate that none of the identity providers in an <IDPList> are supported by the intermediary.", cause: "None of the identity providers in the <IDPList> are supported by the intermediary.", fixSide: "idp-or-sp", severity: "HIGH", action: LOOKUP },
  { name: "PartialLogout", title: "Partial logout", description: "Used by a session authority to indicate to a session participant that it was not able to propagate logout to all other session participants.", cause: "The session authority could not propagate logout to all other session participants.", fixSide: "idp-or-sp", severity: "LOW", action: LOOKUP },
  { name: "ProxyCountExceeded", title: "Proxy count exceeded", description: "Indicates that a responding provider cannot authenticate the principal directly and is not permitted to proxy the request further.", cause: "The responder cannot authenticate the user directly and is not permitted to proxy the request further.", fixSide: "idp-or-sp", severity: "HIGH", action: LOOKUP },
  { name: "RequestDenied", title: "Request denied", description: "The SAML responder or SAML authority is able to process the request but has chosen not to respond. This status code MAY be used when there is concern about the security context of the request message or the sequence of request messages received from a particular requester.", cause: "The responder could process the request but chose not to respond, for example over concern about the request's security context or message sequence.", fixSide: "idp", severity: "HIGH", action: LOOKUP },
  { name: "RequestUnsupported", title: "Request not supported", description: "The SAML responder or SAML authority does not support the request.", cause: "The responder does not support this kind of request.", fixSide: "idp-or-sp", severity: "HIGH", action: LOOKUP },
  { name: "RequestVersionDeprecated", title: "Request version deprecated", description: "The SAML responder cannot process any requests with the protocol version specified in the request.", cause: "The responder no longer processes any requests with the protocol version given in the request.", fixSide: "sp", severity: "HIGH", action: LOOKUP },
  { name: "RequestVersionTooHigh", title: "Request version too high", description: "The SAML responder cannot process the request because the protocol version specified in the request message is a major upgrade from the highest protocol version supported by the responder.", cause: "The request's protocol version is a major upgrade from the highest version the responder supports.", fixSide: "sp", severity: "HIGH", action: LOOKUP },
  { name: "RequestVersionTooLow", title: "Request version too low", description: "The SAML responder cannot process the request because the protocol version specified in the request message is too low.", cause: "The request's protocol version is too low for the responder.", fixSide: "sp", severity: "HIGH", action: LOOKUP },
  { name: "ResourceNotRecognized", title: "Resource not recognized", description: "The resource value provided in the request message is invalid or unrecognized.", cause: "The resource value in the request message is invalid or unrecognized.", fixSide: "sp", severity: "MEDIUM", action: LOOKUP },
  { name: "TooManyResponses", title: "Too many responses", description: "The response message would contain more elements than the SAML responder is able to return.", cause: "The response would contain more elements than the responder can return.", fixSide: "sp", severity: "MEDIUM", action: LOOKUP },
  { name: "UnknownAttrProfile", title: "Unknown attribute profile", description: "An entity that has no knowledge of a particular attribute profile has been presented with an attribute drawn from that profile.", cause: "An entity was presented with an attribute from an attribute profile it does not know.", fixSide: "idp-or-sp", severity: "MEDIUM", action: LOOKUP },
  { name: "UnknownPrincipal", title: "Unknown principal", description: "The responding provider does not recognize the principal specified or implied by the request.", cause: "The IdP does not recognize the user specified or implied by the request.", fixSide: "idp", severity: "HIGH", action: LOOKUP },
  { name: "UnsupportedBinding", title: "Unsupported binding", description: "The SAML responder cannot properly fulfill the request using the protocol binding specified in the request.", cause: "The protocol binding specified in the request cannot be used by the responder to fulfil it.", fixSide: "sp", severity: "HIGH", action: LOOKUP },
];

function stepSide(f: FixSide): "idp" | "sp" | "user" | "network" {
  return f === "idp-or-sp" ? "idp" : f;
}

export const SAML_ENTRIES: CatalogEntry[] = ROWS.map((r) => ({
  code: NS + r.name,
  codeKind: "status-urn" as const,
  idp: "saml" as const,
  protocol: "saml" as const,
  title: r.title,
  description: r.description,
  messagePatterns: [],
  causes: [r.cause],
  fixSide: r.fixSide,
  severity: r.severity,
  fixSteps: [{ side: stepSide(r.fixSide), action: r.action, pathConfirmed: true }],
  solvableFromScreenshot: false,
  // Empty on purpose: triage then falls back to IdP-aware evidenceFor (the IdP's own log first
  // when the IdP is known), which beats a fixed list for an IdP-neutral status URN.
  evidenceIfUnsolved: [],
  sourceUrl: SOURCE,
  verification: "vendor-docs" as const,
}));
