/** SAML NameID formats, with the short names people type. */
export const NAME_ID_FORMATS: Record<string, string> = {
  emailaddress: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  email: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  unspecified: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
  persistent: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  transient: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
};

/** Expand a short NameID format name to its URN; URNs and unknown values pass through. */
export function normalizeNameIdFormat(value: string): string {
  return NAME_ID_FORMATS[value.trim().toLowerCase()] ?? value.trim();
}
