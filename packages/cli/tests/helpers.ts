import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

export const FIXTURES = path.resolve(here, "../../../fixtures");
export const PERSONAL_XML = path.resolve(here, "../../core/tests/fixtures/privacy/saml-response-personal.xml");

/** Personal and secret values planted in PERSONAL_XML; none may reach a request when masking is on. */
export const SECRETS = [
  "Jane.Doe", "jane.doe", "Doeberg", "Finance-Admins", "VPN Users", "GlobalReader",
  "203.0.113.42", "415 555 0134", "SIGVALUEzzz123", "<saml:Assertion", "<samlp:Response",
];

/** Personal and credential values planted in fixtures/har/ (scripts/gen-har-fixtures.mjs). */
export const HAR_PERSONAL = [
  "patrizia", "Patrizia", "Exampleton", "HAR-Finance-Team", "HARSUB", "HARCOOKIE", "HARBEARER",
  "HARRELAY", "HARSIGVALUE", "SAMLResponse=",
];
