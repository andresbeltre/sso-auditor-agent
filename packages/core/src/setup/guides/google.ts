import type { SetupGuide } from "../types.js";

const CUSTOM_SAML = "https://support.google.com/a/answer/6087519";
const APPS = "Menu > Apps > Web and mobile apps";

export const GOOGLE_SAML: SetupGuide = {
  id: "google-saml",
  idp: "google",
  protocol: "saml",
  title: "Google Workspace: custom SAML app",
  adminRole: "Super administrator",
  sourceUrl: CUSTOM_SAML,
  verification: "vendor-docs",
  fieldNames: {
    appName: "App name",
    acsUrl: "ACS URL",
    spEntityId: "Entity ID",
    signOnUrl: "Start URL",
    nameIdFormat: "Name ID format",
    attributes: "Attribute mapping (App attributes)",
  },
  requires: ["appName", "spEntityId", "acsUrl"],
  steps: [
    {
      phase: "create",
      side: "idp",
      action: "Select Add App > Add custom SAML app. Enter {{appName}} as the app name and select Continue.",
      menuPath: `${APPS} > Add App > Add custom SAML app`,
      pathConfirmed: true,
      uses: ["appName"],
    },
    {
      phase: "handoff",
      side: "idp",
      action:
        "On the Google Identity Provider details page, download the IDP metadata, or copy the SSO URL and Entity ID and download the Certificate. Select Continue.",
      pathConfirmed: true,
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "In Service Provider Details, set ACS URL to exactly {{acsUrl}} and Entity ID to exactly {{spEntityId}}.[[ Set Start URL to {{signOnUrl}} (it becomes the RelayState).]] Check Signed response only if the app requires the whole response signed.",
      pathConfirmed: true,
      note: "Copy the values character for character: a trailing slash or a letter-case difference breaks the audience check.",
      uses: ["acsUrl", "spEntityId", "signOnUrl"],
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "Set Name ID format to {{nameIdFormat}} and Name ID to the directory field the app matches users on (the default is the primary email). Select Continue.[[ Add a mapping for each attribute the app needs: {{attributes}}.]] Select Finish.",
      pathConfirmed: true,
      uses: ["nameIdFormat", "attributes"],
    },
    {
      phase: "assign",
      side: "idp",
      action:
        "Turn the app on: User access > On for everyone (or for an organizational unit or access group), then Save. Changes can take up to 24 hours, though usually less.",
      menuPath: `${APPS} > {{appName}} > User access`,
      pathConfirmed: true,
    },
    {
      phase: "handoff",
      side: "sp",
      pathConfirmed: true,
      action:
        "In the app's SAML settings, enter Google's SSO URL as the IdP sign-in URL, Google's Entity ID as the IdP entity ID / issuer, and upload the certificate (or the IDP metadata). Make sure users sign in to the app with the same email they use for Google.",
    },
    {
      phase: "test",
      side: "idp",
      action:
        "Select Test SAML login (top left of the app's page) for an IdP-initiated test, then open the app's sign-in URL for an SP-initiated test.",
      menuPath: `${APPS} > {{appName}} > Test SAML login`,
      pathConfirmed: true,
    },
  ],
  handoff: [
    { idpLabel: "SSO URL", spMeaning: "IdP single sign-on (SSO) URL", where: "Google Identity Provider details" },
    { idpLabel: "Entity ID", spMeaning: "IdP entity ID / issuer", where: "Google Identity Provider details" },
    { idpLabel: "Certificate (or IDP metadata)", spMeaning: "IdP signing certificate", where: "Google Identity Provider details" },
  ],
  rules: [
    { field: "acsUrl", check: "https", message: "Google requires the ACS URL to start with https://." },
  ],
  limits: [
    "SAML only. Sign-in with Google accounts over OIDC uses a Google Cloud OAuth client, which this guide doesn't cover.",
  ],
};
