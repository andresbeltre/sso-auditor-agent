import type { SetupGuide } from "../types.js";

const HELP = "https://help.okta.com/en-us/content/topics/";
const SAML_WIZARD = `${HELP}apps/apps_app_integration_wizard_saml.htm`;
const SAML_FIELDS = `${HELP}apps/aiw-saml-reference.htm`;
const OIDC_WIZARD = `${HELP}apps/apps_app_integration_wizard_oidc.htm`;
const ASSIGN = `${HELP}provisioning/lcm/lcm-assign-app-user.htm`;
const AUTH_SERVERS = "https://developer.okta.com/docs/concepts/auth-servers/";

const APPS = "Applications and Resources > Applications";
const APP = `${APPS} > {{appName}}`;

const ASSIGN_STEP = {
  phase: "assign" as const,
  side: "idp" as const,
  action:
    "Assign a test user (and later the real users or groups): Assign > Assign to People, select Assign in the user's row, Save and Go Back, then Done. Confirm in Reports > System Log: the Add user to application membership event shows success.",
  menuPath: `${APP} > Assignments > Assign > Assign to People`,
  pathConfirmed: true,
  sourceUrl: ASSIGN,
};

export const OKTA_SAML: SetupGuide = {
  id: "okta-saml",
  idp: "okta",
  protocol: "saml",
  title: "Okta: SAML 2.0 app integration (Classic experience wizard)",
  sourceUrl: SAML_WIZARD,
  extraSourceUrls: [SAML_FIELDS, ASSIGN],
  verification: "vendor-docs",
  fieldNames: {
    appName: "App name",
    acsUrl: "Single sign-on URL",
    spEntityId: "Audience URI (SP Entity ID)",
    nameIdFormat: "Name ID format",
    attributes: "Attribute Statements (optional)",
  },
  requires: ["appName", "spEntityId", "acsUrl"],
  steps: [
    {
      phase: "create",
      side: "idp",
      action:
        "Select Create App Integration, choose Classic experience, select SAML 2.0 as the Sign-in method and select Next. Enter {{appName}} as the app name and select Next.",
      menuPath: `${APPS} > Create App Integration`,
      pathConfirmed: true,
      uses: ["appName"],
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "In SAML Settings, set Single sign-on URL to exactly {{acsUrl}} and keep Use this for Recipient URL and Destination URL selected. Set Audience URI (SP Entity ID) to exactly {{spEntityId}}.",
      pathConfirmed: true,
      sourceUrl: SAML_FIELDS,
      note: "Copy the values character for character: a trailing slash or a letter-case difference breaks the audience check.",
      uses: ["acsUrl", "spEntityId"],
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "Set Name ID format to {{nameIdFormat}} (keep Unspecified only if the app's documentation doesn't name a format) and choose the Application username the app matches users on.[[ Under Attribute Statements, add {{attributes}}.]] Optionally select Preview the SAML Assertion to check the result, then select Next.",
      pathConfirmed: true,
      sourceUrl: SAML_FIELDS,
      uses: ["nameIdFormat", "attributes"],
    },
    {
      phase: "create",
      side: "idp",
      action:
        "On the feedback page select I'm an Okta customer adding an internal app, then This is an internal app that we have created, and select Finish.",
      pathConfirmed: true,
    },
    ASSIGN_STEP,
    {
      phase: "handoff",
      side: "idp",
      action:
        "Open the Sign On tab. From the SAML Signing Certificates section, get the IdP metadata (or the sign-on URL, issuer and signing certificate) for the app.",
      menuPath: `${APP} > Sign On > SAML Signing Certificates`,
      pathConfirmed: true,
      note: "The source page names this section; it doesn't name the button that shows the metadata.",
    },
    {
      phase: "handoff",
      side: "sp",
      pathConfirmed: true,
      action:
        "In the app's SAML settings, enter Okta's sign-on URL as the IdP SSO URL, the issuer (default http://www.okta.com/{external key}) as the IdP entity ID, and upload the signing certificate (or the metadata XML).",
      sourceUrl: SAML_FIELDS,
    },
    {
      phase: "test",
      side: "sp",
      pathConfirmed: true,
      action:
        "Sign in as the assigned test user from the app's own sign-in page (SP-initiated), then from the Okta End-User Dashboard tile (IdP-initiated).",
    },
  ],
  handoff: [
    { idpLabel: "Sign-on URL (from the IdP metadata)", spMeaning: "IdP single sign-on (SSO) URL", where: "{{appName}} > Sign On > SAML Signing Certificates" },
    { idpLabel: "Issuer (default http://www.okta.com/{external key})", spMeaning: "IdP entity ID / issuer", where: "{{appName}} > Sign On > SAML Signing Certificates" },
    { idpLabel: "Signing certificate", spMeaning: "IdP signing certificate", where: "{{appName}} > Sign On > SAML Signing Certificates" },
  ],
  rules: [
    { field: "acsUrl", check: "no-underscore", message: "Okta's Single sign-on URL can't contain underscores (_).", sourceUrl: SAML_FIELDS },
  ],
};

export const OKTA_OIDC: SetupGuide = {
  id: "okta-oidc",
  idp: "okta",
  protocol: "oidc",
  title: "Okta: OpenID Connect app integration (Classic experience wizard)",
  sourceUrl: OIDC_WIZARD,
  extraSourceUrls: [ASSIGN, AUTH_SERVERS],
  verification: "vendor-docs",
  fieldNames: {
    appName: "App integration name",
    redirectUris: "Sign-in redirect URIs",
    appType: "Application type (Web Application, Single-Page Application, Native Application)",
  },
  requires: ["appName", "redirectUris"],
  steps: [
    {
      phase: "create",
      side: "idp",
      action:
        "Select Create App Integration, choose Classic experience, select OIDC - OpenID Connect as the Sign-in method, choose the application type for this client ({{appType}}) and select Next.",
      menuPath: `${APPS} > Create App Integration`,
      pathConfirmed: true,
      uses: ["appType"],
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "Name it {{appName}}. Under Grant type keep Authorization Code. Under Sign-in redirect URIs enter {{redirectUris}} (absolute URIs, no wildcards). Under Assignments choose Limit access to selected groups, or Skip group assignment for now. Select Save.",
      pathConfirmed: true,
      uses: ["appName", "redirectUris"],
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "On the General tab, note the Client ID. For a web app, generate the Client secret and put it straight into the app's secret store, never into chat or a ticket. Leave PKCE required for single-page and native apps.",
      menuPath: `${APP} > General`,
      pathConfirmed: true,
    },
    ASSIGN_STEP,
    {
      phase: "handoff",
      side: "sp",
      pathConfirmed: true,
      action:
        "In the app's OIDC settings, enter the issuer https://{yourOktaDomain} (Okta's org authorization server, the one meant for SSO into your own apps), the client ID and, for a web app, the client secret. The discovery document is at https://{yourOktaDomain}/.well-known/openid-configuration.",
      sourceUrl: AUTH_SERVERS,
      note: "Use https://{yourOktaDomain}/oauth2/default instead only if the app also calls your own APIs with Okta access tokens.",
    },
    {
      phase: "test",
      side: "sp",
      pathConfirmed: true,
      action:
        "Sign in through the app as the assigned test user. Keep the ID token the app receives (from its debug log, or a HAR capture) to check it with verify_integration.",
    },
  ],
  handoff: [
    { idpLabel: "Client ID", spMeaning: "OIDC client ID", where: "{{appName}} > General" },
    { idpLabel: "Client secret", spMeaning: "OIDC client secret", where: "{{appName}} > General", secret: true, onlyFor: ["web"] },
    { idpLabel: "Issuer: https://{yourOktaDomain}", spMeaning: "OIDC issuer / authority", where: "Your Okta org's base URL" },
  ],
  rules: [
    { field: "redirectUris", check: "absolute-uri", message: "Okta sign-in redirect URIs must be absolute URIs.", sourceUrl: OIDC_WIZARD },
    { field: "redirectUris", check: "no-wildcard", message: "Okta discourages wildcard redirect URIs: they can send tokens or codes to attacker-controlled pages.", sourceUrl: OIDC_WIZARD },
  ],
};
