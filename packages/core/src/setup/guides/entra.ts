import type { SetupGuide, SetupStep } from "../types.js";

const LEARN = "https://learn.microsoft.com/en-us/entra/";
const SAML_SSO = `${LEARN}identity/enterprise-apps/add-application-portal-setup-sso`;
const ADD_APP = `${LEARN}identity/enterprise-apps/add-application-portal`;
const ASSIGN = `${LEARN}identity/enterprise-apps/add-application-portal-assign-users`;
const CLAIMS = `${LEARN}identity-platform/saml-claims-customization`;
const CERTS = `${LEARN}identity/enterprise-apps/tutorial-manage-certificates-for-federated-single-sign-on`;
const REGISTER = `${LEARN}identity-platform/quickstart-register-app`;
const REDIRECT = `${LEARN}identity-platform/how-to-add-redirect-uri`;
const CREDENTIALS = `${LEARN}identity-platform/how-to-add-credentials`;
const OIDC = `${LEARN}identity-platform/v2-protocols-oidc`;

const APP = "Entra ID > Enterprise apps > All applications > {{appName}}";
const REG = "Entra ID > App registrations > {{appName}}";

export const ENTRA_SAML: SetupGuide = {
  id: "entra-saml",
  idp: "entra",
  protocol: "saml",
  title: "Microsoft Entra ID: SAML single sign-on for an enterprise application",
  adminRole: "Cloud Application Administrator (or Application Administrator, or owner of the service principal)",
  sourceUrl: SAML_SSO,
  extraSourceUrls: [ADD_APP, ASSIGN, CLAIMS, CERTS],
  verification: "vendor-docs",
  fieldNames: {
    spEntityId: "Identifier (Entity ID)",
    acsUrl: "Reply URL (Assertion Consumer Service URL)",
    signOnUrl: "Sign on URL",
    nameIdFormat: "Name identifier format (Attributes & Claims > Unique User Identifier)",
    attributes: "Additional claims (Attributes & Claims)",
  },
  requires: ["appName", "spEntityId", "acsUrl"],
  steps: [
    {
      phase: "create",
      side: "idp",
      action:
        "Select New application. If the app is in the Microsoft Entra gallery, pick it and follow its configuration guide; otherwise add it as your own (non-gallery) application. Name it {{appName}} and select Create.",
      menuPath: "Entra ID > Enterprise apps > All applications > New application",
      pathConfirmed: true,
      note: "The source page shows the gallery flow; the button for a non-gallery app is not named on it.",
      sourceUrl: ADD_APP,
      uses: ["appName"],
    },
    {
      phase: "configure",
      side: "idp",
      action: "Open Single sign-on and select SAML.",
      menuPath: `${APP} > Single sign-on`,
      pathConfirmed: true,
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "In Basic SAML Configuration select Edit. Set Identifier (Entity ID) to exactly {{spEntityId}} and Reply URL (Assertion Consumer Service URL) to exactly {{acsUrl}}.[[ Set Sign on URL to {{signOnUrl}}.]] Select Save.",
      menuPath: `${APP} > Single sign-on > Basic SAML Configuration > Edit`,
      pathConfirmed: true,
      note: "Copy the values character for character: a trailing slash or a letter-case difference breaks the audience check.",
      uses: ["spEntityId", "acsUrl", "signOnUrl"],
    },
    {
      phase: "configure",
      side: "idp",
      action:
        "In Attributes & Claims select Edit. Set the name identifier (Unique User Identifier) format to {{nameIdFormat}}.[[ Add a claim for each attribute the app needs: {{attributes}}.]]",
      menuPath: `${APP} > Single sign-on > Attributes & Claims > Edit`,
      pathConfirmed: true,
      sourceUrl: CLAIMS,
      uses: ["nameIdFormat", "attributes"],
    },
    {
      phase: "assign",
      side: "idp",
      action:
        "Assign a test user (and later the real users or groups): Add user/group, pick the user, pick a role if the app has one, then Assign. Assign direct members: don't rely on nested group membership.",
      menuPath: `${APP} > Users and groups > Add user/group`,
      pathConfirmed: true,
      sourceUrl: ASSIGN,
    },
    {
      phase: "handoff",
      side: "idp",
      action:
        "In SAML Certificates, download Certificate (Raw) or Certificate (Base64), or the Federation Metadata XML if the app accepts metadata. Note the certificate's expiration date: Entra creates it with a three-year lifetime.",
      menuPath: `${APP} > Single sign-on > SAML Certificates`,
      pathConfirmed: true,
      sourceUrl: CERTS,
    },
    {
      phase: "handoff",
      side: "idp",
      action: "In the Set up {{appName}} section, record Login URL, Microsoft Entra Identifier and Logout URL.",
      menuPath: `${APP} > Single sign-on > Set up {{appName}}`,
      pathConfirmed: true,
    },
    {
      phase: "handoff",
      side: "sp",
      pathConfirmed: true,
      action:
        "In the app's SAML settings, enter the Login URL as the IdP sign-in (SSO) URL, the Microsoft Entra Identifier as the IdP entity ID / issuer, and upload the signing certificate (or the metadata XML).",
    },
    {
      phase: "test",
      side: "idp",
      action:
        "In Test single sign-on with {{appName}}, select Test and sign in as the assigned test user. Then also sign in from the app's own sign-in page (SP-initiated).",
      menuPath: `${APP} > Single sign-on > Test single sign-on with {{appName}}`,
      pathConfirmed: true,
    },
  ],
  handoff: [
    { idpLabel: "Login URL", spMeaning: "IdP single sign-on (SSO) URL", where: "Single sign-on > Set up {{appName}}" },
    { idpLabel: "Microsoft Entra Identifier", spMeaning: "IdP entity ID / issuer", where: "Single sign-on > Set up {{appName}}" },
    { idpLabel: "Logout URL", spMeaning: "IdP single logout URL (optional)", where: "Single sign-on > Set up {{appName}}" },
    { idpLabel: "Certificate (Raw / Base64) or Federation Metadata XML", spMeaning: "IdP signing certificate (or full IdP metadata)", where: "Single sign-on > SAML Certificates" },
  ],
  rules: [],
  limits: [
    "SAML SSO can only be configured on single-tenant or gallery applications; multi-tenant apps show it greyed out.",
    "Gallery apps may pre-fill or lock some fields: follow the app's own configuration guide where it differs.",
  ],
};

const oidcStep = (s: SetupStep): SetupStep => s;

export const ENTRA_OIDC: SetupGuide = {
  id: "entra-oidc",
  idp: "entra",
  protocol: "oidc",
  title: "Microsoft Entra ID: OpenID Connect sign-in with an app registration",
  adminRole: "Application Developer",
  sourceUrl: REGISTER,
  extraSourceUrls: [REDIRECT, CREDENTIALS, OIDC, ASSIGN],
  verification: "vendor-docs",
  fieldNames: {
    appName: "Name",
    redirectUris: "Redirect URI (Authentication > Add Redirect URI)",
    appType: "Platform (Web, Single-page application, Mobile and desktop)",
  },
  requires: ["appName", "redirectUris"],
  steps: [
    oidcStep({
      phase: "create",
      side: "idp",
      action:
        "Select New registration. Name it {{appName}}; under Supported account types choose Single tenant only unless users from other tenants must sign in. Select Register.",
      menuPath: "Entra ID > App registrations > New registration",
      pathConfirmed: true,
      uses: ["appName"],
    }),
    oidcStep({
      phase: "configure",
      side: "idp",
      action:
        "Under Authentication, select Add Redirect URI, choose the platform tile for this client ({{appType}}: Web for a server-side app, Single-page application for browser code), and enter {{redirectUris}}. Select Configure.",
      menuPath: `${REG} > Authentication > Add Redirect URI`,
      pathConfirmed: true,
      sourceUrl: REDIRECT,
      uses: ["redirectUris", "appType"],
    }),
    oidcStep({
      phase: "configure",
      side: "idp",
      action:
        "Create a client secret: Certificates & secrets > Client secrets > New client secret. Record the secret Value right away: it is never shown again. Put it straight into the app's secret store, never into chat or a ticket.",
      menuPath: `${REG} > Certificates & secrets > Client secrets > New client secret`,
      pathConfirmed: true,
      sourceUrl: CREDENTIALS,
      onlyFor: ["web"],
    }),
    oidcStep({
      phase: "assign",
      side: "idp",
      action:
        "Decide who may sign in. By default any user in the tenant can. To limit it, open the app's enterprise application (same name under Enterprise apps), require assignment, and assign users or groups under Users and groups.",
      menuPath: "Entra ID > Enterprise apps > All applications > {{appName}} > Users and groups > Add user/group",
      pathConfirmed: true,
      note: "The source pages name the Users and groups path; the setting that makes assignment required is not on them.",
      sourceUrl: ASSIGN,
    }),
    oidcStep({
      phase: "handoff",
      side: "idp",
      action:
        "On the app registration's Overview page, record the Application (client) ID and the tenant ID. The issuer is https://login.microsoftonline.com/{tenant-id}/v2.0 and the discovery document is that URL plus /.well-known/openid-configuration.",
      menuPath: `${REG} > Overview`,
      pathConfirmed: true,
      note: "The registration page names the Application (client) ID on Overview; the issuer format comes from the OIDC protocol page. Use the tenant's ID (a GUID) or its verified domain for {tenant-id}.",
      sourceUrl: OIDC,
    }),
    oidcStep({
      phase: "handoff",
      side: "sp",
      pathConfirmed: true,
      action:
        "In the app's OIDC settings, enter the issuer (or discovery URL), the client ID and, for a web app, the client secret. Request at least the openid scope; add profile and email if the app reads those claims.",
    }),
    oidcStep({
      phase: "test",
      side: "sp",
      pathConfirmed: true,
      action:
        "Sign in through the app as a test user. Keep the ID token the app receives (from the app's debug log, or a HAR capture) to check it with verify_integration.",
    }),
  ],
  handoff: [
    { idpLabel: "Application (client) ID", spMeaning: "OIDC client ID", where: "App registrations > {{appName}} > Overview" },
    { idpLabel: "Client secret Value", spMeaning: "OIDC client secret", where: "App registrations > {{appName}} > Certificates & secrets", secret: true, onlyFor: ["web"] },
    { idpLabel: "Issuer: https://login.microsoftonline.com/{tenant-id}/v2.0", spMeaning: "OIDC issuer / authority", where: "Built from the tenant ID on the Overview page" },
  ],
  rules: [],
  limits: [
    "Covers workforce tenants. External (customer) tenants also need admin consent for User.Read, which this guide doesn't walk through.",
  ],
};
