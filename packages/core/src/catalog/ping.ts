import type { CatalogEntry } from "./types.js";

const PF = "https://docs.pingidentity.com/pingfederate";
const PF_SERVICE_ERRORS = `${PF}/12.3/administrators_reference_guide/pf_resolv_service_rel_errors.html`;
const PF_OAUTH_REVIEW = `${PF}/12.2/administrators_reference_guide/pf_review_oauth_request_various_oauth_settings.html`;
const PF_SIGNATURE_POLICY = `${PF}/12.2/administrators_reference_guide/help_spprotocolsettingstasklet_spsignaturepolicystate.html`;
const PF_SIGNATURE_VERIFY = `${PF}/13.1/administrators_reference_guide/pf_managing_signature_verification_settings.html`;
const P1_REDIRECT_URIS = "https://docs.pingidentity.com/pingone/applications/p1_wildcard_redirect_uri.html";
const P1_NODE_TUTORIAL = "https://docs.pingidentity.com/pingone/pingone_tutorials/p1_tutorial_integrate_nodejs_express_app.html";
const P1_ACCESS_CONTROL = "https://docs.pingidentity.com/pingone/applications/p1_application_access_control.html";
const P14E_ERRORS = "https://docs.pingidentity.com/pingoneforenterprise/pingone_for_enterprise/p14e_error_codes.html";
const P14E_NOTE =
  "The cited page documents PingOne for Enterprise and is not versioned; it gives no console menu path, so none is stated here.";

export const PING_ENTRIES: CatalogEntry[] = [
  // ---------------- PingFederate ----------------
  {
    code: "ping:msg:pf-incoming-binding-not-enabled",
    codeKind: "message-only",
    idp: "ping",
    protocol: "saml",
    title: "PingFederate: Unexpected System Error (incoming SAML binding not enabled on the SP connection)",
    description:
      "PingFederate shows an \"Unexpected System Error\" page with a reference code. In the documented example the server log says the incoming HTTP-Redirect binding is not enabled for the SP connection.",
    messagePatterns: ["unexpected system error", "is not enabled for (sp)"],
    causes: [
      "The IdP (PingFederate) received a SAML AuthnRequest through the HTTP-Redirect binding, but that SAML profile is not selected in the applicable SP connection.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "Ask the user for the reference code shown on the error page and search for it in the PingFederate server log; the log message should point to the configuration to change.",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action:
          "If both parties agree to use the Redirect binding, update the SP connection to allow it for inbound messages.",
        pathConfirmed: true,
      },
      {
        side: "sp",
        action: "Otherwise, have the SP send AuthnRequest messages through a binding the SP connection allows.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["ping-logs", "saml-tracer"],
    sourceUrl: PF_SERVICE_ERRORS,
    verification: "vendor-docs",
    unconfirmed:
      "\"Unexpected System Error\" is a generic page; the binding cause applies only if the server log line matches. The page gives no console menu path for the SP connection.",
  },
  {
    code: "ping:msg:pf-partner-not-active",
    codeKind: "message-only",
    idp: "ping",
    protocol: "saml",
    title: "PingFederate: connection status \"partner not active\"",
    description: "The partner connection in PingFederate is not set to Active, so it does not process requests.",
    messagePatterns: ["partner not active"],
    causes: ["The connection's status is not Active (the cited page does not state why it was left inactive)."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "In the connection's Connection Status section select Active, then click Save on the Activation & Summary window.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs"],
    sourceUrl: PF_SERVICE_ERRORS,
    verification: "vendor-docs",
    unconfirmed:
      "The page names the Connection Status section and Activation & Summary window but gives no full navigation path to the connection.",
  },
  {
    code: "ping:msg:pf-signature-verification-failure",
    codeKind: "message-only",
    idp: "ping",
    protocol: "saml",
    title: "PingFederate: signed SAML message fails signature verification (verification certificate / trust model)",
    description:
      "PingFederate must verify partner signatures (signed AuthnRequests when the SP connection requires them, or signed inbound messages). Verification succeeds only when one of the configured certificates verifies the signature.",
    messagePatterns: [],
    causes: [
      "The Signature Verification Settings do not hold the certificate matching the key the partner signs with (Unanchored trust).",
      "With Anchored trust, the partner certificate is not signed by a CA in the Trusted CAs store, or the Subject DN / Restrict Issuer values do not match.",
      "\"Require Authn Requests to be Signed\" is selected but the SP does not sign its requests.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "Open the connection's Signature Verification Settings, choose Manage Signature Verification Settings, and confirm the trust model and that the verification certificate matches the partner's current signing certificate. Add the new certificate before the partner rotates its key.",
        menuPath: "Signature Verification Settings tab > Manage Signature Verification Settings > Certificate Verification Method",
        pathConfirmed: true,
        sourceUrl: PF_SIGNATURE_VERIFY,
      },
      {
        side: "idp",
        action:
          "For Anchored trust, make sure the CA certificate is in the Trusted CAs window and the Subject DN (and Issuer DN, if Restrict Issuer is selected) match.",
        menuPath: "Security > Certificate & Key Management > Trusted CAs",
        pathConfirmed: true,
        sourceUrl: PF_SIGNATURE_VERIFY,
      },
      {
        side: "idp",
        action:
          "If AuthnRequest signing is the issue, either have the SP sign its requests or clear Require Authn Requests to be Signed on the Signature Policy tab (it applies only when the SP-initiated SSO profile is enabled on the SAML Profiles tab).",
        pathConfirmed: true,
        sourceUrl: PF_SIGNATURE_POLICY,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["ping-logs", "saml-tracer"],
    sourceUrl: PF_SIGNATURE_VERIFY,
    verification: "vendor-docs",
    unconfirmed:
      "The cited pages do not quote an exact error message for a failed verification, so this entry is found by its code key, not by message text. The Signature Policy page gives no full click path to the tab.",
  },
  {
    code: "ping:msg:pf-invalid-redirect-uri",
    codeKind: "message-only",
    idp: "ping",
    protocol: "oidc",
    title: "PingFederate: OAuth request denied with 400 \"Invalid redirect_uri\"",
    description:
      "PingFederate returns a 400 error and logs \"Invalid redirect_uri\" when the redirect_uri is missing (and the client has several Redirect URIs) or matches none of the client's Redirect URIs.",
    messagePatterns: ["invalid redirect_uri"],
    causes: [
      "The request has no redirect_uri parameter and the client has more than one entry in Redirect URIs.",
      "The redirect_uri value matches none of the client's Redirect URIs entries.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Open the client and compare the request's redirect_uri against the Redirect URIs field; add the missing URI or correct it.",
        menuPath: "Applications > OAuth > Clients",
        pathConfirmed: true,
      },
      {
        side: "sp",
        action: "Make the application send a redirect_uri that exactly matches a registered entry (and always send one when several are registered).",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs", "har-chrome"],
    sourceUrl: PF_OAUTH_REVIEW,
    verification: "vendor-docs",
  },
  {
    code: "ping:msg:pf-unknown-client-id",
    codeKind: "message-only",
    idp: "ping",
    protocol: "oidc",
    title: "PingFederate: OAuth request denied with 400 \"Unknown or invalid client_id\"",
    description: "PingFederate cannot find a client with the client_id in the request and returns a 400 error.",
    messagePatterns: ["unknown or invalid client_id"],
    causes: ["No OAuth client exists in PingFederate with the Client ID sent in the request."],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Look up the client by its Client ID in the Clients window; create it if it does not exist.",
        menuPath: "Applications > OAuth > Clients",
        pathConfirmed: true,
      },
      {
        side: "sp",
        action: "Correct the client_id configured in the application to the Client ID shown in PingFederate.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs"],
    sourceUrl: PF_OAUTH_REVIEW,
    verification: "vendor-docs",
  },
  {
    code: "unauthorized_client",
    codeKind: "oauth-error",
    idp: "ping",
    protocol: "oidc",
    title: "PingFederate: unauthorized_client (grant type not allowed for the client)",
    description:
      "PingFederate returns 403 with error=unauthorized_client (documented example text: \"implicit grant not allowed for this client\") when the request's response_type is not an allowed grant type for the client.",
    messagePatterns: ["implicit grant not allowed for this client"],
    causes: ["The response_type in the request is not selected in the client's Allowed Grant Types."],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "On the client, confirm the grant type matching the request's response_type is selected in Allowed Grant Types.",
        menuPath: "Applications > OAuth > Clients",
        pathConfirmed: true,
      },
      {
        side: "sp",
        action: "Or change the application to request a response_type the client allows.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs"],
    sourceUrl: PF_OAUTH_REVIEW,
    verification: "vendor-docs",
  },
  {
    code: "invalid_scope",
    codeKind: "oauth-error",
    idp: "ping",
    protocol: "oidc",
    title: "PingFederate: invalid_scope (requested scopes not defined or not allowed for the client)",
    description:
      "PingFederate returns 403 with error=invalid_scope (documented text: \"The requested scope(s) must be blank or a subset of the provided scopes\") when requested scopes are not defined on the authorization server, or are not permitted for a client with Restrict Scopes selected.",
    messagePatterns: ["must be blank or a subset of the provided scopes"],
    causes: [
      "A requested scope is not defined under Authorization Server Settings (Scope Value or Scope Group Value).",
      "The client has Restrict Scopes selected and the requested scope is not allowed for it.",
    ],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      {
        side: "idp",
        action: "Compare the requested scopes with the Scope Value / Scope Group Value fields; add the missing scope.",
        menuPath: "System > OAuth Settings > Authorization Server Settings",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action: "If Restrict Scopes is selected on the client, verify the requested scopes are permitted for it.",
        menuPath: "Applications > OAuth > Clients",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs"],
    sourceUrl: PF_OAUTH_REVIEW,
    verification: "vendor-docs",
  },

  // ---------------- PingOne ----------------
  {
    code: "ping:msg:p1-redirect-uri-mismatch",
    codeKind: "message-only",
    idp: "ping",
    protocol: "oidc",
    title: "PingOne: \"Redirect URI mismatch\" / \"One or more validation errors were in the request\"",
    description:
      "PingOne returns \"Redirect URI mismatch\" to the application when the redirect_uri does not match a configured Redirect URI (including wildcard and loopback rules). In the PingOne Node.js tutorial the same cause shows as \"The request could not be completed. One or more validation errors were in the request.\"",
    messagePatterns: ["redirect uri mismatch", "one or more validation errors were in the request"],
    causes: [
      "The redirect_uri sent by the app is not one of the application's Redirect URIs.",
      "A wildcard pattern does not match (only one * is allowed per URI, in the path/query portion; fragments are not allowed).",
      "The app's own setting (for example an env file value) differs from PingOne by even a character.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Open the application and make sure its Redirect URIs property contains the exact redirect_uri the app sends.",
        menuPath: "Applications > Applications > (select the application) > Configuration tab > Redirect URIs",
        pathConfirmed: true,
        sourceUrl: P1_NODE_TUTORIAL,
      },
      {
        side: "sp",
        action: "Make the app's configured redirect URI match the PingOne value exactly.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["ping-logs", "har-chrome"],
    sourceUrl: P1_REDIRECT_URIS,
    verification: "vendor-docs",
    unconfirmed:
      "The \"validation errors\" text is documented only in the Node.js tutorial and is generic, so it can have other causes. The Redirect URIs page itself gives no menu path; the path comes from the tutorial.",
  },
  {
    code: "ping:msg:p1-user-denied-application-access",
    codeKind: "message-only",
    idp: "ping",
    protocol: "both",
    title: "PingOne: user denied access to an application (group membership policy)",
    description:
      "When groups are applied to a PingOne application, users who do not satisfy its Group Membership Policy are denied; the denial is recorded in the audit log as the event type \"User Access Denied\".",
    messagePatterns: ["user access denied"],
    causes: [
      "The application has applied groups and the user is not in any (or not in all, depending on the policy) of them.",
      "A group applied to the application was removed from the environment, so its members lost access.",
    ],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "Edit the application's Group Membership Policy: add the user's group to Applied Groups, and check whether the policy requires any applied group or all of them.",
        menuPath: "Applications > Applications > (select the application) > Access tab > Pencil icon > Group Membership Policy",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action: "Confirm the denial by filtering the audit log for the event type \"User Access Denied\".",
        menuPath: "Monitoring > Audit",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["ping-logs"],
    sourceUrl: P1_ACCESS_CONTROL,
    verification: "vendor-docs",
    unconfirmed:
      "The cited page does not say what message or page the denied user sees; the pattern is the audit event name, not user-facing text.",
  },

  // ---------------- PingOne for Enterprise (error code reference) ----------------
  {
    code: "AUTHZ_001",
    codeKind: "vendor-code",
    idp: "ping",
    protocol: "saml",
    title: "PingOne for Enterprise: AUTHZ_001 user is not in an authorized group",
    description: "Access denied because the user is not in a group authorized for the application.",
    messagePatterns: [],
    causes: ["The user does not belong to an authorized group."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      { side: "idp", action: "Confirm the user belongs to an authorized group for the application.", pathConfirmed: true },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs"],
    sourceUrl: P14E_ERRORS,
    verification: "vendor-docs",
    unconfirmed: P14E_NOTE,
  },
  {
    code: "REQ_001",
    aliases: ["REQ_009"],
    codeKind: "vendor-code",
    idp: "ping",
    protocol: "saml",
    title: "PingOne for Enterprise: REQ_001 / REQ_009 connection is disabled or missing",
    description:
      "REQ_001: the connection for the idpid/saasid is disabled or missing. REQ_009: the connection for the SP entityid/idpid is disabled or missing.",
    messagePatterns: [],
    causes: ["Registration is incomplete, or the connection configured in PingOne is disabled."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Confirm registration is complete and the connection configured in PingOne is enabled.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["ping-logs", "saml-tracer"],
    sourceUrl: P14E_ERRORS,
    verification: "vendor-docs",
    unconfirmed: P14E_NOTE,
  },
  {
    code: "SAML_005",
    codeKind: "vendor-code",
    idp: "ping",
    protocol: "saml",
    title: "PingOne for Enterprise: SAML_005 no application (saasid) in the SAML response",
    description: "PingOne cannot find the application (saasid) for the SAML response it received.",
    messagePatterns: [],
    causes: ["The saasid was sent neither as a RelayState value nor as an ACS URL parameter."],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Have the upstream IdP send the saasid as a RelayState value or as an ACS URL parameter.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["saml-tracer", "ping-logs"],
    sourceUrl: P14E_ERRORS,
    verification: "vendor-docs",
    unconfirmed: P14E_NOTE,
  },
  {
    code: "SAML_200",
    aliases: ["SAML_214"],
    codeKind: "vendor-code",
    idp: "ping",
    protocol: "saml",
    title: "PingOne for Enterprise: SAML_200 / SAML_214 signature or signing certificate mismatch",
    description:
      "SAML_200: invalid signature (expired or wrong certificate). SAML_214: the certificate in the assertion does not match the configuration.",
    messagePatterns: [],
    causes: ["The signing certificate used by the IdP differs from the one uploaded to PingOne, or has expired."],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Make the IdP's signing certificate match the certificate uploaded to PingOne (and check that it has not expired).",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["saml-tracer", "ping-logs"],
    sourceUrl: P14E_ERRORS,
    verification: "vendor-docs",
    unconfirmed: P14E_NOTE,
  },
  {
    code: "SAML_202",
    codeKind: "vendor-code",
    idp: "ping",
    protocol: "saml",
    title: "PingOne for Enterprise: SAML_202 invalid issuer",
    description: "The issuer in the assertion does not match the IdP entityid configured in PingOne.",
    messagePatterns: [],
    causes: ["The IdP entityid configured in PingOne differs from the issuer the IdP sends."],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Make the IdP entityid configured in PingOne match the issuer in the assertion.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["saml-tracer", "ping-logs"],
    sourceUrl: P14E_ERRORS,
    verification: "vendor-docs",
    unconfirmed: P14E_NOTE,
  },
];
