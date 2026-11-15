import type { CatalogEntry } from "./types.js";

const L = "https://learn.microsoft.com/en-us/windows-server/identity/ad-fs";
const SSO = "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/troubleshoot-ad-fs-sso-issue";
const FAQ = `${L}/overview/ad-fs-faq`;
const CERTS = `${L}/troubleshooting/ad-fs-tshoot-certs`;
const LOOP = `${L}/troubleshooting/ad-fs-tshoot-loop`;
const AZURE = `${L}/troubleshooting/ad-fs-tshoot-azure`;
const LOGGING = `${L}/troubleshooting/ad-fs-tshoot-logging`;
const IDPINIT = `${L}/troubleshooting/ad-fs-tshoot-initiatedsignon`;
const ACS =
  "https://learn.microsoft.com/en-us/archive/technet-wiki/4039.ad-fs-2-0-troubleshooting-the-request-specified-an-assertion-consumer-service-url-that-is-not-configured-on-the-relying-party";
const RPT_CMDLET = "https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust?view=windowsserver2025-ps";
const QA_7065 = "https://learn.microsoft.com/en-us/answers/questions/885380/error-details-msis7065-there-are-no-registered-pro";
const QA_7007 = "https://learn.microsoft.com/en-us/answers/questions/2197171/msis7007-the-requested-relying-party-trust-urn-fed";

const CERT_CHAIN_CAUSES = [
  "The certificate was revoked.",
  "The certificate chain can't be verified.",
  "The certificate is expired or isn't yet valid.",
];

export const ADFS_ENTRIES: CatalogEntry[] = [
  {
    code: "MSIS7012",
    codeKind: "vendor-code",
    idp: "adfs",
    protocol: "saml",
    title: "Generic request error; with SAML, often an Assertion Consumer Service URL not configured on the relying party",
    description:
      "MSIS7012 (\"An error occurred while processing the request. Contact your administrator for details.\") is the wrapper logged with an Event 364. The cited article documents one cause: the SAML AuthnRequest names an AssertionConsumerService URL that does not match any endpoint on the relying party trust (paired Event 261).",
    messagePatterns: [
      "msis7012: an error occurred while processing the request",
      "specified an assertion consumer service url",
      "that is not configured on the relying party",
    ],
    causes: [
      "The application (relying party) sends an AuthnRequest with an AssertionConsumerService URL that does not match the value configured on the relying party trust in AD FS (Event 261 in the AD FS Admin log).",
      "MSIS7012 is a wrapper; other causes exist. The accompanying event (261 here) tells which one applies.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "sp",
        action: "Option 1: configure the application so it does not specify AssertionConsumerService in the AuthnRequest.",
        pathConfirmed: true,
      },
      {
        side: "sp",
        action:
          "Option 2: configure the application to send an AssertionConsumerService value that matches the value on the Endpoints tab of the relying party trust in AD FS.",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action:
          "If the application's URL is correct, add it as an endpoint on the relying party trust (the Endpoints tab, as named by the cited article).",
        menuPath: "Relying party trust > Endpoints tab",
        pathConfirmed: false,
        note: "The cited article is for AD FS 2.0 and says only 'the Endpoints tab of the RP Trust' and 'AD FS 2.0 Management snap-in'; the current AD FS Management console path (Relying Party Trusts > [trust] > Properties > Endpoints) is not stated there.",
      },
      {
        side: "idp",
        action: "In PowerShell the SAML endpoints of a trust are set with the -SamlEndpoint parameter of Set-AdfsRelyingPartyTrust.",
        pathConfirmed: true,
        sourceUrl: RPT_CMDLET,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["adfs-event-log", "saml-tracer"],
    sourceUrl: ACS,
    verification: "vendor-docs",
    unconfirmed:
      "Source is an archived AD FS 2.0 TechNet wiki article hosted on learn.microsoft.com; current-version console wording not verified.",
  },
  {
    code: "MSIS7042",
    codeKind: "vendor-code",
    idp: "adfs",
    protocol: "both",
    title: "Same client browser session made too many requests (loop detection)",
    description:
      "AD FS stops a sign-in loop: if a passive client visits the federation service for a token five times within 20 seconds (defaults), it throws MSIS7042.",
    messagePatterns: ["the same client browser session has made", "requests in the last", "msis7042"],
    causes: [
      "A misbehaving relying party application is not successfully consuming the token AD FS issued and keeps sending the browser back to AD FS for a new one.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "sp",
        action: "Fix the application so it accepts the token AD FS issued (the loop is typically caused by the application not consuming the token).",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action:
          "Only if the default limit is too low for a legitimate flow, adjust it in PowerShell: Set-AdfsProperties -LoopDetectionMaximumTokensIssuedInterval 5 -LoopDetectionTimeIntervalInSeconds 20 (these are the defaults; minimum values are 1 and 5). Do not disable loop detection permanently (Set-AdfsProperties -EnableLoopDetection $false is for performance testing only).",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["adfs-event-log", "saml-tracer"],
    sourceUrl: LOOP,
    verification: "vendor-docs",
  },
  {
    code: "MSIS7007",
    codeKind: "vendor-code",
    idp: "adfs",
    protocol: "both",
    title: "Requested relying party trust is unspecified or unsupported",
    description:
      "AD FS has no relying party trust matching the identifier in the request, or the user may not access it. Error text: \"The requested relying party trust '...' is unspecified or unsupported. If a relying party trust was specified, it is possible that you do not have permission to access the trust relying party.\"",
    messagePatterns: ["is unspecified or unsupported", "do not have permission to access the trust relying party", "msis7007"],
    causes: [
      "The relying party identifier in the request (WS-Fed wtrealm, SAML Issuer, or OAuth resource) does not match the Identifier of any relying party trust (typo or missing trust).",
      "The relying party trust exists but the user does not have permission to access it (per the error text).",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "On the primary AD FS server run Get-AdfsRelyingPartyTrust RPName and compare $rp.Identifier with the identifier the application sends (WS-Fed wtrealm, SAML Issuer, or OAuth resource). Correct whichever side has the mismatch.",
        pathConfirmed: true,
        sourceUrl: SSO,
      },
      {
        side: "idp",
        action:
          "If the identifiers match, check the relying party's authorization settings for the affected user (Get-AdfsRelyingPartyTrust -TargetName <trust> shows IssuanceAuthorizationRules).",
        pathConfirmed: true,
        sourceUrl: SSO,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log", "saml-tracer"],
    sourceUrl: QA_7007,
    verification: "vendor-docs",
    unconfirmed:
      "The MSIS7007 error text is quoted from a Microsoft Q&A thread (not product documentation), which has no confirmed fix; the fix steps come from the AD FS SSO troubleshooting article's relying-party identifier check.",
  },
  {
    code: "MSIS7065",
    codeKind: "vendor-code",
    idp: "adfs",
    protocol: "both",
    title: "No registered protocol handlers on the requested path",
    description:
      "Error text: \"There are no registered protocol handlers on path /adfs/ls/ to process the incoming request.\" A Microsoft moderator states that opening /adfs/ls/ directly with a plain GET and no request produces this message normally; if the page was reached through an application redirect, the cause is more likely application configuration.",
    messagePatterns: ["there are no registered protocol handlers on path", "msis7065"],
    causes: [
      "The URL was opened directly (plain GET, no sign-in request parameters), so there is nothing for AD FS to handle.",
      "An application redirected the user to AD FS with a request AD FS cannot handle (application configuration problem).",
    ],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      {
        side: "user",
        action:
          "If the URL was opened by hand, start from the application or from the IdP-initiated sign-in page (https://<federation service>/adfs/ls/idpinitiatedsignon.aspx) instead of /adfs/ls/. That page is disabled by default; an admin enables it with Set-AdfsProperties -EnableIdpInitiatedSignonPage $true.",
        pathConfirmed: true,
        sourceUrl: IDPINIT,
      },
      {
        side: "sp",
        action:
          "If an application redirect produced the error, capture the request (SAML tracer or Fiddler) and compare it with the expected WS-Fed, SAML or OAuth request format and the relying party settings (see the Event 364 entry).",
        pathConfirmed: true,
        sourceUrl: SSO,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["saml-tracer", "adfs-event-log"],
    sourceUrl: QA_7065,
    verification: "vendor-docs",
    unconfirmed:
      "Source is a Microsoft Q&A thread (moderator answer), not product documentation; no vendor doc page defining MSIS7065 was found.",
  },
  {
    code: "MSIS5015",
    codeKind: "vendor-code",
    idp: "adfs",
    protocol: "both",
    title: "Authentication of the presented token failed: token binding claim must match the channel binding",
    description:
      "Logged with Event 364: \"MSIS5015: Authentication of the presented token failed. Token Binding claim in token must match the binding provided by the channel.\" The FAQ says AD FS 2016 enables token binding automatically and that this causes known problems with proxy and federation scenarios.",
    messagePatterns: [
      "authentication of the presented token failed",
      "token binding claim in token must match the binding provided by the channel",
      "msis5015",
    ],
    causes: ["Token binding is enabled by default in AD FS 2016 and breaks some proxy and federation scenarios."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Remove token binding support by running: Set-AdfsProperties -IgnoreTokenBinding $true",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: FAQ,
    verification: "vendor-docs",
  },
  {
    code: "MSIS9224",
    codeKind: "vendor-code",
    idp: "adfs",
    protocol: "oidc",
    title: "OAuth redirect_uri rejected (exact match required after the October 2026 update)",
    description:
      "The FAQ states the October 2026 update makes AD FS require an exact URI match for the OAuth redirect_uri parameter (previously prefix matching); sub-paths, case variations and wildcard-derived URIs are now rejected, logged as Event ID 364 / MSIS9224. The event message includes the rejected redirect_uri and the client ID.",
    messagePatterns: ["msis9224"],
    causes: [
      "The client registration's redirect URI does not exactly match the redirect_uri the application sends (scheme and host are case-insensitive; path is case-sensitive; trailing slashes are significant).",
    ],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "In the AD FS Admin log find Event ID 364 and read the rejected redirect_uri and the client ID. Update that client registration so its redirect URI exactly matches what the application sends, using Set-AdfsClient or Set-AdfsNativeClientApplication (the FAQ says no server patch or configuration change is needed).",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action:
          "To view the configured value run Get-AdfsClient ClientName (or Get-AdfsNativeClientApplication / Get-AdfsServerApplication for Application Group clients) and compare $client.RedirectUri.",
        pathConfirmed: true,
        sourceUrl: SSO,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: FAQ,
    verification: "vendor-docs",
    unconfirmed: "Based on a single FAQ entry about a recent update; the exact text of the MSIS9224 message is not quoted in the docs.",
  },
  {
    code: "Event 364",
    aliases: ["Event ID 364"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 364: error during federation passive request (generic; read the exception)",
    description:
      "Event 364 (\"Encountered error during federation passive request.\") in the AD FS Admin log is a wrapper; the MSIS code in the exception details identifies the real cause (for example MSIS7012, MSIS5015, MSIS9224).",
    messagePatterns: ["encountered error during federation passive request"],
    causes: [
      "Depends on the exception: relying party or client mismatch (identifier, client ID, redirect URI), token binding, ACS URL mismatch, and others.",
    ],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      {
        side: "idp",
        action:
          "Open the Admin log, open the Event 364 entry and read the MSIS code and message in the exception details; then use that code's entry.",
        menuPath: "Event Viewer > Applications and Services Log > AD FS > Admin",
        pathConfirmed: true,
        sourceUrl: LOGGING,
      },
      {
        side: "idp",
        action:
          "Check the settings the application owner provided against AD FS: relying party ID vs $rp.Identifier; WS-Fed wreply vs $rp.WSFedEndpoint (prefix or wildcard match) or SAML endpoints vs $rp.SamlEndpoints; client ID vs $client.ClientId; OAuth redirect_uri vs $client.RedirectUri (exact match).",
        pathConfirmed: true,
        sourceUrl: SSO,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["adfs-event-log", "saml-tracer"],
    sourceUrl: FAQ,
    verification: "vendor-docs",
    unconfirmed:
      "The generic event text comes from the archived ACS article; the FAQ documents only the MSIS5015 and MSIS9224 causes for Event 364.",
  },
  {
    code: "Event 441",
    aliases: ["Event ID 441"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 441: a token with a bad token binding key was found",
    description:
      "Event 441 (\"A token with a bad token binding key was found.\"). Token binding, enabled automatically in AD FS 2016, causes known proxy and federation problems that raise this event.",
    messagePatterns: ["a token with a bad token binding key was found"],
    causes: ["Token binding is enabled by default in AD FS 2016 and breaks some proxy and federation scenarios."],
    fixSide: "idp",
    severity: "MEDIUM",
    fixSteps: [
      {
        side: "idp",
        action: "Remove token binding support by running: Set-AdfsProperties -IgnoreTokenBinding $true",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: FAQ,
    verification: "vendor-docs",
  },
  {
    code: "Event 249",
    aliases: ["Event ID 249"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 249: certificate couldn't be found in the certificate store",
    description:
      "A certificate couldn't be found in the certificate store. In certificate rollover scenarios this can cause failures when the Federation Service signs or decrypts with it.",
    messagePatterns: ["a certificate couldn't be found in the certificate store"],
    causes: [
      "The certificate isn't present in the local certificate store.",
      "The AD FS service account doesn't have permission to the certificate's private key.",
    ],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Ensure the certificate is installed in the LocalMachine\\My store on the AD FS server.",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action: "Ensure the AD FS service account has read access to the certificate's private key.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: CERTS,
    verification: "vendor-docs",
  },
  {
    code: "Event 315",
    aliases: ["Event ID 315"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 315: certificate chain error for the claims provider trust signing certificate",
    description:
      "An error occurred while building the certificate chain for the claims provider trust signing certificate (relying party equivalent: Event 316).",
    messagePatterns: ["build the certificate chain for the claims provider trust signing certificate"],
    causes: CERT_CHAIN_CAUSES,
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Ensure the certificate is valid and wasn't revoked, and that the CRL is accessible.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: CERTS,
    verification: "vendor-docs",
  },
  {
    code: "Event 316",
    aliases: ["Event ID 316"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 316: certificate chain error for the relying party trust signing certificate",
    description: "An error occurred while building the certificate chain for the relying party trust signing certificate.",
    messagePatterns: ["build the certificate chain for the relying party trust signing certificate"],
    causes: CERT_CHAIN_CAUSES,
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Ensure the certificate is valid and wasn't revoked, and that the CRL is accessible.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: CERTS,
    verification: "vendor-docs",
  },
  {
    code: "Event 387",
    aliases: ["Event ID 387"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 387: configured certificates not accessible to the AD FS service account",
    description:
      "AD FS detected that one or more certificates specified in the Federation Service weren't accessible to the service account used by the AD FS Windows service.",
    messagePatterns: ["weren't accessible to the service account"],
    causes: ["The AD FS service account lacks read permission on the private key of one or more configured certificates."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action: "Ensure the AD FS service account has read permission to the private key of all configured certificates.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: CERTS,
    verification: "vendor-docs",
  },
  {
    code: "Event 385",
    aliases: ["Event ID 385"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 385: certificates in the AD FS configuration need a manual update",
    description:
      "AD FS detected that one or more certificates in its configuration database need to be updated manually (Event 389 is the partner-trust equivalent).",
    messagePatterns: ["certificates in the ad fs configuration database needs to be updated manually"],
    causes: ["A configured certificate is expired or nearing its expiration date."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "Replace the expired or soon-to-expire certificate. If you use self-signed certificates with automatic certificate rollover enabled, the error self-resolves and can be ignored.",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action:
          "Check Get-AdfsCertificate -CertificateType token-signing (note the certificate with IsPrimary = TRUE) and Get-AdfsProperties | FL AutoCertificateRollover. After a token-signing or token-decrypting certificate changes, confirm federation partners use the new certificate (compare thumbprints).",
        pathConfirmed: true,
        sourceUrl: SSO,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: CERTS,
    verification: "vendor-docs",
  },
  {
    code: "Event 389",
    aliases: ["Event ID 389"],
    codeKind: "event-id",
    idp: "adfs",
    protocol: "both",
    title: "Event 389: partner trust certificate expired or about to expire",
    description:
      "AD FS detected that one or more of your trusts require their certificates to be updated manually because they're expired or will expire soon. Applies to claims provider trusts and relying party trusts.",
    messagePatterns: ["one or more of your trusts require their certificates to be updated manually"],
    causes: ["A configured partner's certificate is expired or about to expire."],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      {
        side: "idp",
        action:
          "If the trust was created manually, update the certificate configuration manually. If it was created from federation metadata, the certificate updates automatically as soon as the partner updates it.",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["adfs-event-log"],
    sourceUrl: CERTS,
    verification: "vendor-docs",
  },
  {
    code: "adfs:msg:unknown-auth-method",
    codeKind: "message-only",
    idp: "adfs",
    protocol: "both",
    title: "\"Unknown Auth method\": requested authentication method not supported by AD FS",
    description:
      "Seen when Microsoft Entra ID redirects to AD FS with a parameter that enforces an authentication method (WS-Fed wauth, or SAML AuthnContextClassRef) that is incorrect or not supported in AD FS. The error appears before authentication.",
    messagePatterns: ["unknown auth method"],
    causes: [
      "The enforced authentication method (wauth URI or SAML AuthnContextClassRef) is sent with an incorrect value.",
      "The requested authentication method isn't supported or enabled in AD FS.",
    ],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      {
        side: "idp",
        action: "AD FS 2016: make sure the required authentication method is enabled (Primary tab > Primary Authentication > Edit).",
        menuPath: "AD FS Management > Service > Authentication Methods",
        pathConfirmed: true,
      },
      {
        side: "idp",
        action:
          "AD FS 2012 R2: make sure the checkbox for the required authentication method is selected under Extranet and Intranet in the global primary authentication settings.",
        menuPath: "AD FS Management > Authentication Policies > Edit Global Primary Authentication",
        pathConfirmed: true,
      },
      {
        side: "sp",
        action:
          "Make sure the wauth or SAML AuthnContextClassRef value sent is one of the supported values listed in the cited article (for example urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport).",
        pathConfirmed: true,
      },
    ],
    solvableFromScreenshot: true,
    evidenceIfUnsolved: ["saml-tracer", "adfs-event-log"],
    sourceUrl: AZURE,
    verification: "vendor-docs",
  },
];
