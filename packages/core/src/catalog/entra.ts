import type { CatalogEntry, EvidenceKind, FixStep } from "./types.js";

const REF = "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes";
const TS = "https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/";
const LOGS: EvidenceKind[] = ["entra-sign-in-logs", "saml-tracer"];
const LOGS_ONLY: EvidenceKind[] = ["entra-sign-in-logs"];

type PathExtra =
  | { sourceUrl?: string; menuPath?: never; pathConfirmed?: never; note?: never }
  | { menuPath: string; pathConfirmed: boolean; note?: string; sourceUrl?: string };

type Spec = Omit<CatalogEntry, "idp" | "codeKind" | "verification" | "evidenceIfUnsolved"> & {
  evidenceIfUnsolved?: EvidenceKind[];
};

function entry(s: Spec): CatalogEntry {
  return {
    ...s,
    idp: "entra",
    codeKind: "vendor-code",
    verification: "vendor-docs",
    evidenceIfUnsolved: s.evidenceIfUnsolved ?? [],
  };
}

const step = (side: FixStep["side"], action: string, extra: PathExtra = {}): FixStep => ({
  side,
  action,
  pathConfirmed: true,
  ...extra,
});

export const ENTRA_ENTRIES: CatalogEntry[] = [
  entry({
    code: "AADSTS50105",
    protocol: "both",
    title: "User is not assigned to a role for the application",
    description:
      "The enterprise application has Assignment required? set to Yes and the signing-in user has no assignment (direct, or through a group they are a direct member of).",
    messagePatterns: ["is not assigned to a role for the application"],
    causes: [
      "Assignment required? is Yes on the enterprise application and the user has no app role assignment.",
      "The user is only a nested member of the assigned group (the article advises not relying on nested group membership).",
    ],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "Open the enterprise application and review whether Assignment required? is Yes (Properties).", {
        menuPath: "Microsoft Entra ID > Enterprise apps > All applications > (the app) > Properties",
        pathConfirmed: true,
      }),
      step("idp", "To keep assignment required, assign the user (or a group they are a direct member of); pick an app role, or Default Access if the app exposes no named role.", {
        menuPath: "Microsoft Entra ID > Enterprise apps > All applications > (the app) > Users and groups > Add user/group",
        pathConfirmed: true,
      }),
      step("idp", "Alternative, only if policy allows every otherwise-authorized tenant user: set Assignment required? to No and Save.", {
        menuPath: "Microsoft Entra ID > Enterprise apps > All applications > (the app) > Properties",
        pathConfirmed: true,
      }),
    ],
    solvableFromScreenshot: true,
    sourceUrl: TS + "error-code-aadsts50105-user-not-assigned-role",
    unconfirmed: "The article says the assignment requirement does not apply to Global Administrators, so verify with the affected user, not an admin.",
  }),
  entry({
    code: "AADSTS700016",
    protocol: "both",
    title: "Application not found in the directory/tenant",
    description:
      "UnauthorizedClient_DoesNotMatchRequest: the application identifier sent in the request was not found in the tenant being signed in to.",
    messagePatterns: ["wasn't found in the directory/tenant"],
    causes: [
      "The application has not been installed by an administrator of the tenant or consented to by any user in the tenant.",
      "The application identifier value is misconfigured.",
      "The authentication request was sent to the wrong tenant.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      step("sp", "Check that the application (client) ID or identifier the app sends is the one registered, and that the request targets the intended tenant."),
      step("idp", "If the app should be present, have an administrator of the target tenant install it or consent to it."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS,
    sourceUrl: REF,
    unconfirmed: "The reference page gives no admin-console path for this code, so none is stated in the fix steps.",
  }),
  entry({
    code: "AADSTS50011",
    protocol: "both",
    title: "Reply URL does not match the reply URLs configured for the application",
    description:
      "InvalidReplyTo: for SAML, the AssertionConsumerServiceURL in the SAML request does not match the Reply URL value or pattern configured in Entra ID.",
    messagePatterns: ["reply url does not match the reply urls configured", "reply address is missing, misconfigured"],
    causes: [
      "The AssertionConsumerServiceURL in the SAML request (the URL shown in the error) differs from the configured Reply URL.",
      "The reply address is missing from the Entra application.",
    ],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "Update the Reply URL in Entra ID so it matches the AssertionConsumerServiceURL sent by the app (the reply URL is also called Redirect URI; take the value from the application vendor).", {
        menuPath: "Entra ID > Enterprise apps > (the app) > Single sign-on > Basic SAML Configuration",
        pathConfirmed: false,
        note: "The 50011 article says to update the 'Reply URL textbox' without naming the page. Basic SAML Configuration is named on the AADSTS70001 article, not confirmed for Reply URL.",
      }),
    ],
    solvableFromScreenshot: true,
    sourceUrl: TS + "error-code-aadsts50011-reply-url-mismatch",
    unconfirmed: "The article covers SAML SSO only. For OIDC, the redirect URI location in the app registration is not confirmed from the cited page.",
  }),
  entry({
    code: "AADSTS75011",
    protocol: "saml",
    title: "Authentication method does not match requested AuthnContextClassRef",
    description:
      "The SAML request contains RequestedAuthnContext, but the user had already authenticated by a different method (for example Windows integrated auth, or MFA passed through from a federated IdP).",
    messagePatterns: ["doesn't match requested authentication method", "does not match requested authentication method"],
    causes: [
      "The app requests a specific AuthnContext and the earlier authentication used a different method; Entra does not perform a fresh authentication.",
    ],
    fixSide: "sp",
    severity: "MEDIUM",
    fixSteps: [
      step("sp", "Ask the application to remove RequestedAuthnContext (it is an optional value) if possible."),
      step("sp", "Or have the app send forceAuthn=\"true\" in the SAML request so a fresh authentication is performed and the AuthnContext is honoured."),
    ],
    solvableFromScreenshot: true,
    sourceUrl: TS + "error-code-aadsts75011-auth-method-mismatch",
  }),
  entry({
    code: "AADSTS50020",
    protocol: "both",
    title: "User account from identity provider does not exist in tenant",
    description:
      "The signed-in account is not a member or guest of the tenant that owns the application. The troubleshooting article lists eight possible causes.",
    messagePatterns: ["does not exist in tenant", "cannot access the application"],
    causes: [
      "A personal Microsoft account was used to sign in to the Microsoft Entra admin center (it connects to the Microsoft Services tenant, which has no linked directory; expected behaviour).",
      "Guest user was not invited to the tenant.",
      "Signed in to the wrong tenant or with the wrong account (existing session).",
      "App registration is single-tenant, or the app uses the wrong endpoint (tenant-specific vs organizations/common/consumers).",
      "The app requires user assignment and the user is not assigned.",
      "ROPC flow used for personal accounts.",
      "A deleted guest name was re-created by the home tenant administrator.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      step("user", "Sign out, then sign in again in a private browser session or different browser with the intended account."),
      step("idp", "If the person should have access, invite them as a guest (B2B); if the app requires assignment, check Assignment required in the enterprise application's Properties and assign the user.", {
        menuPath: "Enterprise applications > (the app) > Properties",
        note: "The article gives this path in Azure portal wording ('search for and select Enterprise applications'); the newer Entra admin center wording is not stated there.",
        pathConfirmed: false,
      }),
      step("sp", "For a multitenant app, make the sign-in authority match the app's supported account type (organizations, common or consumers) instead of a single tenant."),
      step("idp", "If a deleted guest name was re-created in the home tenant, reset the redemption status of the guest user account in the resource tenant instead of deleting and re-creating it."),
      step("user", "If you meant to administer a directory with a personal Microsoft account, create an Azure account, which generates a new tenant (the article's solution for that cause)."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: TS + "error-code-aadsts50020-user-account-identity-provider-does-not-exist",
    unconfirmed: "Eight causes; the code alone does not pick one. The user, identity provider and tenant values in the error message decide which applies.",
  }),
  entry({
    code: "AADSTS53003",
    protocol: "both",
    title: "Blocked by Conditional Access",
    description:
      "BlockedByConditionalAccess: access has been blocked by Conditional Access policies; the access policy does not allow token issuance.",
    messagePatterns: ["blocked by conditional access", "access policy does not allow token issuance"],
    causes: ["A Conditional Access policy that applied to the sign-in denied token issuance."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "Identify the Conditional Access policy that applied to the request and, if the block is unexpected, review it or contact the administrator who owns it (the page points to the Entra 'troubleshoot sign-in with Conditional Access' article)."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: REF,
    unconfirmed: "The reference page names no console path for finding the policy; none is given in the fix step.",
  }),
  entry({
    code: "AADSTS50076",
    protocol: "both",
    title: "Multifactor authentication required",
    description:
      "UserStrongAuthClientAuthNRequired: due to an admin configuration change such as a Conditional Access policy, per-user enforcement, or a new location, the user must use MFA.",
    messagePatterns: ["must use multi-factor authentication", "must use multifactor authentication"],
    causes: [
      "A Conditional Access policy or per-user enforcement requires MFA.",
      "The user signed in from a new location.",
    ],
    fixSide: "user",
    severity: "MEDIUM",
    fixSteps: [
      step("user", "Complete the MFA prompt. The application must retry with a new authorize request for the resource."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS50126",
    protocol: "both",
    title: "Invalid username or password",
    description:
      "InvalidUserNameOrPassword: error validating credentials. Microsoft notes some of these appear in logs from users making mistakes.",
    messagePatterns: ["invalid username or password"],
    causes: ["The user did not enter the right credentials."],
    fixSide: "user",
    severity: "LOW",
    fixSteps: [step("user", "Re-enter the correct username and password; if forgotten, reset the password.")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
    unconfirmed: "Federated (for example ADFS) sign-in cases that may also surface this code are not covered on the cited page.",
  }),
  entry({
    code: "AADSTS65001",
    protocol: "oidc",
    title: "User or administrator has not consented to the application",
    description:
      "DelegationDoesNotExist: the user or administrator hasn't consented to use the application. An interactive authorization request is needed.",
    messagePatterns: ["hasn't consented to use the application", "has not consented to use the application"],
    causes: ["No user or admin consent exists for the requested permissions."],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      step("sp", "Send an interactive authorization request for this user and resource so a consent prompt is shown."),
      step("idp", "If users cannot consent themselves, an administrator grants consent for the application."),
    ],
    solvableFromScreenshot: true,
    sourceUrl: REF,
    unconfirmed: "The reference page gives no admin-console path for granting consent for this code; none is given.",
  }),
  entry({
    code: "AADSTS7000215",
    protocol: "oidc",
    title: "Invalid client secret provided",
    description:
      "Developer error: the app is attempting to sign in without the necessary or correct authentication parameters.",
    messagePatterns: ["invalid client secret"],
    causes: ["The client secret sent by the app is wrong or missing."],
    fixSide: "sp",
    severity: "HIGH",
    fixSteps: [step("sp", "Update the application to send the correct client secret value for the app registration.")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
    unconfirmed: "The page does not say why the secret is wrong (wrong value, expired, ID instead of value); see AADSTS7000222 for an expired secret.",
  }),
  entry({
    code: "AADSTS50034",
    protocol: "both",
    title: "User account not found in the directory",
    description:
      "UserAccountNotFound: the account must be added to the directory. The user mistyped their username, isn't in the tenant, or the app chose the wrong tenant.",
    messagePatterns: ["account must be added to the directory"],
    causes: [
      "The user mistyped their username.",
      "The user is not in the tenant.",
      "The application chose the wrong tenant to sign in to.",
    ],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      step("user", "Check the username for typos."),
      step("idp", "If the user should be able to sign in, add them to the tenant as a guest (B2B)."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS50057",
    protocol: "both",
    title: "User account is disabled",
    description:
      "UserDisabled: the user object in Active Directory backing this account has been disabled. An admin can re-enable it.",
    messagePatterns: ["user account is disabled"],
    causes: ["The account is disabled."],
    fixSide: "idp",
    severity: "MEDIUM",
    fixSteps: [step("idp", "Re-enable the account (the page cites the Enable-ADAccount PowerShell command for the AD-backed object).")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
    unconfirmed: "The page gives no Entra admin center path for re-enabling a cloud-only user.",
  }),
  entry({
    code: "AADSTS90072",
    protocol: "both",
    title: "External account does not exist in tenant (pass-through MFA error)",
    description:
      "PassThroughUserMfaError: the external account the user signs in with doesn't exist in the tenant they signed into, so they cannot satisfy its MFA. It can also occur when synced users have an ImmutableID (sourceAnchor) mismatch between Active Directory and Entra ID.",
    messagePatterns: ["does not exist on the tenant", "doesn't exist on the tenant"],
    causes: [
      "The external account does not exist in the tenant they signed into.",
      "Synced users have an ImmutableID (sourceAnchor) mismatch between Active Directory and Entra ID.",
    ],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [
      step("idp", "Add the account to the tenant as an external user first."),
      step("user", "Sign out and sign in with a different Microsoft Entra user account."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS750054",
    protocol: "saml",
    title: "SAMLRequest or SAMLResponse not present in the query string",
    description:
      "SAMLRequest or SAMLResponse must be present as query string parameters in the HTTP request for SAML Redirect binding.",
    messagePatterns: ["samlrequest or samlresponse must be present"],
    causes: [
      "The application is not using HTTP Redirect binding when sending the SAML request.",
      "SSO is not enabled on the app side, or the app supports only IdP-initiated SSO and the configured sign-on URL bounces back.",
      "The sign-on URL is configured incorrectly.",
    ],
    fixSide: "sp",
    severity: "MEDIUM",
    fixSteps: [
      step("sp", "Make the application send the SAML request in the query string using HTTP Redirect binding."),
      step("sp", "Ensure single sign-on is enabled in the application and that it supports SP-initiated SSO; verify the sign-on URL."),
      step("idp", "Use Test this application to get resolution guidance for the error.", {
        menuPath: "Enterprise Applications > (the app) > Single sign-on > Test this application",
        pathConfirmed: true,
      }),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS,
    sourceUrl: TS + "error-code-aadsts750054-saml-request-not-present",
  }),
  entry({
    code: "AADSTS50107",
    protocol: "both",
    title: "Requested federation realm object does not exist",
    description:
      "The login request was malformed and couldn't be matched with an existing authentication endpoint or instance (application error).",
    messagePatterns: ["requested federation realm object"],
    causes: ["The login request was malformed and could not be matched to an existing authentication endpoint or instance."],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [step("sp", "Inspect the login request the application sends and check the endpoint or realm it targets.")],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS,
    sourceUrl: REF,
    unconfirmed: "The reference page gives only the description; no fix or menu path is stated. The fix step is diagnostic only.",
  }),
  entry({
    code: "AADSTS50008",
    protocol: "saml",
    title: "SAML assertion missing or misconfigured in the token",
    description: "InvalidSamlToken: SAML assertion is missing or misconfigured in the token. Contact your federation provider.",
    messagePatterns: ["saml assertion is missing or misconfigured"],
    causes: ["The SAML assertion in the token is missing or misconfigured."],
    fixSide: "idp-or-sp",
    severity: "MEDIUM",
    fixSteps: [step("idp", "Contact the federation provider that issued the assertion and have it check the assertion contents.")],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS,
    sourceUrl: REF,
    unconfirmed: "The reference page gives no detail on what is misconfigured.",
  }),
  entry({
    code: "AADSTS90094",
    protocol: "oidc",
    title: "Administrator consent required",
    description: "AdminConsentRequired: administrator consent is required.",
    messagePatterns: ["administrator consent is required", "admin consent is required"],
    causes: ["The requested permissions need an administrator to consent."],
    fixSide: "idp",
    severity: "MEDIUM",
    fixSteps: [step("idp", "Have an administrator of the tenant grant consent for the application.")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
    unconfirmed: "The reference page gives no console path for granting admin consent; none is given.",
  }),
  entry({
    code: "AADSTS50053",
    protocol: "both",
    title: "Account locked or sign-in from a malicious IP address",
    description:
      "Either IdsLocked (too many incorrect sign-in attempts) or the sign-in was blocked because it came from an IP address with malicious activity.",
    messagePatterns: ["account is locked because the user tried to sign in too many times"],
    causes: [
      "The account is locked after repeated sign-in attempts with an incorrect user ID or password.",
      "The sign-in came from an IP address with malicious activity.",
    ],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "Determine which reason applies: as at least a Cloud Application Administrator, find the failed sign-in with Sign-in error code 50053 and read Failure reason.", {
        menuPath: "Monitoring & health > Sign-in logs",
        pathConfirmed: true,
      }),
      step("idp", "If the account is locked, remediate risk and unblock the user (the page points to the Entra 'Remediate risks and unblock users' article)."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS50055",
    protocol: "both",
    title: "Password is expired",
    description:
      "InvalidPasswordExpiredPassword: the password is expired and the login or session was ended. The user is offered a reset or can ask an admin to reset it.",
    messagePatterns: ["password is expired"],
    causes: ["The user's password has expired."],
    fixSide: "user",
    severity: "LOW",
    fixSteps: [step("user", "Reset the password when offered, or ask an admin to reset it.")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS70001",
    protocol: "saml",
    title: "Application identifier not found in the directory (SAML Issuer mismatch)",
    description:
      "For SAML SSO, the Issuer sent in the SAML request does not match the Identifier configured for the application in Entra ID. The reference page lists the code more generally as UnauthorizedClient (application is disabled).",
    messagePatterns: [],
    causes: [
      "The Issuer attribute in the SAML request differs from the configured Identifier (a trailing slash must match too).",
      "Per the reference page, the application is disabled.",
    ],
    fixSide: "idp-or-sp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "Make the Identifier in the Basic SAML configuration section match the Issuer shown in the error, including any trailing slash."),
      step("idp", "Use Test this application, paste the error under Resolving Errors, and Get resolution guidance to see the Issuer versus Identifier difference.", {
        menuPath: "Enterprise Applications > (the app) > Single sign-on > Test this application",
        pathConfirmed: true,
      }),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS,
    sourceUrl: TS + "error-code-aadsts70001-app-not-found-in-directory",
    unconfirmed: "The reference page describes 70001 as 'application is disabled'; the troubleshooting article treats it as an Issuer/Identifier mismatch. Verify which applies. No messagePatterns on purpose: the article's title wording ('was not found in the directory') also appears for other codes such as AADSTS700016, so code-less text must not rank this entry.",
  }),
  entry({
    code: "AADSTS50003",
    protocol: "saml",
    title: "No signing key or certificate configured",
    description: "MissingSigningKey: sign-in failed because of a missing signing key or certificate.",
    messagePatterns: ["no signing key configured", "missing signing key"],
    causes: ["The application object is corrupted and Entra ID does not recognise the certificate configured for the application."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "On the SAML-based SSO configuration screen, select Create new certificate under SAML signing Certificate, set the expiration date and Save."),
      step("idp", "Check Make new certificate active, Save, and accept to activate the rollover certificate."),
      step("idp", "Under SAML Signing Certificate, remove the Unused certificate."),
    ],
    solvableFromScreenshot: true,
    sourceUrl: TS + "error-code-aadsts50003-cert-or-key-not-configured",
  }),
  entry({
    code: "AADSTS75005",
    protocol: "saml",
    title: "Request is not a valid SAML 2.0 protocol message",
    description: "Saml2MessageInvalid: Entra ID doesn't support the SAML request sent by the app for SSO.",
    messagePatterns: ["isn't a valid saml2 protocol message", "not a valid saml2 protocol message"],
    causes: ["Required fields are missing in the SAML request.", "The SAML request encoding method is unsupported."],
    fixSide: "sp",
    severity: "MEDIUM",
    fixSteps: [
      step("sp", "Capture the SAML request and send it with the Entra SAML protocol requirements to the application vendor, who should validate it against the Entra SAML implementation."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: ["saml-tracer"],
    sourceUrl: TS + "error-code-aadsts75005-not-a-valid-saml-request",
  }),
  entry({
    code: "AADSTS50173",
    protocol: "oidc",
    title: "Provided grant has expired because it was revoked",
    description:
      "The refresh token used was revoked: the user changed or reset their password, the token expired, or an administrator revoked it.",
    messagePatterns: ["the provided grant has expired due to it being revoked"],
    causes: ["Password change or reset.", "Refresh token expired.", "Administrator revoked the refresh token."],
    fixSide: "user",
    severity: "LOW",
    fixSteps: [
      step("user", "Sign out and sign back in to the application, or use its re-authenticate option, to obtain a fresh token."),
      step("sp", "Application developers should handle the error and make the user reauthenticate (MSAL error handling guidance)."),
    ],
    solvableFromScreenshot: true,
    sourceUrl: TS + "error-code-aadsts50173-grant-expired-revoked",
  }),
  entry({
    code: "AADSTS50079",
    protocol: "both",
    title: "User must register for multifactor authentication",
    description:
      "UserStrongAuthEnrollmentRequired: due to a configuration change (for example Conditional Access), the user must use MFA. A managed user must register security info; a federated user needs the multifactor claim from the federated IdP.",
    messagePatterns: ["strongauthenrollmentrequired"],
    causes: [
      "A managed user has not registered security info for MFA.",
      "A federated user's IdP did not send the multifactor claim.",
    ],
    fixSide: "user",
    severity: "MEDIUM",
    fixSteps: [
      step("user", "A managed user registers security info to complete MFA."),
      step("idp", "For a federated user, configure the federated identity provider so it supplies the multifactor claim."),
    ],
    solvableFromScreenshot: false,
    evidenceIfUnsolved: LOGS_ONLY,
    sourceUrl: REF,
    unconfirmed: "The reference page gives no console path for the federated MFA claim setting.",
  }),
  entry({
    code: "AADSTS53000",
    protocol: "both",
    title: "Device not compliant",
    description:
      "DeviceNotCompliant: a Conditional Access policy requires a compliant device and the device isn't compliant.",
    messagePatterns: ["device isn't compliant", "device is not compliant"],
    causes: ["The device is not compliant (not enrolled with an approved MDM provider such as Intune)."],
    fixSide: "user",
    severity: "MEDIUM",
    fixSteps: [step("user", "Enroll the device with an approved MDM provider like Intune.")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS700054",
    protocol: "oidc",
    title: "response_type 'id_token' not enabled for the application",
    description:
      "The application requested an ID token from the authorization endpoint but ID token implicit grant is not enabled.",
    messagePatterns: ["response_type 'id_token' isn't enabled", "response_type 'id_token' is not enabled"],
    causes: ["ID tokens under Implicit grant and hybrid flows is not selected for the app registration."],
    fixSide: "idp",
    severity: "MEDIUM",
    fixSteps: [
      step("idp", "As at least a Cloud Application Administrator, select the application, open Authentication, and under Implicit grant and hybrid flows make sure ID tokens is selected.", {
        menuPath: "Entra ID > App registrations > (the app) > Authentication",
        pathConfirmed: true,
      }),
    ],
    solvableFromScreenshot: true,
    sourceUrl: REF,
  }),
  entry({
    code: "AADSTS7000222",
    protocol: "oidc",
    title: "Client secret keys are expired",
    description: "InvalidClientSecretExpiredKeysProvided: the provided client secret keys are expired.",
    messagePatterns: ["provided client secret keys are expired"],
    causes: ["The client secret in use has expired."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [step("idp", "Create new keys for the app (or consider certificate credentials), then update the application with the new secret.")],
    solvableFromScreenshot: true,
    sourceUrl: REF,
    unconfirmed: "The reference page gives no console path for creating a new secret.",
  }),
  entry({
    code: "AADSTS501241",
    protocol: "saml",
    title: "Mandatory input missing from claims transformation (NameID source)",
    description:
      "Entra ID failed to get the source attribute for the NameID claim while building the SAML response; NameID is mandatory in a SAML response.",
    messagePatterns: ["mandatory input", "missing from transformation id"],
    causes: ["The NameID (Unique User Identifier) claim has no source attribute available for this user."],
    fixSide: "idp",
    severity: "HIGH",
    fixSteps: [
      step("idp", "Add claim rules: as at least a Cloud Application Administrator, select the application, open Single Sign-On, and in User Attributes & Claims set the Unique User Identifier (Name ID).", {
        menuPath: "Entra ID > Enterprise apps > (the app) > Single Sign-On > User Attributes & Claims",
        pathConfirmed: true,
      }),
    ],
    solvableFromScreenshot: true,
    sourceUrl: REF,
  }),
];
