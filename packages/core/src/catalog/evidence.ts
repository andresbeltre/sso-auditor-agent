import type { EvidenceInstructions } from "./types.js";

const PRIVACY =
  "HAR files and SAML traces contain cookies, session tokens, SAML assertions and personal data. " +
  "Give the file path to the tool rather than pasting the contents into chat, and never post it publicly.";

const FAILED_LOGIN_ID =
  "If the failed-login screen showed a correlation/request ID and timestamp, write them down and send them with the file; they let the log entry be matched to this attempt.";

const HAR_WHAT_TO_SEND =
  "The path to the saved .har file, plus the correlation/request ID and timestamp shown on the error screen (if any).";

export const EVIDENCE: readonly EvidenceInstructions[] = [
  {
    kind: "saml-tracer",
    title: "Capture a SAML trace with SAML-tracer",
    appliesTo: "SAML sign-in failures with any IdP, in Firefox or Chrome",
    whenToUse:
      "A SAML login fails and the error screen alone does not show what the IdP sent or what the app received (SAML request, SAML response, status, audience, signature).",
    steps: [
      "Install the SAML-tracer browser extension (Firefox add-on or Chrome extension) from the browser's official store listing.",
      "Open SAML-tracer BEFORE you start the login, so it records the whole flow.",
      "In the same browser window, reproduce the failed sign-in from the start (for example, click the app tile or the app's sign-in link).",
      "Stop at the error page. Leave the SAML-tracer window open.",
      "In SAML-tracer, find the SAML request and SAML response entries for the attempt.",
      "Use the add-on's export/save option to save the trace to a file.",
      FAILED_LOGIN_ID,
    ],
    whatToSend:
      "The path to the exported SAML-tracer file, plus the correlation/request ID and timestamp from the error screen (if any).",
    privacyWarning: PRIVACY,
    sourceUrl: "https://addons.mozilla.org/en-US/firefox/addon/saml-tracer/",
    extraSourceUrls: [
      "https://support.okta.com/help/s/article/okta-saml?language=en_US",
      "https://support.okta.com/help/s/question/0D54z000080oYmPCAU/is-there-a-way-to-see-the-saml-response-payload-in-the-logs?language=en_US",
    ],
    verification: "vendor-docs",
    unconfirmed:
      "The official listing only describes SAML-tracer ('viewing SAML and WS-Federation messages sent through the browser during single sign-on and single logout'). The add-on's UI (how entries are shown, the export/save control and its label) is not documented on the pages read, so those steps are generic; 'open it before the action' comes only from an Okta support community answer.",
  },
  {
    kind: "har-chrome",
    title: "Export a HAR file from Chrome",
    appliesTo: "Any SSO failure, using Google Chrome (also the default for other Chromium browsers)",
    whenToUse:
      "The failure happens in the browser and you need the full redirect chain, requests and responses (also the fallback when SAML-tracer cannot be installed).",
    steps: [
      "Open Chrome DevTools in the tab you will use for the login and select the Network panel.",
      "Tick the Preserve log checkbox so requests are kept across the redirects.",
      "Reproduce the failed sign-in from the start, in that same tab.",
      "Stay on the error page. In the action bar at the top of the Network panel, click Export HAR (sanitized)... and save the file.",
      "The sanitized export leaves out Cookie, Set-Cookie and Authorization headers. If the file does not contain the SAML request/response, capture a SAML-tracer trace instead.",
      FAILED_LOGIN_ID,
    ],
    whatToSend: HAR_WHAT_TO_SEND,
    privacyWarning: PRIVACY,
    sourceUrl: "https://developer.chrome.com/docs/devtools/network/reference",
    verification: "vendor-docs",
    unconfirmed:
      "The page was not read for how to open DevTools, so that step carries no shortcut. Whether the sanitized export keeps form-post bodies (SAMLResponse) was not stated in the page.",
  },
  {
    kind: "har-firefox",
    title: "Export a HAR file from Firefox",
    appliesTo: "Any SSO failure, using Mozilla Firefox",
    whenToUse:
      "The failure happens in Firefox and you need the full redirect chain, requests and responses.",
    steps: [
      "Open the Network Monitor in the tab you will use for the login: press Ctrl+Shift+E (Cmd+Opt+E on a Mac), or open Network from the Browser Tools submenu of Web Developer Tools.",
      "In the toolbar's menu of other actions, select Persist Logs so the log is not cleared on page load.",
      "Reproduce the failed sign-in from the start, in that same tab.",
      "Stay on the error page. Right-click any row in the request list and select Save All As HAR, then save the file.",
      FAILED_LOGIN_ID,
    ],
    whatToSend: HAR_WHAT_TO_SEND,
    privacyWarning: PRIVACY,
    sourceUrl: "https://firefox-source-docs.mozilla.org/devtools-user/network_monitor/index.html",
    extraSourceUrls: [
      "https://firefox-source-docs.mozilla.org/devtools-user/network_monitor/toolbar/index.html",
      "https://firefox-source-docs.mozilla.org/devtools-user/network_monitor/request_list/index.html",
    ],
    verification: "vendor-docs",
  },
  {
    kind: "har-edge",
    title: "Export a HAR file from Microsoft Edge",
    appliesTo: "Any SSO failure, using Microsoft Edge",
    whenToUse:
      "The failure happens in Edge and you need the full redirect chain, requests and responses.",
    steps: [
      "Open Microsoft Edge DevTools in the tab you will use for the login and select the Network tool.",
      "Select the Preserve log checkbox so requests are kept across the redirects.",
      "Reproduce the failed sign-in from the start, in that same tab.",
      "Stay on the error page. In the action bar at the top of the Network tool, click Export HAR (sanitized) and save the file.",
      "The sanitized export excludes Cookie, Set-Cookie and Authorization headers. If the file does not contain the SAML request/response, capture a SAML-tracer trace instead.",
      FAILED_LOGIN_ID,
    ],
    whatToSend: HAR_WHAT_TO_SEND,
    privacyWarning: PRIVACY,
    sourceUrl: "https://learn.microsoft.com/en-us/microsoft-edge/devtools/network/reference",
    verification: "vendor-docs",
    unconfirmed:
      "The page was not read for how to open DevTools, so that step carries no shortcut. Whether the sanitized export keeps form-post bodies (SAMLResponse) was not stated in the page.",
  },
  {
    kind: "har-safari",
    title: "Export a HAR file from Safari",
    appliesTo: "Any SSO failure, using Safari on macOS",
    whenToUse:
      "The failure happens in Safari and you need the full redirect chain, requests and responses.",
    steps: [
      "Show the Develop menu: choose Safari > Preferences, click Advanced, and turn on Show Develop menu in menu bar (newer macOS versions label this Settings).",
      "Open Web Inspector from the Develop menu and select the Network tab.",
      "In the Network tab settings, uncheck Clear when page navigates so the log persists across redirects.",
      "Reproduce the failed sign-in from the start, in that same tab.",
      "In the Network tab, use the export option if your Safari version has one (Apple's Network tab page does not document HAR export); if you cannot find it, capture with SAML-tracer in Firefox or Chrome instead.",
      FAILED_LOGIN_ID,
    ],
    whatToSend: HAR_WHAT_TO_SEND,
    privacyWarning: PRIVACY,
    sourceUrl: "https://support.apple.com/guide/safari-developer/network-tab-dev1f3525e58/mac",
    extraSourceUrls: ["https://support.apple.com/guide/safari-developer/develop-menu-dev39df999c1/mac"],
    verification: "vendor-docs",
    unconfirmed:
      "Apple's Network tab page confirms the 'Clear when page navigates' setting but does not document HAR export, so the export control and its label are not confirmed. The exact opening step for Web Inspector was not read.",
  },
  {
    kind: "entra-sign-in-logs",
    title: "Find the failed sign-in in Microsoft Entra sign-in logs",
    appliesTo: "Microsoft Entra ID (SAML and OIDC sign-ins)",
    whenToUse:
      "The failed login shows an AADSTS code or a correlation ID, or the Entra side of the failure needs checking.",
    steps: [
      "Sign in to the Microsoft Entra admin center (https://entra.microsoft.com) as at least a Reports Reader.",
      "Go to Entra ID > Monitoring & health > Sign-in logs.",
      "Select the Add filters button, choose Request ID or Correlation ID, and paste the ID from the error screen; select Apply. If you have no ID, filter by User, Application and the date range around the failed attempt.",
      "Select the matching row to open the Activity Details panel and review its tabs (for example Basic info).",
      "Record the Request ID, Correlation ID, Date/Time, Status and the failure reason / error code shown in Activity Details.",
      "Use the timestamp and correlation ID from the failed-login screen to confirm you picked the right row (a single attempt can produce several rows with the same Correlation ID).",
    ],
    whatToSend:
      "The Request ID, Correlation ID, timestamp, status and error code from Activity Details (copy the values as text), or the path to an exported log file if you made one.",
    privacyWarning:
      "Sign-in logs contain user names, IP addresses and device details. Give a file path or copy only the fields requested; never post log exports publicly.",
    sourceUrl: "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-customize-filter-logs",
    extraSourceUrls: ["https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/debug-saml-sso-issues"],
    verification: "vendor-docs",
    unconfirmed:
      "The page does not describe a download/export control for sign-in logs, so no export step is given.",
  },
  {
    kind: "okta-system-log",
    title: "Find the failed sign-in in the Okta System Log",
    appliesTo: "Okta (SAML and OIDC sign-ins)",
    whenToUse:
      "The failed login involves Okta and you need the Okta-side event, outcome and reason for the attempt.",
    steps: [
      "Sign in to the Okta Admin Console and open the System Log (Reports > System Log; Okta's help breadcrumb shows Monitoring and reports > System Log).",
      "Set the time range with the From, To and Time Zone fields to cover the failed attempt (use the timestamp from the failed-login screen).",
      "Type the affected user's username or email into the search box and press Enter or select the search icon.",
      "To narrow further, select Advanced Filters, enter criteria (for example an event type), and select Apply Filter.",
      "Open the failing event row and review its details (outcome, reason, and the app involved).",
      "Match the event time to the timestamp from the failed-login screen; copy the event details as text.",
    ],
    whatToSend:
      "The event type, outcome, reason, timestamp and app name from the matching System Log event (copy as text), or the path to an exported log file if you made one.",
    privacyWarning:
      "System Log events contain user names, IP addresses and device details. Give a file path or copy only the fields requested; never post log exports publicly.",
    sourceUrl: "https://help.okta.com/en-us/content/topics/reports/syslog-filters.htm",
    extraSourceUrls: ["https://help.okta.com/en-us/content/topics/reports/reports_syslog.htm"],
    verification: "vendor-docs",
    unconfirmed:
      "The System Log menu label differs between help pages (Reports > System Log vs. Monitoring and reports > System Log); the CSV download link was not present on the filters page that was read.",
  },
  {
    kind: "adfs-event-log",
    title: "Collect AD FS event logs",
    appliesTo: "Active Directory Federation Services (AD FS) servers",
    whenToUse:
      "The failure involves AD FS: the user saw an AD FS error page or an Activity ID, or the token request failed.",
    steps: [
      "On the AD FS server, open Event Viewer, expand Applications and Services Log, expand AD FS, and select Admin (the Admin log is enabled by default).",
      "Find the events for the failed attempt. Failure events include 1201 (Application Token Failure) and 1203 (Fresh Credential Validation Error); filter or search using the Activity ID from the failed-login screen.",
      "Open each related event and note the Activity ID on the Details tab; the same Activity ID is logged on every event for that request, across servers including the proxy.",
      "If the Admin log is not detailed enough, enable the Tracelog: in Event Viewer right-click Applications and Services Log, select View > Show Analytic and Debug Logs, expand AD FS Tracing, right-click Debug and select Enable Log. Reproduce the failure, then disable the log (it can affect performance).",
      "To see more events per request, check the current level with Get-AdfsProperties and raise it with Set-AdfsProperties -AuditLevel Verbose; set it back to Basic afterwards.",
      "Save the relevant events (for example from Event Viewer) and note the timestamp and Activity ID from the failed-login screen.",
    ],
    whatToSend:
      "The Activity ID, timestamps, event IDs and event text for the failing request (copy as text), or the path to an exported event log file.",
    privacyWarning:
      "AD FS events can include user names, claims and IP addresses; Tracelog and Verbose auditing log more. Give a file path rather than pasting, and never post logs publicly.",
    sourceUrl: "https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging",
    verification: "vendor-docs",
    unconfirmed:
      "The page does not state how to export events from Event Viewer, so the final save step is generic.",
  },
  {
    kind: "google-audit-log",
    title: "Find the failed sign-in in Google Workspace SAML log events",
    appliesTo: "Google Workspace as the IdP (SAML apps); OAuth log events for OAuth apps",
    whenToUse:
      "The failed login uses Google Workspace as the IdP and you need Google's recorded result and failure type.",
    steps: [
      "In the Google Admin console, go to Menu > Reporting > Audit and investigation > SAML log events (requires the Audit & Investigation administrator privilege).",
      "For Date, choose Before or After to set the date range (the last 7 days show by default).",
      "Select Add a filter, choose an attribute such as Actor or Application name, pick an operator and a value, and select Apply. Combine filters with AND or OR.",
      "Select Search. Open the matching event and note Event, Failure type, Response status, Initiated by and Application name.",
      "Entries usually appear within an hour of the attempt, so retry the search later if the event is missing.",
      "For OAuth-based apps, use Menu > Reporting > Audit and investigation > OAuth log events instead.",
    ],
    whatToSend:
      "The event time, Application name, Failure type and Response status from the matching event (copy as text), or the path to an exported file.",
    privacyWarning:
      "Log events contain user email addresses and IP addresses. Give a file path or copy only the fields requested; never post log exports publicly.",
    sourceUrl: "https://support.google.com/a/answer/7007375?hl=en",
    extraSourceUrls: ["https://support.google.com/a/answer/6124308?hl=en"],
    verification: "vendor-docs",
    unconfirmed:
      "The support.google.com pages redirect to knowledge.workspace.google.com; the steps were read from the redirected copy of the same article.",
  },
  {
    kind: "ping-logs",
    title: "Collect PingFederate and PingOne logs",
    appliesTo: "PingFederate (self-hosted) and PingOne (cloud)",
    whenToUse:
      "The failed login involves a Ping IdP and you need the Ping-side record of the attempt.",
    steps: [
      "PingFederate: find the log directory, by default <pf_install>/pingfederate/log (changed with the pf.log.dir property in <pf_install>/pingfederate/bin/run.properties).",
      "In that directory, open server.log (runtime and administrative server activity) and audit.log (security audit entries).",
      "Locate entries around the failed attempt's timestamp and copy those lines, or copy the log files for that time window.",
      "PingOne: in the admin console go to Monitoring > Audit.",
      "Enter the report parameters (Time Range, Filter Type, Selected Fields, Time Zone, and optionally a Secondary Filter Type) and click Run Report; one run covers up to 14 days.",
      "Click View in the Details column for the matching event, or click Export to download a CSV file.",
    ],
    whatToSend:
      "The relevant server.log and audit.log lines (or file paths) for PingFederate, or the PingOne audit event details or exported CSV path, plus the timestamp from the failed-login screen.",
    privacyWarning:
      "Ping logs can contain user names, IP addresses and token details. Give a file path rather than pasting, and never post logs publicly.",
    sourceUrl: "https://docs.pingidentity.com/pingfederate/latest/administrators_reference_guide/pf_log_files.html",
    extraSourceUrls: ["https://docs.pingidentity.com/pingone/monitoring/p1_running_audit_report.html"],
    verification: "vendor-docs",
  },
];
