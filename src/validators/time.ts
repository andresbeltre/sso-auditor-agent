const CLOCK_SKEW_THRESHOLD_SECONDS = 300; // 5 min — standard SAML tolerance

export interface TimeValidationResult {
  valid: boolean;
  isExpired: boolean;
  isNotYetValid: boolean;
  /** Seconds past expiry (positive = expired). 0 if not expired. */
  clockSkewSeconds: number;
  /** Seconds until expiry (negative = already expired). null if no NotOnOrAfter. */
  secondsUntilExpiry: number | null;
  validFrom: string | null;
  expiresAt: string | null;
  issues: string[];
  recommendations: string[];
}

export function validateTimeConditions(
  notBefore: string | null,
  notOnOrAfter: string | null
): TimeValidationResult {
  const now = new Date();
  const issues: string[] = [];
  const recommendations: string[] = [];

  const expiresAt = notOnOrAfter ? new Date(notOnOrAfter) : null;
  const validFrom = notBefore ? new Date(notBefore) : null;

  const isExpired = expiresAt ? now >= expiresAt : false;
  const isNotYetValid = validFrom ? now < validFrom : false;

  const secondsUntilExpiry = expiresAt
    ? Math.floor((expiresAt.getTime() - now.getTime()) / 1000)
    : null;

  const clockSkewSeconds =
    isExpired && expiresAt
      ? Math.floor((now.getTime() - expiresAt.getTime()) / 1000)
      : 0;

  if (isExpired) {
    const minutesAgo = Math.ceil(clockSkewSeconds / 60);
    issues.push(
      `Assertion expired ${minutesAgo} minute(s) ago ` +
        `(NotOnOrAfter: ${notOnOrAfter}, current server time: ${now.toISOString()})`
    );
    if (clockSkewSeconds <= CLOCK_SKEW_THRESHOLD_SECONDS) {
      recommendations.push(
        `Clock skew of ~${clockSkewSeconds}s is within the typical ±5 min tolerance window. ` +
          `Sync NTP on the IdP server, or enable clock skew tolerance on the SP.`
      );
    } else {
      recommendations.push(
        `The assertion is ${minutesAgo} minute(s) old — beyond typical clock skew tolerance. ` +
          `A stale or replayed assertion is likely. Check if the SAML response is being cached or re-submitted.`
      );
    }
  }

  if (isNotYetValid && validFrom) {
    const secondsAhead = Math.ceil((validFrom.getTime() - now.getTime()) / 1000);
    issues.push(
      `Assertion not yet valid — NotBefore is ${secondsAhead}s in the future (${notBefore}). ` +
        `The IdP clock appears to be ahead of the SP clock.`
    );
    recommendations.push(`Sync NTP on both IdP and SP servers.`);
  }

  if (!notBefore && !notOnOrAfter) {
    issues.push(`No time conditions present — assertion has no expiry window.`);
    recommendations.push(
      `Configure the IdP to include NotBefore and NotOnOrAfter on assertions (5 min window is standard).`
    );
  }

  return {
    valid: !isExpired && !isNotYetValid,
    isExpired,
    isNotYetValid,
    clockSkewSeconds,
    secondsUntilExpiry,
    validFrom: notBefore,
    expiresAt: notOnOrAfter,
    issues,
    recommendations,
  };
}
