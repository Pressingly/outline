import type { JwtPayload } from "jsonwebtoken";

/** Why a forwarded identity is not bound to its verified token. */
export type IdentityBindingRejection =
  | "missing_username"
  | "token_without_username"
  | "username_mismatch"
  | "email_mismatch"
  | "synthetic_mismatch";

/**
 * The forwarded identity headers, raw, as the edge or a minting caller sent
 * them. X-Auth-Request-User is not among them: oauth2-proxy fills it with the
 * Cognito `sub`, never the mPass id.
 */
export interface ForwardedIdentityHeaders {
  /** X-Auth-Request-Email: the email with capture on, the bare mPass id with it off. */
  email: string;
  /** X-Auth-Request-Preferred-Username: the mPass id with email capture on. */
  preferredUsername: string;
}

export interface IdentityBindingInput {
  /** Claims of the verified X-Auth-Request-Access-Token. */
  claims: JwtPayload;
  /** The forwarded identity headers. */
  headers: ForwardedIdentityHeaders;
  /** The domain synthetic `<mPass id>@<domain>` emails are built on. */
  syntheticDomain: string;
  /** Normalises a forwarded email exactly as the User lookup does. */
  normalizeEmail: (raw: string) => string;
  /** The normalised email was built by Outline from a bare header value. */
  emailSynthesised: boolean;
}

/**
 * The mPass id the forwarded headers name. Preferred-Username carries it with
 * email capture on. With capture off oauth2-proxy sends none, and the email
 * header carries the bare mPass id instead (USER_ID_CLAIM is
 * `cognito:username`).
 *
 * @param headers the forwarded identity headers.
 * @returns the mPass id, or the reason none can be trusted.
 */
export function forwardedMpassId(
  headers: ForwardedIdentityHeaders
): { mpassId: string } | { rejection: IdentityBindingRejection } {
  const mpassId =
    headers.preferredUsername.trim() || bareValueOrEmpty(headers.email);
  return mpassId ? { mpassId } : { rejection: "missing_username" };
}

/**
 * Whether a lowercased, trimmed value is shaped like an email: one "@" with a
 * local part before it, a dot in the domain with characters on both sides,
 * and no whitespace.
 *
 * @param value the lowercased, trimmed value.
 * @returns true when it is email-shaped.
 */
export function isEmailShaped(value: string): boolean {
  // indexOf rather than a regex avoids polynomial backtracking on
  // uncontrolled input.
  const atIdx = value.indexOf("@");
  const dotIdx = value.indexOf(".", atIdx + 1);
  return (
    atIdx > 0 &&
    value.indexOf("@", atIdx + 1) === -1 &&
    !/\s/.test(value) &&
    dotIdx > atIdx + 1 &&
    dotIdx < value.length - 1
  );
}

/**
 * The username a verified token names: `cognito:username` on an id token,
 * `username` on a Cognito access token.
 *
 * @param claims the verified token claims.
 * @returns the username, or "".
 */
export function tokenUsername(claims: JwtPayload): string {
  const candidates = [claims["cognito:username"], claims.username];
  const username = candidates.find(
    (value): value is string => typeof value === "string" && !!value.trim()
  );
  return username?.trim() ?? "";
}

/**
 * Why the forwarded email is not bound to the verified token, or undefined
 * when it is. The checks run in order and the first failure wins:
 *
 * 1. the forwarded mPass id equals the token's username;
 * 2. when the token carries an email-shaped `email` claim (an id token),
 *    the forwarded email equals it. A raw Cognito id token can carry the
 *    placeholder `cognito:default_val`, which is not an email and is skipped;
 * 3. a synthetic email is `<username>@<domain>`. An email is synthetic when
 *    Outline built it from a bare header value, or when it is on the
 *    synthetic domain with a local part that looks like an mPass id
 *    (non-empty, ASCII digits only). Any other address on that domain is a
 *    real one and is bound by the first two checks alone.
 *
 * A real email forwarded with an access token, which has no email claim, is
 * bound only through the username: Outline still trusts the proxy overlay to
 * have paired that email with that user. Synthetic addresses on legacy
 * domains (e.g. `<mPass id>@foss.com`) count as real addresses under this
 * limitation, since only the configured synthetic domain is checked.
 *
 * @param input the verified claims, the forwarded headers and the email rules.
 * @returns the rejection reason, or undefined.
 */
export function identityBindingRejection({
  claims,
  headers,
  syntheticDomain,
  normalizeEmail,
  emailSynthesised,
}: IdentityBindingInput): IdentityBindingRejection | undefined {
  const forwarded = forwardedMpassId(headers);
  if ("rejection" in forwarded) {
    return forwarded.rejection;
  }
  const username = tokenUsername(claims);
  if (!username) {
    return "token_without_username";
  }
  if (forwarded.mpassId !== username) {
    return "username_mismatch";
  }
  const email = normalizeEmail(headers.email);
  if (hasEmailClaim(claims) && normalizeEmail(claims.email) !== email) {
    return "email_mismatch";
  }
  const synthetic = emailSynthesised || isSyntheticFor(email, syntheticDomain);
  if (synthetic && !isSyntheticEmailOf(email, username)) {
    return "synthetic_mismatch";
  }
  return undefined;
}

function bareValueOrEmpty(value: string): string {
  const trimmed = value.trim();
  return trimmed.includes("@") ? "" : trimmed;
}

function hasEmailClaim(
  claims: JwtPayload
): claims is JwtPayload & { email: string } {
  return (
    typeof claims.email === "string" &&
    isEmailShaped(claims.email.trim().toLowerCase())
  );
}

function domainOf(email: string): string {
  return email.slice(email.lastIndexOf("@") + 1);
}

function localPartOf(email: string): string {
  return email.slice(0, email.lastIndexOf("@"));
}

function looksLikeMpassId(value: string): boolean {
  return /^[0-9]+$/.test(value);
}

function isSyntheticFor(email: string, syntheticDomain: string): boolean {
  const domain = syntheticDomain.trim().toLowerCase();
  return (
    !!domain &&
    domainOf(email) === domain &&
    looksLikeMpassId(localPartOf(email))
  );
}

function isSyntheticEmailOf(email: string, username: string): boolean {
  return localPartOf(email) === username.toLowerCase();
}
