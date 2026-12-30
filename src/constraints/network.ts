import type { NetworkPolicy } from "../schema.js";

// Disallow whitespace, ASCII control characters, and '@' (userinfo confusion).
const INVALID_DOMAIN_CHARS = /[\s\x00-\x1f\x7f@]/;

/**
 * Check if a domain matches a pattern.
 * Supports exact match and wildcard prefix (*.example.com).
 */
function matchesDomain(pattern: string, domain: string): boolean {
  if (pattern === domain) return true;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1); // e.g., ".googleapis.com"
    return domain.endsWith(suffix) && domain.length > suffix.length;
  }
  return false;
}

/**
 * Strip port from a domain string (e.g. "api.github.com:443" -> "api.github.com").
 */
function stripPort(domain: string): string {
  const colonIndex = domain.lastIndexOf(":");
  if (colonIndex === -1) return domain;
  const afterColon = domain.slice(colonIndex + 1);
  if (/^\d+$/.test(afterColon)) {
    return domain.slice(0, colonIndex);
  }
  return domain;
}

/**
 * Check whether a raw domain string contains disallowed characters or trailing dots.
 */
function hasInvalidDomainFormat(raw: string): boolean {
  if (!raw || INVALID_DOMAIN_CHARS.test(raw)) return true;
  const stripped = stripPort(raw);
  if (!stripped || stripped.endsWith(".")) return true;
  return false;
}

/**
 * Extract hostname from a URL string. Returns null if the URL is invalid.
 */
export function extractHostFromUrl(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

/**
 * Check if a domain is allowed by the ward's network policy.
 *
 * - If denyAll is false, all valid domains are allowed (monitoring only)
 * - Malformed domains (containing '@', whitespace, control chars, or trailing dots) are rejected
 * - Loopback targets (localhost, 127.0.0.1) require explicit `allowLocalhost: true` under denyAll
 * - Exact match: "api.github.com" matches "api.github.com"
 * - Wildcard prefix: "*.googleapis.com" matches "storage.googleapis.com"
 * - Port stripping: "api.github.com:443" matches "api.github.com"
 *
 * Returns null if allowed, or an error string if denied.
 */
export function validateNetworkDomain(policy: NetworkPolicy, domain: string): string | null {
  if (hasInvalidDomainFormat(domain)) {
    return `Domain "${domain}" is invalid or contains disallowed characters`;
  }

  if (!policy.denyAll) return null;

  const normalized = stripPort(domain).toLowerCase();

  // Loopback is denied by default unless allowLocalhost is explicitly enabled
  if (normalized === "localhost" || normalized === "127.0.0.1") {
    if (policy.allowLocalhost === true) return null;
    return `Loopback domain "${normalized}" is blocked (allowLocalhost is false)`;
  }

  for (const pattern of policy.allowedDomains) {
    if (matchesDomain(pattern.toLowerCase(), normalized)) return null;
  }

  return `Domain "${normalized}" is not in the ward's allowed domains [${policy.allowedDomains.join(", ")}]`;
}

/**
 * Extract a domain from tool arguments.
 *
 * Checks common parameter names that contain URLs or domains:
 * - url: full URL string
 * - domain: bare domain
 * - endpoint: full URL string
 */
export function extractDomainFromArgs(args: Record<string, unknown>): string | null {
  // Direct domain parameter (preserve raw invalid strings so validateNetworkDomain rejects them)
  if (typeof args.domain === "string" && args.domain.length > 0) {
    if (hasInvalidDomainFormat(args.domain)) {
      return args.domain;
    }
    return stripPort(args.domain);
  }

  // URL-like parameters
  for (const key of ["url", "endpoint"]) {
    const value = args[key];
    if (typeof value === "string" && value.length > 0) {
      const host = extractHostFromUrl(value);
      if (host) return host;
    }
  }

  return null;
}
