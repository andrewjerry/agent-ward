import type { NetworkPolicy } from "../schema.js";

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
 * - If denyAll is false, all domains are allowed (monitoring only)
 * - Exact match: "api.github.com" matches "api.github.com"
 * - Wildcard prefix: "*.googleapis.com" matches "storage.googleapis.com"
 * - Port stripping: "api.github.com:443" matches "api.github.com"
 *
 * Returns null if allowed, or an error string if denied.
 */
export function validateNetworkDomain(policy: NetworkPolicy, domain: string): string | null {
  if (!policy.denyAll) return null;

  const normalized = stripPort(domain).toLowerCase();

  // localhost is always allowed
  if (normalized === "localhost" || normalized === "127.0.0.1") return null;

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
  // Direct domain parameter
  if (typeof args.domain === "string" && args.domain.length > 0) {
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
