import { sign, verify, createPrivateKey, createPublicKey } from "node:crypto";
import type { WardSpec } from "./schema.js";

export const DEFAULT_DOMAIN_PREFIX = "agent-ward-v1";

export interface SigningOptions {
  /** Domain separation prefix prepended to signing material. Must be non-empty and must not contain `:`. */
  domainPrefix?: string;
}

const ED25519_SIGNATURE_HEX_RE = /^[0-9a-fA-F]{128}$/;

function resolveDomainPrefix(options?: SigningOptions): string {
  const prefix = options?.domainPrefix ?? DEFAULT_DOMAIN_PREFIX;
  if (prefix.length === 0) {
    throw new Error("domainPrefix must be a non-empty string");
  }
  if (prefix.includes(":")) {
    throw new Error('domainPrefix must not contain ":"');
  }
  return prefix;
}

/**
 * Deterministically serialize an object by sorting all keys recursively.
 * Used to produce stable signing material regardless of JSON parse key order.
 */
export function stableStringify(value: unknown): string {
  if (value === undefined) {
    throw new Error("Cannot serialize undefined as signing material");
  }
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(stableStringify).join(",") + "]";
  }
  const keys = Object.keys(value as object)
    .filter((k) => (value as Record<string, unknown>)[k] !== undefined)
    .sort();
  return (
    "{" +
    keys
      .map((k) => JSON.stringify(k) + ":" + stableStringify((value as Record<string, unknown>)[k]))
      .join(",") +
    "}"
  );
}

/**
 * Build the canonical bytes to sign/verify for a ward.
 * Format: `{domainPrefix}:{wardId}:{stableStringify(spec)}`
 */
export function getSigningMaterial(
  wardId: string,
  spec: WardSpec,
  options?: SigningOptions,
): Buffer {
  const prefix = resolveDomainPrefix(options);
  return Buffer.from(prefix + ":" + wardId + ":" + stableStringify(spec), "utf8");
}

/**
 * Sign a ward spec with an Ed25519 private key.
 *
 * @param wardId            Prefixed ward ID (e.g. "wrd_abc123")
 * @param spec              Ward spec to sign
 * @param privateKeyBase64  Base64-encoded PKCS8 DER Ed25519 private key
 * @param options           Optional signing options (e.g. custom domainPrefix)
 * @returns Hex-encoded Ed25519 signature (128 hex chars)
 */
export async function signWard(
  wardId: string,
  spec: WardSpec,
  privateKeyBase64: string,
  options?: SigningOptions,
): Promise<string> {
  const material = getSigningMaterial(wardId, spec, options);
  const der = Buffer.from(privateKeyBase64, "base64");
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  return sign(null, material, key).toString("hex");
}

/**
 * Verify an Ed25519 ward signature.
 *
 * Tries the primary key first; falls back to `previousPublicKeyBase64` if provided.
 * This enables zero-downtime key rotation: set the new key as primary, move the old
 * key to previous, re-sign all wards, then remove previous.
 *
 * Malformed, truncated, or non-hex signatures return `false` cleanly instead of throwing.
 *
 * @returns true if signature is valid against primary or previous key, false otherwise
 */
export async function verifyWard(
  wardId: string,
  spec: WardSpec,
  signatureHex: string,
  publicKeyBase64: string,
  previousPublicKeyBase64?: string,
  options?: SigningOptions,
): Promise<boolean> {
  const material = getSigningMaterial(wardId, spec, options);

  if (!ED25519_SIGNATURE_HEX_RE.test(signatureHex)) {
    return false;
  }

  const sig = Buffer.from(signatureHex, "hex");

  try {
    const primaryKey = createPublicKey({
      key: Buffer.from(publicKeyBase64, "base64"),
      format: "der",
      type: "spki",
    });
    if (verify(null, material, primaryKey, sig)) return true;
  } catch {
    // Malformed primary public key - fall through to previous key or return false.
  }

  if (previousPublicKeyBase64) {
    try {
      const prevKey = createPublicKey({
        key: Buffer.from(previousPublicKeyBase64, "base64"),
        format: "der",
        type: "spki",
      });
      return verify(null, material, prevKey, sig);
    } catch {
      return false;
    }
  }

  return false;
}
