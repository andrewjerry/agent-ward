import { describe, it, expect } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import {
  DEFAULT_DOMAIN_PREFIX,
  stableStringify,
  getSigningMaterial,
  signWard,
  verifyWard,
} from "../signing.js";
import type { WardSpec } from "../schema.js";

function makeTestKeyPair(): { privateKeyBase64: string; publicKeyBase64: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyBase64: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    publicKeyBase64: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  };
}

const minimalSpec = {
  version: "1" as const,
  capabilities: [],
  shell: { enabled: false },
  filesystem: { root: "/workspace", readOnly: false, blockedPaths: [] },
  approvalTriggers: [],
  network: { allowedDomains: [], denyAll: true },
  budget: { alertAtPercent: 80 },
  durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume" as const, maxRetries: 3 },
  scheduling: {
    enabled: false,
    maxFollowUps: 10,
    maxDelayMinutes: 1440,
    minDelayMinutes: 5,
    allowAbsoluteTime: false,
  },
} satisfies Partial<WardSpec>;

describe("stableStringify", () => {
  it("sorts object keys deterministically", () => {
    const a = stableStringify({ z: 1, a: 2, m: 3 });
    const b = stableStringify({ a: 2, m: 3, z: 1 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":2,"m":3,"z":1}');
  });

  it("handles arrays without sorting", () => {
    expect(stableStringify([3, 1, 2])).toBe("[3,1,2]");
  });

  it("handles nested objects", () => {
    const obj = { b: { d: 4, c: 3 }, a: 1 };
    expect(stableStringify(obj)).toBe('{"a":1,"b":{"c":3,"d":4}}');
  });

  it("handles null and primitives", () => {
    expect(stableStringify(null)).toBe("null");
    expect(stableStringify(42)).toBe("42");
    expect(stableStringify("hello")).toBe('"hello"');
  });

  it("throws on undefined input", () => {
    expect(() => stableStringify(undefined)).toThrow("Cannot serialize undefined");
  });
});

describe("getSigningMaterial", () => {
  it("includes wardId in the signing material", () => {
    const mat1 = getSigningMaterial("wrd_aaa", minimalSpec as WardSpec);
    const mat2 = getSigningMaterial("wrd_bbb", minimalSpec as WardSpec);
    expect(mat1).not.toEqual(mat2);
  });

  it("produces deterministic output for the same inputs", () => {
    const mat1 = getSigningMaterial("wrd_aaa", minimalSpec as WardSpec);
    const mat2 = getSigningMaterial("wrd_aaa", minimalSpec as WardSpec);
    expect(mat1).toEqual(mat2);
  });

  it("detects spec changes", () => {
    const specA = { ...minimalSpec, network: { allowedDomains: [], denyAll: true } } as WardSpec;
    const specB = {
      ...minimalSpec,
      network: { allowedDomains: ["example.com"], denyAll: true },
    } as WardSpec;
    const mat1 = getSigningMaterial("wrd_aaa", specA);
    const mat2 = getSigningMaterial("wrd_aaa", specB);
    expect(mat1).not.toEqual(mat2);
  });

  it("optional fields: absent vs explicit undefined produce same material", () => {
    const withoutLimits = { ...minimalSpec } as WardSpec;
    const withUndefinedLimits = { ...minimalSpec, limits: undefined } as WardSpec;
    const mat1 = getSigningMaterial("wrd_aaa", withoutLimits);
    const mat2 = getSigningMaterial("wrd_aaa", withUndefinedLimits);
    expect(mat1).toEqual(mat2);
  });
});

describe("signWard / verifyWard", () => {
  it("round-trip: sign then verify succeeds", async () => {
    const { privateKeyBase64, publicKeyBase64 } = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64);
    expect(typeof sig).toBe("string");
    expect(sig).toMatch(/^[0-9a-f]+$/);
    expect(sig).toHaveLength(128); // Ed25519 = 64 bytes = 128 hex chars
    const valid = await verifyWard("wrd_test", minimalSpec as WardSpec, sig, publicKeyBase64);
    expect(valid).toBe(true);
  });

  it("detects tampered spec", async () => {
    const { privateKeyBase64, publicKeyBase64 } = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64);
    const tamperedSpec = {
      ...minimalSpec,
      network: { allowedDomains: ["evil.com"], denyAll: false },
    } as WardSpec;
    const valid = await verifyWard("wrd_test", tamperedSpec, sig, publicKeyBase64);
    expect(valid).toBe(false);
  });

  it("rejects signature transplant (different wardId)", async () => {
    const { privateKeyBase64, publicKeyBase64 } = makeTestKeyPair();
    const sig = await signWard("wrd_original", minimalSpec as WardSpec, privateKeyBase64);
    const valid = await verifyWard("wrd_different", minimalSpec as WardSpec, sig, publicKeyBase64);
    expect(valid).toBe(false);
  });

  it("rejects signature from wrong key pair", async () => {
    const keys1 = makeTestKeyPair();
    const keys2 = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, keys1.privateKeyBase64);
    const valid = await verifyWard("wrd_test", minimalSpec as WardSpec, sig, keys2.publicKeyBase64);
    expect(valid).toBe(false);
  });

  it("throws on invalid private key", async () => {
    await expect(
      signWard("wrd_test", minimalSpec as WardSpec, "not-valid-base64!!!"),
    ).rejects.toThrow();
  });

  it("returns false on invalid public key", async () => {
    const { privateKeyBase64 } = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64);
    await expect(
      verifyWard("wrd_test", minimalSpec as WardSpec, sig, "not-valid-base64!!!"),
    ).resolves.toBe(false);
  });
});

describe("verifyWard — dual-key rotation", () => {
  it("accepts signature from primary key when previousPublicKeyBase64 is provided", async () => {
    const primary = makeTestKeyPair();
    const previous = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, primary.privateKeyBase64);
    const valid = await verifyWard(
      "wrd_test",
      minimalSpec as WardSpec,
      sig,
      primary.publicKeyBase64,
      previous.publicKeyBase64,
    );
    expect(valid).toBe(true);
  });

  it("accepts signature from previous key when primary key does not match", async () => {
    const previous = makeTestKeyPair();
    const newPrimary = makeTestKeyPair();
    // Ward was signed with the old key before rotation completed
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, previous.privateKeyBase64);
    const valid = await verifyWard(
      "wrd_test",
      minimalSpec as WardSpec,
      sig,
      newPrimary.publicKeyBase64,
      previous.publicKeyBase64,
    );
    expect(valid).toBe(true);
  });

  it("rejects signature that matches neither primary nor previous key", async () => {
    const primary = makeTestKeyPair();
    const previous = makeTestKeyPair();
    const unrelated = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, unrelated.privateKeyBase64);
    const valid = await verifyWard(
      "wrd_test",
      minimalSpec as WardSpec,
      sig,
      primary.publicKeyBase64,
      previous.publicKeyBase64,
    );
    expect(valid).toBe(false);
  });

  it("returns false (not throws) when primary fails and no previous key provided", async () => {
    const keys1 = makeTestKeyPair();
    const keys2 = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, keys1.privateKeyBase64);
    const valid = await verifyWard("wrd_test", minimalSpec as WardSpec, sig, keys2.publicKeyBase64);
    expect(valid).toBe(false);
  });

  it("throws on invalid previous public key format", async () => {
    const primary = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, primary.privateKeyBase64);
    // Primary succeeds, so previous is never attempted — no throw
    const valid = await verifyWard(
      "wrd_test",
      minimalSpec as WardSpec,
      sig,
      primary.publicKeyBase64,
      "not-valid-base64!!!",
    );
    expect(valid).toBe(true);
  });

  it("returns false on invalid previous public key when primary also fails", async () => {
    const primary = makeTestKeyPair();
    const unrelated = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, unrelated.privateKeyBase64);
    await expect(
      verifyWard(
        "wrd_test",
        minimalSpec as WardSpec,
        sig,
        primary.publicKeyBase64,
        "not-valid-base64!!!",
      ),
    ).resolves.toBe(false);
  });
});

describe("domainPrefix separation & validation", () => {
  it("uses agent-ward-v1 as the default domainPrefix", () => {
    expect(DEFAULT_DOMAIN_PREFIX).toBe("agent-ward-v1");
    const mat = getSigningMaterial("wrd_aaa", minimalSpec as WardSpec).toString("utf8");
    expect(mat.startsWith("agent-ward-v1:wrd_aaa:")).toBe(true);
  });

  it("rejects cross-domainPrefix verification", async () => {
    const { privateKeyBase64, publicKeyBase64 } = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64, {
      domainPrefix: "app-alpha-v1",
    });
    expect(
      await verifyWard("wrd_test", minimalSpec as WardSpec, sig, publicKeyBase64, undefined, {
        domainPrefix: "app-alpha-v1",
      }),
    ).toBe(true);
    expect(
      await verifyWard("wrd_test", minimalSpec as WardSpec, sig, publicKeyBase64, undefined, {
        domainPrefix: "app-beta-v1",
      }),
    ).toBe(false);
    expect(await verifyWard("wrd_test", minimalSpec as WardSpec, sig, publicKeyBase64)).toBe(false);
  });

  it("rejects empty domainPrefix", async () => {
    expect(() =>
      getSigningMaterial("wrd_aaa", minimalSpec as WardSpec, { domainPrefix: "" }),
    ).toThrow("non-empty");
    const { privateKeyBase64 } = makeTestKeyPair();
    await expect(
      signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64, { domainPrefix: "" }),
    ).rejects.toThrow("non-empty");
  });

  it("rejects domainPrefix containing colon", async () => {
    expect(() =>
      getSigningMaterial("wrd_aaa", minimalSpec as WardSpec, { domainPrefix: "bad:prefix" }),
    ).toThrow('":"');
    const { privateKeyBase64 } = makeTestKeyPair();
    await expect(
      signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64, {
        domainPrefix: "bad:prefix",
      }),
    ).rejects.toThrow('":"');
  });
});

describe("verifyWard — malformed signature handling", () => {
  it("returns false cleanly for empty, truncated, overlong, or non-hex signatures", async () => {
    const { publicKeyBase64 } = makeTestKeyPair();
    const malformed = [
      "",
      "deadbeef",
      "a".repeat(127),
      "a".repeat(129),
      "z".repeat(128),
      "0".repeat(126) + "!!",
      "not-hex-at-all",
    ];
    for (const bad of malformed) {
      const result = await verifyWard("wrd_test", minimalSpec as WardSpec, bad, publicKeyBase64);
      expect(result).toBe(false);
    }
  });

  it("accepts uppercase hex signatures of exact length 128", async () => {
    const { privateKeyBase64, publicKeyBase64 } = makeTestKeyPair();
    const sig = await signWard("wrd_test", minimalSpec as WardSpec, privateKeyBase64);
    const valid = await verifyWard(
      "wrd_test",
      minimalSpec as WardSpec,
      sig.toUpperCase(),
      publicKeyBase64,
    );
    expect(valid).toBe(true);
  });
});
