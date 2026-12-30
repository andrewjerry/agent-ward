import { describe, it, expect } from "vitest";
import {
  validateNetworkDomain,
  extractDomainFromArgs,
  extractHostFromUrl,
} from "../constraints/network.js";
import type { NetworkPolicy } from "../schema.js";

describe("validateNetworkDomain", () => {
  const policy: NetworkPolicy = {
    allowedDomains: ["api.github.com", "*.googleapis.com"],
    denyAll: true,
  };

  it("allows exact domain match", () => {
    expect(validateNetworkDomain(policy, "api.github.com")).toBeNull();
  });

  it("allows wildcard subdomain match", () => {
    expect(validateNetworkDomain(policy, "storage.googleapis.com")).toBeNull();
  });

  it("denies unlisted domain", () => {
    const result = validateNetworkDomain(policy, "evil.example.com");
    expect(result).toContain("evil.example.com");
    expect(result).toContain("not in the ward's allowed domains");
  });

  it("strips port before matching", () => {
    expect(validateNetworkDomain(policy, "api.github.com:443")).toBeNull();
  });

  it("is case-insensitive", () => {
    expect(validateNetworkDomain(policy, "API.GITHUB.COM")).toBeNull();
  });

  it("denies localhost and 127.0.0.1 by default under denyAll", () => {
    expect(validateNetworkDomain(policy, "localhost")).not.toBeNull();
    expect(validateNetworkDomain(policy, "127.0.0.1")).not.toBeNull();
  });

  it("allows localhost when allowLocalhost is explicitly true", () => {
    const localPolicy: NetworkPolicy = { ...policy, allowLocalhost: true };
    expect(validateNetworkDomain(localPolicy, "localhost")).toBeNull();
    expect(validateNetworkDomain(localPolicy, "127.0.0.1")).toBeNull();
  });

  it("rejects @, whitespace, control characters, and trailing dots", () => {
    expect(validateNetworkDomain(policy, "api.github.com@evil.com")).not.toBeNull();
    expect(validateNetworkDomain(policy, "api.github.com ")).not.toBeNull();
    expect(validateNetworkDomain(policy, "api.github.com\r\n")).not.toBeNull();
    expect(validateNetworkDomain(policy, "api.github.com\x00")).not.toBeNull();
    expect(validateNetworkDomain(policy, "api.github.com.")).not.toBeNull();
  });

  it("allows everything valid when denyAll is false", () => {
    const monitorPolicy: NetworkPolicy = { allowedDomains: [], denyAll: false };
    expect(validateNetworkDomain(monitorPolicy, "anything.evil.com")).toBeNull();
  });

  it("does not allow bare suffix match without wildcard", () => {
    const result = validateNetworkDomain(policy, "googleapis.com");
    expect(result).not.toBeNull();
  });

  it("wildcard does not match the base domain itself", () => {
    const result = validateNetworkDomain(policy, "googleapis.com");
    expect(result).not.toBeNull();
  });
});

describe("extractDomainFromArgs", () => {
  it("extracts from url parameter", () => {
    expect(extractDomainFromArgs({ url: "https://api.github.com/repos" })).toBe("api.github.com");
  });

  it("extracts from domain parameter", () => {
    expect(extractDomainFromArgs({ domain: "api.github.com" })).toBe("api.github.com");
  });

  it("extracts from endpoint parameter", () => {
    expect(extractDomainFromArgs({ endpoint: "https://slack.com/api/chat.postMessage" })).toBe(
      "slack.com",
    );
  });

  it("prefers domain over url", () => {
    expect(extractDomainFromArgs({ domain: "direct.com", url: "https://other.com/path" })).toBe(
      "direct.com",
    );
  });

  it("returns null when no URL/domain args present", () => {
    expect(extractDomainFromArgs({ command: "ls -la", path: "/workspace" })).toBeNull();
  });

  it("returns null for invalid URL", () => {
    expect(extractDomainFromArgs({ url: "not-a-url" })).toBeNull();
  });

  it("returns null for empty args", () => {
    expect(extractDomainFromArgs({})).toBeNull();
  });

  it("strips port from domain parameter", () => {
    expect(extractDomainFromArgs({ domain: "api.github.com:443" })).toBe("api.github.com");
  });

  it("preserves malformed domain so validateNetworkDomain rejects it", () => {
    expect(extractDomainFromArgs({ domain: "api.github.com@evil.com" })).toBe(
      "api.github.com@evil.com",
    );
    expect(extractDomainFromArgs({ domain: "api.github.com." })).toBe("api.github.com.");
  });
});

describe("extractHostFromUrl", () => {
  it("extracts hostname from https URL", () => {
    expect(extractHostFromUrl("https://api.github.com/repos")).toBe("api.github.com");
  });

  it("extracts hostname from http URL", () => {
    expect(extractHostFromUrl("http://example.com")).toBe("example.com");
  });

  it("returns null for invalid URL", () => {
    expect(extractHostFromUrl("not-a-url")).toBeNull();
  });
});
