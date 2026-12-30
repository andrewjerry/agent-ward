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

  it("always allows localhost", () => {
    expect(validateNetworkDomain(policy, "localhost")).toBeNull();
    expect(validateNetworkDomain(policy, "127.0.0.1")).toBeNull();
  });

  it("allows everything when denyAll is false", () => {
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
