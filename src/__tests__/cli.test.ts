import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const CLI_PATH = resolve(import.meta.dirname, "../../dist/cli.js");

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return {
      status: e.status ?? 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

const baseSpec = {
  version: "1",
  capabilities: [{ service: "github", actions: ["list_repos"] }],
  shell: { enabled: false },
  filesystem: { root: "/workspace", readOnly: true, blockedPaths: [".env*"] },
  approvalTriggers: [],
  network: { allowedDomains: ["api.github.com"], denyAll: true },
  budget: { maxMinutes: 30, alertAtPercent: 80 },
  durability: { checkpointIntervalMinutes: 15, recoveryStrategy: "resume", maxRetries: 3 },
  scheduling: {
    enabled: false,
    maxFollowUps: 5,
    maxDelayMinutes: 60,
    minDelayMinutes: 5,
    allowAbsoluteTime: false,
  },
};

describe("agent-ward CLI", () => {
  let tmpDir: string;
  let specPath: string;
  let specV2Path: string;

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "agent-ward-cli-"));
    specPath = join(tmpDir, "spec.json");
    specV2Path = join(tmpDir, "spec-v2.json");
    writeFileSync(specPath, JSON.stringify(baseSpec, null, 2));
    writeFileSync(
      specV2Path,
      JSON.stringify(
        {
          ...baseSpec,
          capabilities: [{ service: "github", actions: ["list_repos", "get_pr"] }],
          network: { allowedDomains: ["api.github.com", "example.com"], denyAll: true },
        },
        null,
        2,
      ),
    );
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("prints help with --help", () => {
    const res = runCli(["--help"]);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain("keygen");
    expect(res.stdout).toContain("sign");
    expect(res.stdout).toContain("verify");
    expect(res.stdout).toContain("validate");
    expect(res.stdout).toContain("diff");
    expect(res.stdout).toContain("check");
  });

  it("keygen outputs JSON to stdout and writes 0600 private key with --out-dir", () => {
    const stdoutRes = runCli(["keygen"]);
    expect(stdoutRes.status).toBe(0);
    const parsed = JSON.parse(stdoutRes.stdout) as {
      privateKeyBase64: string;
      publicKeyBase64: string;
    };
    expect(parsed.privateKeyBase64.length).toBeGreaterThan(20);
    expect(parsed.publicKeyBase64.length).toBeGreaterThan(20);

    const keyDir = join(tmpDir, "keys-1");
    const fileRes = runCli(["keygen", "--out-dir", keyDir]);
    expect(fileRes.status).toBe(0);
    const mode = statSync(join(keyDir, "private.key")).mode & 0o777;
    expect(mode).toBe(0o600);
  });

  it("sign and verify round-trip, cross-prefix rejection, and key rotation", () => {
    const keyDir1 = join(tmpDir, "keys-rot-1");
    const keyDir2 = join(tmpDir, "keys-rot-2");
    expect(runCli(["keygen", "--out-dir", keyDir1]).status).toBe(0);
    expect(runCli(["keygen", "--out-dir", keyDir2]).status).toBe(0);

    const priv1 = join(keyDir1, "private.key");
    const pub1 = join(keyDir1, "public.key");
    const pub2 = join(keyDir2, "public.key");

    const signRes = runCli(["sign", "wrd_cli", specPath, "--key", priv1, "--prefix", "custom-v1"]);
    expect(signRes.status).toBe(0);
    const sig = signRes.stdout.trim();
    expect(sig).toMatch(/^[0-9a-f]{128}$/);

    // Valid verify with matching prefix
    const okRes = runCli([
      "verify",
      "wrd_cli",
      specPath,
      "--sig",
      sig,
      "--pub",
      pub1,
      "--prefix",
      "custom-v1",
    ]);
    expect(okRes.status).toBe(0);
    expect(okRes.stdout.trim()).toBe("valid");

    // Cross-prefix rejected
    const wrongPrefix = runCli(["verify", "wrd_cli", specPath, "--sig", sig, "--pub", pub1]);
    expect(wrongPrefix.status).toBe(1);
    expect(wrongPrefix.stderr.trim()).toBe("invalid");

    // Key rotation succeeds with --prev-pub
    const rotRes = runCli([
      "verify",
      "wrd_cli",
      specPath,
      "--sig",
      sig,
      "--pub",
      pub2,
      "--prev-pub",
      pub1,
      "--prefix",
      "custom-v1",
    ]);
    expect(rotRes.status).toBe(0);

    // Tampered spec rejected
    const tampered = runCli([
      "verify",
      "wrd_cli",
      specV2Path,
      "--sig",
      sig,
      "--pub",
      pub1,
      "--prefix",
      "custom-v1",
    ]);
    expect(tampered.status).toBe(1);

    // Malformed sig rejected cleanly
    const badSig = runCli([
      "verify",
      "wrd_cli",
      specPath,
      "--sig",
      "not-a-valid-hex-sig",
      "--pub",
      pub1,
      "--prefix",
      "custom-v1",
    ]);
    expect(badSig.status).toBe(1);
    expect(badSig.stderr.trim()).toBe("invalid");
    expect(readFileSync(pub1, "utf8").trim().length).toBeGreaterThan(20);
  });

  it("validate accepts valid ward and rejects invalid ward", () => {
    expect(runCli(["validate", specPath]).status).toBe(0);
    const badPath = join(tmpDir, "bad.json");
    writeFileSync(badPath, JSON.stringify({ version: "999" }));
    const res = runCli(["validate", badPath]);
    expect(res.status).toBe(1);
    expect(res.stderr).toContain("path");
  });

  it("diff outputs structured JSON and formatted text", () => {
    const jsonRes = runCli(["diff", specPath, specV2Path, "--json"]);
    expect(jsonRes.status).toBe(0);
    const diff = JSON.parse(jsonRes.stdout) as {
      isEmpty: boolean;
      network: { addedDomains: string[] };
    };
    expect(diff.isEmpty).toBe(false);
    expect(diff.network.addedDomains).toContain("example.com");

    const textRes = runCli(["diff", specPath, specV2Path, "--no-color"]);
    expect(textRes.status).toBe(0);
    expect(textRes.stdout).toContain("get_pr");
    expect(textRes.stdout).toContain("example.com");
  });

  it("check returns exit 0 (allow), exit 1 (deny), exit 2 (require_approval), and supports --json", () => {
    const checkWardPath = join(tmpDir, "check-ward.json");
    writeFileSync(
      checkWardPath,
      JSON.stringify(
        {
          ...baseSpec,
          capabilities: [{ service: "github", actions: ["list_repos", "create_pr"] }],
          approvalTriggers: [
            { pattern: "github_create_pr", requireApproval: true },
          ],
        },
        null,
        2,
      ),
    );

    const allowRes = runCli(["check", checkWardPath, "github_list_repos", "{}"]);
    expect(allowRes.status).toBe(0);
    expect(allowRes.stdout.trim()).toBe("allow");

    const allowJson = runCli(["check", checkWardPath, "github_list_repos", "{}", "--json"]);
    expect(allowJson.status).toBe(0);
    const allowDecision = JSON.parse(allowJson.stdout) as { action: string; reason: string };
    expect(allowDecision.action).toBe("allow");
    expect(typeof allowDecision.reason).toBe("string");

    const denyRes = runCli([
      "check",
      checkWardPath,
      "shell",
      JSON.stringify({ command: "echo hi" }),
    ]);
    expect(denyRes.status).toBe(1);
    expect(denyRes.stdout.trim()).toMatch(/^deny: /);

    const denyJson = runCli([
      "check",
      checkWardPath,
      "shell",
      JSON.stringify({ command: "echo hi" }),
      "--json",
    ]);
    expect(denyJson.status).toBe(1);
    const denyDecision = JSON.parse(denyJson.stdout) as {
      action: string;
      reason: string;
      violation: { rule: string; detail: string };
    };
    expect(denyDecision.action).toBe("deny");
    expect(denyDecision.violation.rule).toBeTruthy();

    const approvalRes = runCli([
      "check",
      checkWardPath,
      "github_create_pr",
      JSON.stringify({ title: "test" }),
    ]);
    expect(approvalRes.status).toBe(2);
    expect(approvalRes.stdout.trim()).toMatch(/^require_approval: /);

    const approvalJson = runCli([
      "check",
      checkWardPath,
      "github_create_pr",
      JSON.stringify({ title: "test" }),
      "--json",
    ]);
    expect(approvalJson.status).toBe(2);
    const approvalDecision = JSON.parse(approvalJson.stdout) as {
      action: string;
      reason: string;
      details: { trigger: string; toolName: string };
    };
    expect(approvalDecision.action).toBe("require_approval");
    expect(approvalDecision.details.toolName).toBe("github_create_pr");

    const badArgs = runCli(["check", checkWardPath, "github_list_repos", "[]"]);
    expect(badArgs.status).toBe(1);
    expect(badArgs.stderr).toContain("plain object");
  });
});
