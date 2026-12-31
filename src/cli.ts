#!/usr/bin/env node
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { diffWardSpecs, formatWardDiff } from "./diff.js";
import { enforceWard } from "./enforce.js";
import { WardSchema, WardSpecSchema } from "./schema.js";
import { DEFAULT_DOMAIN_PREFIX, signWard, verifyWard } from "./signing.js";
import { validateWard } from "./validate.js";

const USAGE = `agent-ward - Ed25519 capability policy CLI

Usage:
  agent-ward keygen [--out-dir <dir>]
  agent-ward sign <ward-id> <spec.json> --key <key-file-or-base64> [--prefix <domainPrefix>]
  agent-ward verify <ward-id> <spec.json> --sig <hex> --pub <key-file-or-base64> [--prev-pub <key-file-or-base64>] [--prefix <domainPrefix>]
  agent-ward validate <ward.json>
  agent-ward diff <old-spec.json> <new-spec.json> [--json] [--no-color]
  agent-ward check <ward.json> <tool> '<argsJson>' [--json]
`;

function getFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1) return undefined;
  const val = args[idx + 1];
  if (val === undefined || val.startsWith("--")) {
    throw new Error(`Missing value for flag ${name}`);
  }
  return val;
}

function readKeyMaterial(value: string): string {
  if (existsSync(value)) {
    return readFileSync(value, "utf8").trim();
  }
  return value.trim();
}

function readJsonFile(path: string): unknown {
  const raw = readFileSync(path, "utf8");
  return JSON.parse(raw) as unknown;
}

function parseSpecFile(path: string) {
  const parsed = WardSpecSchema.safeParse(readJsonFile(path));
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`Invalid ward spec in ${path}: ${details}`);
  }
  return parsed.data;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === "--help" || command === "-h") {
    process.stdout.write(USAGE);
    process.exitCode = command ? 0 : 1;
    return;
  }

  switch (command) {
    case "keygen": {
      const outDir = getFlag(args.slice(1), "--out-dir");
      const { privateKey, publicKey } = generateKeyPairSync("ed25519");
      const privateKeyBase64 = privateKey
        .export({ type: "pkcs8", format: "der" })
        .toString("base64");
      const publicKeyBase64 = publicKey
        .export({ type: "spki", format: "der" })
        .toString("base64");

      if (outDir) {
        mkdirSync(outDir, { recursive: true });
        const privPath = join(outDir, "private.key");
        const pubPath = join(outDir, "public.key");
        // Restrict private key file permissions to owner read/write only.
        writeFileSync(privPath, privateKeyBase64 + "\n", { encoding: "utf8", mode: 0o600 });
        writeFileSync(pubPath, publicKeyBase64 + "\n", { encoding: "utf8", mode: 0o644 });
        process.stdout.write(JSON.stringify({ privateKeyPath: privPath, publicKeyPath: pubPath }) + "\n");
      } else {
        process.stdout.write(JSON.stringify({ privateKeyBase64, publicKeyBase64 }, null, 2) + "\n");
      }
      return;
    }

    case "sign": {
      const wardId = args[1];
      const specPath = args[2];
      if (!wardId || !specPath) {
        throw new Error("Usage: agent-ward sign <ward-id> <spec.json> --key <key-file-or-base64> [--prefix <domainPrefix>]");
      }
      const keyArg = getFlag(args.slice(3), "--key");
      if (!keyArg) {
        throw new Error("Missing required flag --key");
      }
      const domainPrefix = getFlag(args.slice(3), "--prefix") ?? DEFAULT_DOMAIN_PREFIX;
      const spec = parseSpecFile(specPath);
      const signature = await signWard(wardId, spec, readKeyMaterial(keyArg), { domainPrefix });
      process.stdout.write(signature + "\n");
      return;
    }

    case "verify": {
      const wardId = args[1];
      const specPath = args[2];
      if (!wardId || !specPath) {
        throw new Error("Usage: agent-ward verify <ward-id> <spec.json> --sig <hex> --pub <key-file-or-base64> [--prev-pub <key-file-or-base64>] [--prefix <domainPrefix>]");
      }
      const rest = args.slice(3);
      const sig = getFlag(rest, "--sig");
      const pub = getFlag(rest, "--pub");
      if (!sig || !pub) {
        throw new Error("Missing required flags --sig and --pub");
      }
      const prevPub = getFlag(rest, "--prev-pub");
      const domainPrefix = getFlag(rest, "--prefix") ?? DEFAULT_DOMAIN_PREFIX;
      const spec = parseSpecFile(specPath);
      const valid = await verifyWard(
        wardId,
        spec,
        sig.trim(),
        readKeyMaterial(pub),
        prevPub ? readKeyMaterial(prevPub) : undefined,
        { domainPrefix },
      );
      if (valid) {
        process.stdout.write("valid\n");
      } else {
        process.stderr.write("invalid\n");
        process.exitCode = 1;
      }
      return;
    }

    case "validate": {
      const wardPath = args[1];
      if (!wardPath) {
        throw new Error("Usage: agent-ward validate <ward.json>");
      }
      const result = validateWard(readJsonFile(wardPath));
      if (result.success) {
        process.stdout.write("valid\n");
      } else {
        process.stderr.write(JSON.stringify(result.errors, null, 2) + "\n");
        process.exitCode = 1;
      }
      return;
    }

    case "diff": {
      const oldPath = args[1];
      const newPath = args[2];
      if (!oldPath || !newPath) {
        throw new Error("Usage: agent-ward diff <old-spec.json> <new-spec.json> [--json] [--no-color]");
      }
      const rest = args.slice(3);
      const json = rest.includes("--json");
      const color = !rest.includes("--no-color") && Boolean(process.stdout.isTTY);
      const oldSpec = parseSpecFile(oldPath);
      const newSpec = parseSpecFile(newPath);
      const diff = diffWardSpecs(oldSpec, newSpec);
      const output = formatWardDiff(diff, { json, color });
      if (output) {
        process.stdout.write(output + "\n");
      }
      return;
    }

    case "check": {
      const wardPath = args[1];
      const tool = args[2];
      const argsJsonRaw = args[3];
      if (!wardPath || !tool || argsJsonRaw === undefined) {
        throw new Error("Usage: agent-ward check <ward.json> <tool> '<argsJson>' [--json]");
      }
      const rest = args.slice(4);
      const json = rest.includes("--json");
      const ward = WardSchema.parse(readJsonFile(wardPath));
      const parsedArgs: unknown = JSON.parse(argsJsonRaw);
      if (typeof parsedArgs !== "object" || parsedArgs === null || Array.isArray(parsedArgs)) {
        throw new Error("Tool args JSON must be a non-null plain object");
      }
      const decision = enforceWard(ward, tool, parsedArgs as Record<string, unknown>);
      if (json) {
        process.stdout.write(JSON.stringify(decision, null, 2) + "\n");
      } else if (decision.action === "allow") {
        process.stdout.write("allow\n");
      } else {
        process.stdout.write(`${decision.action}: ${decision.reason}\n`);
      }
      if (decision.action === "allow") {
        process.exitCode = 0;
      } else if (decision.action === "deny") {
        process.exitCode = 1;
      } else {
        process.exitCode = 2;
      }
      return;
    }

    default:
      throw new Error(`Unknown command "${command}". Run with --help for usage.`);
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Error: ${message}\n`);
  process.exitCode = 1;
});
