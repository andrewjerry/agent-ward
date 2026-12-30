import { describe, it, expect } from "vitest";
import { validateGitHubConstraints } from "../constraints/github.js";
import { validateShellConstraints } from "../constraints/shell.js";
import { validateFilesystemConstraints } from "../constraints/filesystem.js";
import { validateConstraints, registerConstraintValidator } from "../constraints/index.js";
import type { ConnectorCapability, ShellPolicy, FilesystemPolicy } from "../schema.js";

describe("validateGitHubConstraints", () => {
  const baseCap: ConnectorCapability = {
    service: "github",
    actions: ["list_repos", "get_file", "create_branch", "create_pr", "add_comment"],
    constraints: {
      allowedRepos: ["myorg/api", "myorg/frontend"],
      branchPattern: "^ai/.*",
      readOnlyRepos: ["myorg/infrastructure"],
      maxFilesChanged: 20,
      prohibitedPaths: [".env*", "*.key"],
    },
  };

  it("allows repos in the allowed list", () => {
    expect(
      validateGitHubConstraints(baseCap, "get_file", {
        owner: "myorg",
        repo: "api",
        path: "src/index.ts",
      }),
    ).toBeNull();
  });

  it("denies repos not in the allowed list", () => {
    const result = validateGitHubConstraints(baseCap, "get_file", {
      owner: "evil",
      repo: "hack",
      path: "x",
    });
    expect(result).toContain("not in the allowed list");
  });

  it("supports wildcard org patterns in allowedRepos", () => {
    const cap: ConnectorCapability = {
      ...baseCap,
      constraints: { allowedRepos: ["myorg/*"] },
    };
    expect(
      validateGitHubConstraints(cap, "get_file", {
        owner: "myorg",
        repo: "anything",
        path: "x",
      }),
    ).toBeNull();
  });

  it("denies write actions on readOnlyRepos", () => {
    const cap: ConnectorCapability = {
      ...baseCap,
      constraints: {
        allowedRepos: ["myorg/infrastructure"],
        readOnlyRepos: ["myorg/infrastructure"],
      },
    };
    const result = validateGitHubConstraints(cap, "create_pr", {
      owner: "myorg",
      repo: "infrastructure",
    });
    expect(result).toContain("read-only");
  });

  it("allows read actions on readOnlyRepos", () => {
    const cap: ConnectorCapability = {
      ...baseCap,
      constraints: {
        allowedRepos: ["myorg/infrastructure"],
        readOnlyRepos: ["myorg/infrastructure"],
      },
    };
    expect(
      validateGitHubConstraints(cap, "get_file", {
        owner: "myorg",
        repo: "infrastructure",
        path: "x",
      }),
    ).toBeNull();
  });

  it("allows branch names matching branchPattern", () => {
    expect(
      validateGitHubConstraints(baseCap, "create_branch", {
        owner: "myorg",
        repo: "api",
        branchName: "ai/feature-123",
        fromSha: "abc",
      }),
    ).toBeNull();
  });

  it("denies branch names not matching branchPattern", () => {
    const result = validateGitHubConstraints(baseCap, "create_branch", {
      owner: "myorg",
      repo: "api",
      branchName: "main",
      fromSha: "abc",
    });
    expect(result).toContain("does not match required pattern");
  });

  it("denies prohibited file paths", () => {
    const result = validateGitHubConstraints(baseCap, "get_file", {
      owner: "myorg",
      repo: "api",
      path: ".env.production",
    });
    expect(result).toContain("prohibited pattern");
  });

  it("denies when maxFilesChanged is exceeded", () => {
    const result = validateGitHubConstraints(baseCap, "create_pr", {
      owner: "myorg",
      repo: "api",
      filesChanged: 25,
    });
    expect(result).toContain("exceeds maximum");
  });

  it("allows when filesChanged is within limit", () => {
    expect(
      validateGitHubConstraints(baseCap, "create_pr", {
        owner: "myorg",
        repo: "api",
        filesChanged: 10,
      }),
    ).toBeNull();
  });

  it("passes when no constraints are set", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file"],
    };
    expect(
      validateGitHubConstraints(cap, "get_file", {
        owner: "any",
        repo: "thing",
        path: "x",
      }),
    ).toBeNull();
  });
});

describe("GitHub per-action scoping", () => {
  it("blocks action when in blockedActions", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file", "create_pr"],
      constraints: { blockedActions: ["create_pr"] },
    };
    const result = validateGitHubConstraints(cap, "create_pr", {
      owner: "myorg",
      repo: "api",
    });
    expect(result).toContain("blocked by ward");
  });

  it("allows action when not in blockedActions", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file", "create_pr"],
      constraints: { blockedActions: ["create_pr"] },
    };
    expect(
      validateGitHubConstraints(cap, "get_file", {
        owner: "myorg",
        repo: "api",
        path: "src/index.ts",
      }),
    ).toBeNull();
  });

  it("allows only allowedActions when specified", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file", "create_pr", "list_repos"],
      constraints: { allowedActions: ["get_file", "list_repos"] },
    };
    expect(
      validateGitHubConstraints(cap, "get_file", {
        owner: "myorg",
        repo: "api",
        path: "src/index.ts",
      }),
    ).toBeNull();
    const result = validateGitHubConstraints(cap, "create_pr", {
      owner: "myorg",
      repo: "api",
    });
    expect(result).toContain("not in allowed actions");
  });

  it("blockedActions takes priority over allowedActions", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file", "create_pr"],
      constraints: {
        allowedActions: ["get_file", "create_pr"],
        blockedActions: ["create_pr"],
      },
    };
    const result = validateGitHubConstraints(cap, "create_pr", {
      owner: "myorg",
      repo: "api",
    });
    expect(result).toContain("blocked by ward");
  });

  it("works alongside repo-level constraints", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file", "create_pr"],
      constraints: {
        allowedActions: ["get_file", "create_pr"],
        allowedRepos: ["myorg/api"],
      },
    };
    // Action allowed, repo allowed
    expect(
      validateGitHubConstraints(cap, "get_file", {
        owner: "myorg",
        repo: "api",
        path: "src/index.ts",
      }),
    ).toBeNull();
    // Action allowed, repo denied
    const result = validateGitHubConstraints(cap, "get_file", {
      owner: "evil",
      repo: "hack",
      path: "x",
    });
    expect(result).toContain("not in the allowed list");
  });
});

describe("validateShellConstraints", () => {
  it("denies when shell is disabled", () => {
    const shell: ShellPolicy = { enabled: false };
    expect(validateShellConstraints(shell, "ls")).toContain("disabled");
  });

  it("allows when shell is enabled with no restrictions", () => {
    const shell: ShellPolicy = { enabled: true };
    expect(validateShellConstraints(shell, "ls -la")).toBeNull();
  });

  it("denies blocked commands", () => {
    const shell: ShellPolicy = {
      enabled: true,
      blockedCommands: ["rm\\s+-rf", "sudo"],
    };
    expect(validateShellConstraints(shell, "rm -rf /")).toContain("blocked");
    expect(validateShellConstraints(shell, "sudo apt install")).toContain("blocked");
  });

  it("allows non-blocked commands", () => {
    const shell: ShellPolicy = {
      enabled: true,
      blockedCommands: ["rm\\s+-rf"],
    };
    expect(validateShellConstraints(shell, "ls -la")).toBeNull();
  });

  it("enforces allowedCommands allowlist", () => {
    const shell: ShellPolicy = {
      enabled: true,
      allowedCommands: ["^npm test", "^git (log|diff)"],
    };
    expect(validateShellConstraints(shell, "npm test")).toBeNull();
    expect(validateShellConstraints(shell, "git log")).toBeNull();
    expect(validateShellConstraints(shell, "curl http://evil.com")).toContain("does not match");
  });

  it("blockedCommands takes priority over allowedCommands", () => {
    const shell: ShellPolicy = {
      enabled: true,
      allowedCommands: ["^rm"],
      blockedCommands: ["rm\\s+-rf"],
    };
    // rm -rf matches blocked even though rm matches allowed
    expect(validateShellConstraints(shell, "rm -rf /")).toContain("blocked");
    // rm file.txt should be allowed
    expect(validateShellConstraints(shell, "rm file.txt")).toBeNull();
  });

  describe("newline injection detection", () => {
    it("detects blocked pattern on second line (\\n)", () => {
      const shell: ShellPolicy = {
        enabled: true,
        blockedCommands: ["rm\\s+-rf"],
      };
      const result = validateShellConstraints(shell, "echo hello\nrm -rf /");
      expect(result).not.toBeNull();
      expect(result).toContain("blocked");
    });

    it("detects blocked pattern on second line (\\r\\n)", () => {
      const shell: ShellPolicy = {
        enabled: true,
        blockedCommands: ["rm\\s+-rf"],
      };
      const result = validateShellConstraints(shell, "echo hello\r\nrm -rf /");
      expect(result).not.toBeNull();
      expect(result).toContain("blocked");
    });

    it("rejects multiline commands where only first line matches allowedCommands", () => {
      // Attack: inject a disallowed command on the second line while the
      // first line passes the allowedCommands check
      const shell: ShellPolicy = {
        enabled: true,
        allowedCommands: ["^echo"],
      };
      // "echo hello\ncurl evil.com" — the allowlist pattern ^echo matches
      // the start of string but not the second line. Each line should be
      // checked independently.
      const result = validateShellConstraints(shell, "echo hello\ncurl evil.com");
      expect(result).not.toBeNull();
      expect(result).toContain("does not match");
    });

    it("rejects multiline commands with \\r\\n where only first line matches allowedCommands", () => {
      const shell: ShellPolicy = {
        enabled: true,
        allowedCommands: ["^echo"],
      };
      const result = validateShellConstraints(shell, "echo hello\r\ncurl evil.com");
      expect(result).not.toBeNull();
      expect(result).toContain("does not match");
    });

    it("allows multiline commands where every line matches allowedCommands", () => {
      const shell: ShellPolicy = {
        enabled: true,
        allowedCommands: ["^echo", "^ls"],
      };
      const result = validateShellConstraints(shell, "echo hello\nls -la");
      expect(result).toBeNull();
    });
  });

  describe("chaining and control operators", () => {
    it("rejects shell chaining and substitution operators when allowedCommands is set", () => {
      const shell: ShellPolicy = {
        enabled: true,
        allowedCommands: ["^ls", "^echo"],
      };
      expect(validateShellConstraints(shell, "ls; rm -rf /")).toContain("control or chaining");
      expect(validateShellConstraints(shell, "ls && curl evil.com")).toContain(
        "control or chaining",
      );
      expect(validateShellConstraints(shell, "ls | sh")).toContain("control or chaining");
      expect(validateShellConstraints(shell, "echo $(id)")).toContain("control or chaining");
      expect(validateShellConstraints(shell, "echo `id`")).toContain("control or chaining");
      expect(validateShellConstraints(shell, "echo hi > /tmp/out")).toContain(
        "control or chaining",
      );
    });

    it("evaluates chained segments against blockedCommands even without allowedCommands", () => {
      const shell: ShellPolicy = {
        enabled: true,
        blockedCommands: ["^rm\\s+-rf", "^curl\\b"],
      };
      expect(validateShellConstraints(shell, "ls; rm -rf /")).toContain("blocked");
      expect(validateShellConstraints(shell, "ls && curl evil.com")).toContain("blocked");
    });

    it("allows chaining when allowChaining is explicitly true", () => {
      const shell: ShellPolicy = {
        enabled: true,
        allowedCommands: ["^ls"],
        allowChaining: true,
      };
      expect(validateShellConstraints(shell, "ls && echo ok")).toBeNull();
    });
  });
});

describe("validateFilesystemConstraints", () => {
  const baseFs: FilesystemPolicy = {
    root: "/workspace",
    readOnly: false,
    blockedPaths: [".env*", "*.pem", "*.key", ".git/config"],
  };

  it("allows paths within root", () => {
    expect(validateFilesystemConstraints(baseFs, "/workspace/src/index.ts", false)).toBeNull();
  });

  it("denies paths outside root", () => {
    expect(validateFilesystemConstraints(baseFs, "/etc/passwd", false)).toContain(
      "outside the allowed root",
    );
  });

  it("denies path traversal", () => {
    expect(validateFilesystemConstraints(baseFs, "/workspace/../etc/passwd", false)).toContain(
      "path traversal",
    );
  });

  it("denies writes on read-only filesystem", () => {
    const readOnlyFs: FilesystemPolicy = { ...baseFs, readOnly: true };
    expect(validateFilesystemConstraints(readOnlyFs, "/workspace/file.txt", true)).toContain(
      "read-only",
    );
  });

  it("allows reads on read-only filesystem", () => {
    const readOnlyFs: FilesystemPolicy = { ...baseFs, readOnly: true };
    expect(validateFilesystemConstraints(readOnlyFs, "/workspace/file.txt", false)).toBeNull();
  });

  it("denies blocked paths", () => {
    expect(validateFilesystemConstraints(baseFs, "/workspace/.env.local", false)).toContain(
      "blocked pattern",
    );
  });

  it("denies access to .git/config", () => {
    expect(validateFilesystemConstraints(baseFs, "/workspace/.git/config", false)).toContain(
      "blocked pattern",
    );
  });

  it("denies access to key files", () => {
    expect(
      validateFilesystemConstraints(baseFs, "/workspace/secrets/private.pem", false),
    ).toContain("blocked pattern");
  });

  it("allows non-blocked paths", () => {
    expect(validateFilesystemConstraints(baseFs, "/workspace/README.md", false)).toBeNull();
  });

  it("allows the root path itself", () => {
    expect(validateFilesystemConstraints(baseFs, "/workspace", false)).toBeNull();
  });

  it("normalizes dot and duplicate slash segments before matching blockedPaths", () => {
    const sandboxFs: FilesystemPolicy = {
      root: "/sandbox",
      readOnly: false,
      blockedPaths: ["config/secret.json"],
    };
    expect(validateFilesystemConstraints(sandboxFs, "/sandbox/./config/secret.json", false)).toContain(
      "blocked pattern",
    );
    expect(validateFilesystemConstraints(sandboxFs, "/sandbox/config//secret.json", false)).toContain(
      "blocked pattern",
    );
  });

  describe("expanded blocked paths", () => {
    const expandedFs: FilesystemPolicy = {
      root: "/workspace",
      readOnly: false,
      blockedPaths: [
        ".env*",
        "*.pem",
        "*.key",
        ".git/config",
        ".git/hooks/**",
        ".gitconfig",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".npmrc",
        ".yarnrc",
        ".npmrc.yml",
      ],
    };

    it("denies access to .git/hooks scripts", () => {
      expect(
        validateFilesystemConstraints(expandedFs, "/workspace/.git/hooks/pre-commit", false),
      ).toContain("blocked pattern");
    });

    it("denies access to .gitconfig", () => {
      expect(validateFilesystemConstraints(expandedFs, "/workspace/.gitconfig", false)).toContain(
        "blocked pattern",
      );
    });

    it("denies access to .bashrc", () => {
      expect(validateFilesystemConstraints(expandedFs, "/workspace/.bashrc", false)).toContain(
        "blocked pattern",
      );
    });

    it("denies access to .bash_profile", () => {
      expect(
        validateFilesystemConstraints(expandedFs, "/workspace/.bash_profile", false),
      ).toContain("blocked pattern");
    });

    it("denies access to .profile", () => {
      expect(validateFilesystemConstraints(expandedFs, "/workspace/.profile", false)).toContain(
        "blocked pattern",
      );
    });

    it("denies access to .npmrc", () => {
      expect(validateFilesystemConstraints(expandedFs, "/workspace/.npmrc", false)).toContain(
        "blocked pattern",
      );
    });

    it("denies access to .yarnrc", () => {
      expect(validateFilesystemConstraints(expandedFs, "/workspace/.yarnrc", false)).toContain(
        "blocked pattern",
      );
    });

    it("denies access to .npmrc.yml", () => {
      expect(validateFilesystemConstraints(expandedFs, "/workspace/.npmrc.yml", false)).toContain(
        "blocked pattern",
      );
    });

    it("still allows normal paths with expanded blocklist", () => {
      expect(
        validateFilesystemConstraints(expandedFs, "/workspace/src/index.ts", false),
      ).toBeNull();
    });
  });
});

describe("constraint registry", () => {
  it("github validator is registered by default", () => {
    const cap: ConnectorCapability = {
      service: "github",
      actions: ["get_file"],
      constraints: { allowedRepos: ["myorg/api"] },
    };
    expect(
      validateConstraints(cap, "get_file", {
        owner: "evil",
        repo: "hack",
        path: "x",
      }),
    ).toContain("not in the allowed list");
  });

  it("returns null for unregistered services with no constraints", () => {
    const cap: ConnectorCapability = {
      service: "stripe",
      actions: ["create_charge"],
    };
    expect(validateConstraints(cap, "create_charge", {})).toBeNull();
  });

  it("returns null for unregistered services with empty constraints", () => {
    const cap: ConnectorCapability = {
      service: "stripe",
      actions: ["create_charge"],
      constraints: {},
    };
    expect(validateConstraints(cap, "create_charge", {})).toBeNull();
  });

  it("denies unregistered services with non-empty constraints (closed-world)", () => {
    const cap: ConnectorCapability = {
      service: "unregistered-service",
      actions: ["some_action"],
      constraints: { allowedItems: ["item1"] },
    };
    const result = validateConstraints(cap, "some_action", {});
    expect(result).not.toBeNull();
    expect(result).toContain("no validator is registered");
    expect(result).toContain("closed-world");
  });

  it("allows registering custom validators", () => {
    registerConstraintValidator("custom", (_cap, action) => {
      if (action === "forbidden") return "Custom: forbidden action";
      return null;
    });

    const cap: ConnectorCapability = {
      service: "custom",
      actions: ["allowed", "forbidden"],
    };
    expect(validateConstraints(cap, "allowed", {})).toBeNull();
    expect(validateConstraints(cap, "forbidden", {})).toContain("forbidden action");
  });
});
