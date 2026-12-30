import type { ShellPolicy } from "../schema.js";

/**
 * Split a command string into individual lines for per-line validation.
 * Handles \n, \r\n, and \r line endings. Filters out empty lines.
 */
function splitCommandLines(command: string): string[] {
  return command.split(/\r?\n|\r/).filter((line) => line.trim().length > 0);
}

/**
 * Validate a shell command against the ward's shell policy.
 * Returns null if allowed, or a reason string if denied.
 *
 * Security note: multiline commands are split into individual lines and
 * each line is checked against blocked/allowed patterns independently.
 * This prevents newline injection attacks where a blocked or disallowed
 * command is hidden on a subsequent line.
 */
export function validateShellConstraints(shell: ShellPolicy, command: string): string | null {
  if (!shell.enabled) {
    return "Shell access is disabled by ward policy";
  }

  const lines = splitCommandLines(command);

  // Check blockedCommands (defense-in-depth denylist)
  // Each line is checked individually to prevent newline injection bypasses.
  if (shell.blockedCommands) {
    for (const pattern of shell.blockedCommands) {
      for (const line of lines) {
        try {
          const regex = new RegExp(pattern);
          if (regex.test(line)) {
            return `Command matches blocked pattern: ${pattern}`;
          }
        } catch {
          // Invalid regex in config — treat as literal match
          if (line.includes(pattern)) {
            return `Command matches blocked pattern: ${pattern}`;
          }
        }
      }
    }
  }

  // Check allowedCommands (allowlist — if specified, EVERY line must match at least one pattern)
  // This prevents newline injection where the first line passes but subsequent lines don't.
  if (shell.allowedCommands && shell.allowedCommands.length > 0) {
    for (const line of lines) {
      let lineMatched = false;
      for (const pattern of shell.allowedCommands) {
        try {
          const regex = new RegExp(pattern);
          if (regex.test(line)) {
            lineMatched = true;
            break;
          }
        } catch {
          if (line.includes(pattern)) {
            lineMatched = true;
            break;
          }
        }
      }
      if (!lineMatched) {
        return `Command does not match any allowed pattern: [${shell.allowedCommands.join(", ")}]`;
      }
    }
  }

  return null;
}
