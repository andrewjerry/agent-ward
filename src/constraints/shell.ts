import type { ShellPolicy } from "../schema.js";

/**
 * Shell control and chaining operators disallowed by default when enforcing
 * allowedCommands (unless `allowChaining: true` is explicitly set).
 */
const SHELL_CONTROL_OPERATOR_RE = /;|&&|\|\||\|`|`|\$\(|<|>|\||&/;

/**
 * Split a line into segments separated by shell chaining/redirection operators
 * so each segment is independently checked against blockedCommands.
 */
function splitChainedSegments(line: string): string[] {
  return line
    .split(/&&|\|\||[;|&<>]/)
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0);
}

/**
 * Split a command string into individual lines for per-line validation.
 * Handles \n, \r\n, and \r line endings. Filters out empty lines.
 */
function splitCommandLines(command: string): string[] {
  return command.split(/\r?\n|\r/).filter((line) => line.trim().length > 0);
}

function matchesPattern(pattern: string, target: string): boolean {
  try {
    const regex = new RegExp(pattern);
    return regex.test(target);
  } catch {
    // Invalid regex in config - treat as literal match
    return target.includes(pattern);
  }
}

/**
 * Validate a shell command against the ward's shell policy.
 * Returns null if allowed, or a reason string if denied.
 *
 * Security notes:
 * - Multiline commands are split into individual lines and each line is checked
 *   independently to prevent newline injection bypasses.
 * - Unless `allowChaining: true`, chained segments are also evaluated against
 *   `blockedCommands`, and shell control/chaining operators (`;`, `&&`, `||`,
 *   `|`, `` ` ``, `$(`, `<`, `>`, `&`) are rejected when `allowedCommands` is set.
 */
export function validateShellConstraints(shell: ShellPolicy, command: string): string | null {
  if (!shell.enabled) {
    return "Shell access is disabled by ward policy";
  }

  const allowChaining = shell.allowChaining === true;
  const lines = splitCommandLines(command);

  // Check blockedCommands (defense-in-depth denylist)
  if (shell.blockedCommands) {
    for (const pattern of shell.blockedCommands) {
      for (const line of lines) {
        if (matchesPattern(pattern, line)) {
          return `Command matches blocked pattern: ${pattern}`;
        }
        if (!allowChaining) {
          for (const segment of splitChainedSegments(line)) {
            if (matchesPattern(pattern, segment)) {
              return `Command matches blocked pattern: ${pattern}`;
            }
          }
        }
      }
    }
  }

  // Check allowedCommands (allowlist - if specified, EVERY line must match at least one pattern)
  if (shell.allowedCommands && shell.allowedCommands.length > 0) {
    for (const line of lines) {
      if (!allowChaining && SHELL_CONTROL_OPERATOR_RE.test(line)) {
        return "Shell command contains disallowed control or chaining operator";
      }

      let lineMatched = false;
      for (const pattern of shell.allowedCommands) {
        if (matchesPattern(pattern, line)) {
          lineMatched = true;
          break;
        }
      }
      if (!lineMatched) {
        return `Command does not match any allowed pattern: [${shell.allowedCommands.join(", ")}]`;
      }
    }
  }

  return null;
}
