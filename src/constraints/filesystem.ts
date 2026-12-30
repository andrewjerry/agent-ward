import type { FilesystemPolicy } from "../schema.js";

/**
 * Validate a filesystem path against the ward's filesystem policy.
 * Returns null if allowed, or a reason string if denied.
 *
 * NOTE: This function validates logical paths only (string comparison).
 * The caller is responsible for resolving symlinks (e.g., via realpathSync)
 * and re-checking the resolved path before granting actual filesystem access.
 */
export function validateFilesystemConstraints(
  filesystem: FilesystemPolicy,
  filePath: string,
  isWrite: boolean,
): string | null {
  // Normalize paths: strip trailing slashes for consistency
  const normalizedRoot = filesystem.root.replace(/\/+$/, "");
  const normalizedPath = filePath.replace(/\/+$/, "");

  // Check path is within the allowed root
  if (!normalizedPath.startsWith(normalizedRoot + "/") && normalizedPath !== normalizedRoot) {
    return `Path "${filePath}" is outside the allowed root: ${filesystem.root}`;
  }

  // Check for path traversal attempts
  if (filePath.includes("..")) {
    return `Path "${filePath}" contains path traversal (..)`;
  }

  // Check read-only mode
  if (filesystem.readOnly && isWrite) {
    return `Filesystem is read-only; write operations are not permitted`;
  }

  // Check blocked paths
  if (filesystem.blockedPaths) {
    // Get relative path from root for matching
    const relativePath = normalizedPath.slice(normalizedRoot.length + 1);
    const basename = relativePath.split("/").pop() ?? relativePath;

    for (const pattern of filesystem.blockedPaths) {
      const regex = globToRegex(pattern);
      // Match against both the full relative path and the basename
      if (regex.test(relativePath) || regex.test(basename)) {
        return `Path "${filePath}" matches blocked pattern: ${pattern}`;
      }
    }
  }

  return null;
}

/**
 * Convert a simple glob pattern to a RegExp.
 * Supports * (any chars except /) and ** (any chars including /).
 */
function globToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "{{GLOBSTAR}}")
    .replace(/\*/g, "[^/]*")
    .replace(/\{\{GLOBSTAR\}\}/g, ".*");
  return new RegExp(`^${escaped}$`);
}
