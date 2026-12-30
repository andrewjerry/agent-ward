import { posix } from "node:path";
import type { FilesystemPolicy } from "../schema.js";

function normalizePosixPath(p: string): string {
  const normalized = posix.normalize(p);
  if (normalized.length > 1) {
    return normalized.replace(/\/+$/, "");
  }
  return normalized;
}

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
  // Check for path traversal attempts before normalizing away '..' segments
  if (filePath.includes("..")) {
    return `Path "${filePath}" contains path traversal (..)`;
  }

  // Normalize both root and target paths so './' and '//' cannot bypass blockedPaths
  const normalizedRoot = normalizePosixPath(filesystem.root);
  const normalizedPath = normalizePosixPath(filePath);

  // Check path is within the allowed root
  if (!normalizedPath.startsWith(normalizedRoot + "/") && normalizedPath !== normalizedRoot) {
    return `Path "${filePath}" is outside the allowed root: ${filesystem.root}`;
  }

  // Check read-only mode
  if (filesystem.readOnly && isWrite) {
    return `Filesystem is read-only; write operations are not permitted`;
  }

  // Check blocked paths
  if (filesystem.blockedPaths) {
    // Get relative path from root for matching
    const rootPrefix = normalizedRoot === "/" ? "/" : normalizedRoot + "/";
    const relativePath =
      normalizedPath === normalizedRoot ? "" : normalizedPath.slice(rootPrefix.length);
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
