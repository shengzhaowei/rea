import { createHash } from "node:crypto";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import { open, stat } from "node:fs/promises";
import { basename, dirname, extname, join } from "node:path";
import {
  withArtifactRegularFile,
  withArtifactFileHandle,
  assertArtifactReadActive,
  mapArtifactFileFailure,
  ArtifactResourceScope,
  ArtifactReaderFailure,
  readArtifactFileChunks,
} from "../resources/index.js";
import {
  NonRegularFileReadError,
  sameRegularFileState,
} from "../filesystem/RegularFile.js";

import type { JsonValue } from "../domain/jsonValue.js";
import {
  AnalysisArtifactChangedError,
  AnalysisAccessDeniedError,
} from "../domain/analysisErrorCore.js";
import {
  WindowsSnapshotCancelledError,
  windowsPrivateRuntime,
} from "../windows/WindowsPrivateRuntime.js";

/** Immutable target copy admitted to one ephemeral Ghidra import. */
export interface GhidraTargetSnapshot {
  readonly path: string;
  readonly sha256: string;
  readonly admission?: JsonValue;
  /** Snapshot path of the declared PDB companion, when one was copied. */
  readonly pdbPath?: string;
}

/** Copy one target and require its bytes to match the parsed target identity. */
export const createGhidraTargetSnapshot = async (
  sourcePath: string,
  runtimeRoot: string,
  expectedSha256: string,
  options: {
    readonly signal?: AbortSignal;
    readonly platform?: NodeJS.Platform;
    readonly resourceScope?: ArtifactResourceScope;
    /**
     * Declared PDB file name from the target's own CodeView record. The
     * same-named file is copied from the target's directory next to the
     * snapshot when present; an absent companion leaves the snapshot
     * unchanged. Never a caller-selected path: only a plain file name.
     */
    readonly pdbFileName?: string;
  } = {},
): Promise<GhidraTargetSnapshot> => {
  if (!/^[a-f0-9]{64}$/u.test(expectedSha256))
    throw new TypeError("Ghidra target SHA-256 commitment is invalid");
  if (
    options.pdbFileName !== undefined &&
    (options.pdbFileName === "" ||
      options.pdbFileName === "." ||
      options.pdbFileName === ".." ||
      /[/\\]/u.test(options.pdbFileName))
  )
    throw new TypeError("Ghidra PDB companion name must be a plain file name");
  const snapshotFileName = ghidraSnapshotFileName(sourcePath, expectedSha256);
  const snapshotPath = join(runtimeRoot, snapshotFileName);
  if ((options.platform ?? HOST_PLATFORM.platform) === "win32") {
    // The native runtime snapshot copies one file; a PDB companion is not
    // copied on win32. The POSIX path below copies it.
    const observed = await windowsPrivateRuntime(runtimeRoot)
      .snapshot(sourcePath, snapshotFileName, options.signal)
      .catch((cause: unknown) => {
        if (cause instanceof WindowsSnapshotCancelledError)
          throw new ArtifactReaderFailure("cancelled", cause.message, {
            cause,
            cancellation: { reason: cause.reason },
          });
        throw cause;
      });
    if (observed.sha256 !== expectedSha256)
      throw new AnalysisArtifactChangedError(
        "open_binary",
        sourcePath,
        `Ghidra target snapshot digest mismatch: expected ${expectedSha256}, observed ${observed.sha256}`,
      );
    return {
      path: snapshotPath,
      sha256: observed.sha256,
      admission: { source: observed.source, snapshot: observed.snapshot },
    };
  }
  const resources = options.resourceScope ?? new ArtifactResourceScope();
  try {
    return await resources.run(async () => {
      const target = await copySnapshotFile(sourcePath, snapshotPath, {
        signal: options.signal,
        resources,
        expectedSha256,
      });
      const pdbPath =
        options.pdbFileName === undefined
          ? undefined
          : await copySnapshotPdb(
              sourcePath,
              runtimeRoot,
              options.pdbFileName,
              { signal: options.signal, resources },
            );
      return {
        path: snapshotPath,
        sha256: target.sha256,
        ...(pdbPath === undefined ? {} : { pdbPath }),
      };
    });
  } catch (cause: unknown) {
    // The private runtime owns partial snapshot entries. Its owner removes the
    // tree after every retained descriptor settles; do not unlink a raw name.
    throw mapArtifactFileFailure(cause, classifySnapshotFailure);
  }
};

/**
 * Copy one regular file into the snapshot root with the same stability and
 * coverage checks as the target copy. An expected digest, when supplied,
 * must match; a companion copy supplies none.
 */
const copySnapshotFile = async (
  sourcePath: string,
  destinationPath: string,
  options: {
    readonly signal: AbortSignal | undefined;
    readonly resources: ArtifactResourceScope;
    readonly expectedSha256?: string;
  },
): Promise<{ readonly path: string; readonly sha256: string }> =>
  withArtifactRegularFile(
    sourcePath,
    options.resources,
    options.signal,
    async ({ handle: source }) => {
      const initial = await source.stat({ bigint: true });
      assertArtifactReadActive(options.signal);
      return await withArtifactFileHandle(
        destinationPath,
        await open(destinationPath, "wx", 0o600),
        options.resources,
        options.signal,
        async (destination) => {
          await destination.chmod(0o600);
          const hash = createHash("sha256");
          const input = readArtifactFileChunks(source, {
            end: initial.size,
            signal: options.signal,
          });
          for await (const chunk of input) {
            assertArtifactReadActive(options.signal);
            // writeFile completes the entire supplied chunk at the current
            // descriptor offset. Only this owner closes either descriptor.
            await destination.writeFile(chunk);
            hash.update(chunk);
            assertArtifactReadActive(options.signal);
          }
          const coverage = input.readCoverage();
          const observed = hash.digest("hex");
          const after = await source.stat({ bigint: true });
          if (
            coverage.kind !== "complete" ||
            coverage.bytes !== initial.size ||
            !sameRegularFileState(initial, after) ||
            (options.expectedSha256 !== undefined &&
              observed !== options.expectedSha256)
          )
            throw new AnalysisArtifactChangedError(
              "open_binary",
              sourcePath,
              options.expectedSha256 === undefined
                ? "Ghidra PDB companion changed during snapshot copy"
                : `Ghidra target snapshot digest or source identity changed: expected ${options.expectedSha256}, observed ${observed}`,
            );
          assertArtifactReadActive(options.signal);
          return { path: destinationPath, sha256: observed };
        },
      );
    },
    "follow",
  );

/**
 * Copy the declared PDB companion next to the snapshot when present. An
 * absent companion is the normal case and leaves the snapshot unchanged;
 * any other failure (an unreadable companion, a changed source) fails the
 * snapshot loudly instead of silently importing without symbols.
 */
const copySnapshotPdb = async (
  sourcePath: string,
  runtimeRoot: string,
  pdbFileName: string,
  options: {
    readonly signal: AbortSignal | undefined;
    readonly resources: ArtifactResourceScope;
  },
): Promise<string | undefined> => {
  const companionPath = join(dirname(sourcePath), pdbFileName);
  try {
    await stat(companionPath);
  } catch (cause: unknown) {
    if (
      cause instanceof Error &&
      "code" in cause &&
      (cause.code === "ENOENT" || cause.code === "ENOTDIR")
    )
      return undefined;
    throw cause;
  }
  const destinationPath = join(runtimeRoot, pdbFileName);
  await copySnapshotFile(companionPath, destinationPath, options);
  return destinationPath;
};

const classifySnapshotFailure = (cause: unknown): unknown => {
  if (cause instanceof NonRegularFileReadError)
    return new AnalysisArtifactChangedError(
      "open_binary",
      cause.path,
      "The selected Ghidra source is no longer a regular file",
      { cause },
    );
  if (!(cause instanceof Error) || !("code" in cause)) return cause;
  const path =
    "path" in cause && typeof cause.path === "string"
      ? cause.path
      : "Ghidra snapshot file";
  if (cause.code === "EACCES" || cause.code === "EPERM")
    return new AnalysisAccessDeniedError("open_binary", path, cause.code, {
      cause,
    });
  if (
    cause.code === "ENOENT" ||
    cause.code === "ENOTDIR" ||
    cause.code === "ELOOP"
  )
    return new AnalysisArtifactChangedError(
      "open_binary",
      path,
      `The selected Ghidra file could not be opened (${cause.code})`,
      { cause },
    );
  return cause;
};

/**
 * Filename Ghidra's loader receives for one immutable snapshot.
 *
 * ComLoader accepts a provider name only when it ends in `.com`. Node's
 * `extname` treats a basename of `.com` as a dotfile with no extension, so
 * that name is preserved explicitly. Selection uses this same filename.
 */
export const ghidraSnapshotFileName = (
  sourcePath: string,
  sha256: string,
): string =>
  `target-${sha256.slice(0, 12)}${ghidraSnapshotExtension(sourcePath)}`;

const ghidraSnapshotExtension = (sourcePath: string): string =>
  /^\.com$/iu.test(basename(sourcePath)) ? ".com" : safeExtension(sourcePath);

const safeExtension = (path: string): string => {
  const extension = extname(path);
  return /^\.[A-Za-z0-9]{1,12}$/u.test(extension) ? extension : ".bin";
};
