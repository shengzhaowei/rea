import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { createTestTempDirectory } from "../../../fixtures/temporaryDirectory.js";

import { createGhidraTargetSnapshot } from "../../../../src/ghidra/GhidraTargetSnapshot.js";

describe("Ghidra target snapshot", () => {
  it("uses the selected installation platform instead of the ambient host", async () => {
    const root = await createTestTempDirectory("rea-ghidra-platform-");
    const source = join(root, "source.exe");
    const bytes = Buffer.from("platform fixture");
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    await writeFile(source, bytes);
    const snapshot = await createGhidraTargetSnapshot(source, root, sha256, {
      platform: "linux",
    });
    expect(snapshot.admission).toBeUndefined();
    expect(Buffer.compare(await readFile(snapshot.path), bytes)).toBe(0);
    await expect(
      createGhidraTargetSnapshot(source, root, sha256, { platform: "linux" }),
    ).rejects.toMatchObject({ code: "EEXIST" });
    expect(Buffer.compare(await readFile(snapshot.path), bytes)).toBe(0);
    await expect(
      createGhidraTargetSnapshot(source, root, sha256, { platform: "win32" }),
    ).rejects.toThrow(/No native private runtime owns/u);
  });

  it("preserves a dotfile named .com so ComLoader sees that extension", async () => {
    const root = await createTestTempDirectory("rea-ghidra-hidden-com-");
    const source = join(root, ".com");
    const bytes = Buffer.from("hidden com");
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    await writeFile(source, bytes);
    const snapshot = await createGhidraTargetSnapshot(source, root, sha256, {
      platform: "linux",
    });
    expect(snapshot.path.endsWith(`target-${sha256.slice(0, 12)}.com`)).toBe(
      true,
    );
  });

  it("copies the declared PDB companion next to the snapshot", async () => {
    const sourceDir = await createTestTempDirectory("rea-ghidra-pdb-source-");
    const runtimeRoot = await createTestTempDirectory(
      "rea-ghidra-pdb-runtime-",
    );
    const source = join(sourceDir, "source.exe");
    const bytes = Buffer.from("pdb fixture");
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    await writeFile(source, bytes);
    const pdbBytes = Buffer.from("pdb bytes");
    await writeFile(join(sourceDir, "source.pdb"), pdbBytes);
    const snapshot = await createGhidraTargetSnapshot(
      source,
      runtimeRoot,
      sha256,
      { platform: "linux", pdbFileName: "source.pdb" },
    );
    expect(snapshot.pdbPath).toBe(join(runtimeRoot, "source.pdb"));
    expect(Buffer.compare(await readFile(snapshot.pdbPath!), pdbBytes)).toBe(
      0,
    );
    expect(Buffer.compare(await readFile(snapshot.path), bytes)).toBe(0);
  });

  it("leaves the snapshot unchanged when the declared PDB companion is absent", async () => {
    const sourceDir = await createTestTempDirectory(
      "rea-ghidra-pdb-absent-source-",
    );
    const runtimeRoot = await createTestTempDirectory(
      "rea-ghidra-pdb-absent-runtime-",
    );
    const source = join(sourceDir, "source.exe");
    const bytes = Buffer.from("pdb absent fixture");
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    await writeFile(source, bytes);
    const snapshot = await createGhidraTargetSnapshot(
      source,
      runtimeRoot,
      sha256,
      { platform: "linux", pdbFileName: "source.pdb" },
    );
    expect(snapshot.pdbPath).toBeUndefined();
    expect(Buffer.compare(await readFile(snapshot.path), bytes)).toBe(0);
  });

  it.each(["../evil.pdb", "sub/source.pdb", "", ".", ".."])(
    "rejects a non-plain PDB companion name %j",
    async (pdbFileName) => {
      const root = await createTestTempDirectory("rea-ghidra-pdb-name-");
      const source = join(root, "source.exe");
      const bytes = Buffer.from("pdb name fixture");
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      await writeFile(source, bytes);
      await expect(
        createGhidraTargetSnapshot(source, root, sha256, {
          platform: "linux",
          pdbFileName,
        }),
      ).rejects.toThrow(TypeError);
    },
  );

  it("still verifies the target digest before copying the PDB companion", async () => {
    const sourceDir = await createTestTempDirectory(
      "rea-ghidra-pdb-digest-source-",
    );
    const runtimeRoot = await createTestTempDirectory(
      "rea-ghidra-pdb-digest-runtime-",
    );
    const source = join(sourceDir, "source.exe");
    await writeFile(source, Buffer.from("pdb digest fixture"));
    await writeFile(join(sourceDir, "source.pdb"), Buffer.from("pdb bytes"));
    await expect(
      createGhidraTargetSnapshot(source, runtimeRoot, "0".repeat(64), {
        platform: "linux",
        pdbFileName: "source.pdb",
      }),
    ).rejects.toThrow(/digest or source identity changed/u);
  });
});
