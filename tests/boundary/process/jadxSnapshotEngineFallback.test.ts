import { fileURLToPath } from "node:url";
import { expect, it as test } from "vitest";
import { AndroidAnalysisService } from "../../../src/application/android/AndroidAnalysisService.js";
import { JadxProvider } from "../../../src/android/JadxProvider.js";
import type { JadxLauncher } from "../../../src/android/JadxMcpTransport.js";
import { spawnOwnedProviderProcess } from "../../../src/process/ProviderProcess.js";
import { createJadxProtocolFixture as setup } from "../../fixtures/android/jadx.js";
import { expectProviderLaunchCleanup } from "../../support/process/expectProviderLaunchCleanup.js";

// The fallback is platform-agnostic: it triggers when the bridge process is
// alive but never answers, not on a Windows check, so the plumbing is
// verified on Linux with a fake JVM. The Windows stall itself — a bridge JVM
// that never answers from the snapshot engine.jar (issue #8499) — is NOT
// reproduced here. The two stall tests below wait out the real 30-second
// connect timeout against a silent process, which is the issue's exact
// symptom; a fast-exiting fake would record a process exit instead and must
// not trigger the fallback (that case is covered by the startup suite).
const it = test.skipIf(process.platform === "win32");

const fixtureScript = fileURLToPath(
  new URL("../../fixtures/android/jadx-mcp.mjs", import.meta.url),
);

type LaunchBehavior = "serve" | "silent" | "exit";

interface LaunchRecord {
  readonly classPath: string;
  readonly pid: number | undefined;
  readonly cwd: string | undefined;
}

/**
 * Launch the JADX protocol fake per class path: "serve" answers it,
 * "silent" stays alive without ever answering (the connect times out after
 * 30 seconds with no observed transport failure), "exit" dies at once
 * (the transport observes the exit with its diagnostics).
 */
const createEngineGatedLauncher = (
  launches: LaunchRecord[],
  behaviorFor: (classPath: string) => LaunchBehavior,
  mode = "normal",
): JadxLauncher => {
  return async (options) => {
    const args = options.arguments ?? [];
    const classPathIndex = args.indexOf("--class-path");
    const classPath =
      classPathIndex >= 0 ? String(args[classPathIndex + 1] ?? "") : "";
    const behavior = behaviorFor(classPath);
    const spawned = await spawnOwnedProviderProcess({
      ...options,
      command: process.execPath,
      arguments:
        behavior === "serve"
          ? [fixtureScript]
          : behavior === "silent"
            ? ["-e", "setTimeout(() => {}, 120000)"]
            : ["-e", "process.exit(1)"],
      expectedCommand: process.execPath,
      env: {
        ...options.env,
        REA_FAKE_JADX_MODE: mode,
      },
    });
    launches.push({
      classPath,
      pid: spawned.process.pid,
      cwd: options.cwd,
    });
    return spawned;
  };
};

it(
  "retries the original engine file when the snapshot engine never answers",
  { tags: ["long-running"] },
  async () => {
    const { apk, jar, environment } = await setup();
    const launches: LaunchRecord[] = [];
    const provider = new JadxProvider(
      environment,
      createEngineGatedLauncher(launches, (classPath) =>
        classPath.endsWith("engine.jar") ? "silent" : "serve",
      ),
    );
    const service = new AndroidAnalysisService(provider);
    try {
      const result = await service.execute("inspect_android_package", {
        path: apk,
      });
      expect(result.ok).toBe(true);
      if (!result.ok) throw result.error;
      expect(launches).toHaveLength(2);
      expect(launches[0]?.classPath).toContain("engine.jar");
      expect(launches[1]?.classPath).toBe(jar);
      expect(
        result.value.limitations.some((limitation) =>
          limitation.includes(
            "did not answer from the workspace snapshot engine",
          ),
        ),
      ).toBe(true);
      expect(
        result.value.limitations.some((limitation) => limitation.includes(jar)),
      ).toBe(true);
    } finally {
      await provider.close();
      await expectProviderLaunchCleanup(launches);
    }
  },
);

it(
  "does not retry a third time when the original engine also fails",
  { tags: ["long-running"] },
  async () => {
    const { apk, environment } = await setup();
    const launches: LaunchRecord[] = [];
    const provider = new JadxProvider(
      environment,
      createEngineGatedLauncher(launches, (classPath) =>
        classPath.endsWith("engine.jar") ? "silent" : "exit",
      ),
    );
    const service = new AndroidAnalysisService(provider);
    try {
      const result = await service.execute("inspect_android_package", {
        path: apk,
      });
      expect(result.ok).toBe(false);
      expect(launches).toHaveLength(2);
      if (result.ok) throw new Error("Expected the startup failure");
      expect(result.error.message).toContain(
        "Java could not start REA's Android bridge",
      );
    } finally {
      await provider.close();
      await expectProviderLaunchCleanup(launches);
    }
  },
);

it("does not retry once the bridge has connected", async () => {
  const { apk, environment } = await setup("rpc-disconnect");
  const launches: LaunchRecord[] = [];
  const provider = new JadxProvider(
    environment,
    createEngineGatedLauncher(launches, () => "serve", "rpc-disconnect"),
  );
  const service = new AndroidAnalysisService(provider);
  try {
    const result = await service.execute("inspect_android_package", {
      path: apk,
    });
    expect(result.ok).toBe(false);
    expect(launches).toHaveLength(1);
  } finally {
    await provider.close();
    await expectProviderLaunchCleanup(launches);
  }
});
