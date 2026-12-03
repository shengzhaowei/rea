import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { afterAll, expect, it } from "vitest";

import { parseEvidence } from "../../../src/domain/evidence.js";
import { ok } from "../../../src/domain/result.js";
import { createAnalysisExecution } from "../../../src/ports/AnalysisProvider.js";
import { createServer } from "../../../src/server/createServer.js";
import { BinarySession } from "../../../src/application/binary/BinarySession.js";
import { InvestigationRecords } from "../../../src/application/investigation/InvestigationRecords.js";
import type { AnalysisClient } from "../../../src/ports/AnalysisProvider.js";
import type { Evidence } from "../../../src/domain/evidence.js";
import { hopperSessionLimitations } from "../../../src/hopper/HopperProviderCapabilities.js";
import { IDA_LIMITATIONS } from "../../../src/ida/IdaProviderCapabilities.js";
import { createFixtureProviderIdentity } from "../../fixtures/analysisExecution.js";
import { createTestProviderRouter } from "../../fixtures/binarySession.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";

const validation = createMcpSchemaValidation();
afterAll(() => validation.clear());

const provider = createFixtureProviderIdentity();
const CALL = "Fixture call limitation: static observations only.";

const instruction = (address: string) => ({
  address,
  status: "data",
  procedure: null,
  architecture: "fixture",
  mode: "fixture",
  bytes: null,
  length: null,
  mnemonic: null,
  raw_disassembly: null,
  operands: [],
  flow: {
    kind: "unavailable",
    conditional: false,
    computed: false,
    direct_destinations: [],
  },
  references: [],
  limitations: [],
});

const clientFor =
  (session: readonly string[]): (() => AnalysisClient) =>
  () => ({
    execute: async (_operation, parameters) =>
      ok(
        createAnalysisExecution(
          instruction(String((parameters as { address: string }).address)),
          provider,
          { limitations: [CALL, ...session], sessionLimitations: session },
        ),
      ),
    close: async () => ok(null),
  });

const replyLimitationsBytes = (evidence: Evidence): number =>
  Buffer.byteLength(JSON.stringify(evidence.limitations));

const runTwoCalls = async (
  sessionEntries: readonly string[],
  delivery: "inline" | "reference",
): Promise<{
  readonly first: Evidence;
  readonly second: Evidence;
  readonly secondBytes: number;
}> => {
  const session = new BinarySession(
    createTestProviderRouter(clientFor(sessionEntries)),
    new InvestigationRecords(),
    undefined,
    delivery,
  );
  const server = createServer({ kind: "session", session });
  const mcp = new Client(
    { name: "hopper-ida-session-limitations", version: "1" },
    { jsonSchemaValidator: validation },
  );
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  try {
    await server.connect(serverTransport);
    await mcp.connect(clientTransport);
    const opened = await mcp.callTool({
      name: "open_binary",
      arguments: { path: process.execPath },
    });
    expect(opened.isError, JSON.stringify(opened.content)).not.toBe(true);
    const read = async (address: string) => {
      const response = await mcp.callTool({
        name: "inspect_native_instruction",
        arguments: { address },
      });
      expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
      const evidence = parseEvidence(response.structuredContent);
      return {
        evidence,
        bytes: Buffer.byteLength(JSON.stringify(response.structuredContent)),
      };
    };
    const first = await read("0x1000");
    const second = await read("0x1004");
    return { first: first.evidence, second: second.evidence, secondBytes: second.bytes };
  } finally {
    await mcp.close();
    await server.close();
    await session.close();
  }
};

const expectReferenced = (
  result: Evidence,
  sessionEntries: readonly string[],
  context: string,
): void => {
  expect(result.limitations).toHaveLength(2);
  expect(result.limitations[0]).toBe(CALL);
  expect(result.limitations[1]).toContain(context);
  for (const entry of sessionEntries)
    expect(result.limitations.join("\n")).not.toContain(entry);
  expect(result.evidence_links).toEqual([context]);
};

it.each([
  {
    name: "hopper",
    session: hopperSessionLimitations("executable", false),
    minSavedBytes: 50,
  },
  {
    name: "ida",
    session: [...IDA_LIMITATIONS],
    minSavedBytes: 800,
  },
])(
  "states $name session limitations once and shrinks later replies",
  async ({ session, minSavedBytes }) => {
    const referenced = await runTwoCalls(session, "reference");
    const inline = await runTwoCalls(session, "inline");
    const [context] = referenced.first.evidence_links;
    if (context === undefined) throw new Error("Missing session context link");
    for (const result of [referenced.first, referenced.second])
      expectReferenced(result, session, context);
    expect(referenced.second.evidence_links).toEqual(
      referenced.first.evidence_links,
    );
    // The repeated session text leaves every later inline result: the
    // limitations array alone shrinks by the measured margin. (The whole
    // reply also gains the short context link, so its net saving is
    // smaller; the session text is stated once in the retained record.)
    expect(
      replyLimitationsBytes(inline.second) -
        replyLimitationsBytes(referenced.second),
    ).toBeGreaterThanOrEqual(minSavedBytes);
    // The referenced text stays reachable through the session ledger.
    expect(referenced.secondBytes).toBeGreaterThan(0);
  },
);

it("keeps hopper session limitations inline in a one-call session", async () => {
  const session = hopperSessionLimitations("executable", false);
  const { first, second } = await runTwoCalls(session, "inline");
  for (const result of [first, second]) {
    expect(result.limitations).toEqual([CALL, ...session]);
    expect(result.evidence_links).toEqual([]);
  }
});
