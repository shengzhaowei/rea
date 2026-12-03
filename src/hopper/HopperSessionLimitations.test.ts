import { describe, expect, it } from "vitest";

import {
  HOPPER_COMPLETED_ANALYSIS_LIMITATION,
  HOPPER_PREPARED_IMAGE_LIMITATION,
  HOPPER_PRIVATE_COPY_LIMITATION,
  hopperCapabilities,
  hopperSessionLimitations,
} from "./HopperProviderCapabilities.js";
import { hopperExecutionLimitations } from "./HopperProvider.js";

describe("hopper session limitations", () => {
  it("names the completed-analysis base and the loaded-image fact", () => {
    expect(hopperSessionLimitations("executable", false)).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
      HOPPER_PRIVATE_COPY_LIMITATION,
    ]);
    expect(hopperSessionLimitations("executable", true)).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
      HOPPER_PREPARED_IMAGE_LIMITATION,
    ]);
    expect(hopperSessionLimitations("database", false)).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
    ]);
  });

  it("states the completed-analysis base on every operation's capabilities", () => {
    for (const descriptor of hopperCapabilities())
      expect(descriptor.limitations).toContain(
        HOPPER_COMPLETED_ANALYSIS_LIMITATION,
      );
  });

  it("keeps the session entries inline for a small comment result", () => {
    const capabilityLimitations = hopperCapabilities().find(
      (descriptor) => descriptor.operation === "comment",
    )?.limitations;
    if (capabilityLimitations === undefined)
      throw new Error("Expected Hopper comment capabilities");
    const { limitations, sessionLimitations } = hopperExecutionLimitations({
      operation: "comment",
      targetKind: "executable",
      preparedImagePresent: false,
      capabilityLimitations,
    });
    expect(limitations).toEqual([
      HOPPER_PRIVATE_COPY_LIMITATION,
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
    ]);
    expect(sessionLimitations).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
      HOPPER_PRIVATE_COPY_LIMITATION,
    ]);
  });

  it("keeps operation-scoped search caveats out of the session entries", () => {
    const capabilityLimitations = hopperCapabilities().find(
      (descriptor) => descriptor.operation === "search_strings",
    )?.limitations;
    if (capabilityLimitations === undefined)
      throw new Error("Expected Hopper search_strings capabilities");
    expect(capabilityLimitations.length).toBeGreaterThan(1);
    const { limitations, sessionLimitations } = hopperExecutionLimitations({
      operation: "search_strings",
      targetKind: "executable",
      preparedImagePresent: true,
      capabilityLimitations,
    });
    expect(sessionLimitations).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
      HOPPER_PREPARED_IMAGE_LIMITATION,
    ]);
    for (const entry of sessionLimitations)
      expect(limitations).toContain(entry);
    // The regex-worker and string-fragment caveats describe the operation,
    // not the session, so they stay inline on every search result.
    expect(limitations.length).toBeGreaterThan(sessionLimitations.length);
    expect(
      sessionLimitations.some((entry) => entry.includes("regex")),
    ).toBe(false);
  });

  it("keeps read and reference caveats out of the session entries", () => {
    const { limitations, sessionLimitations } = hopperExecutionLimitations({
      operation: "read_bytes",
      targetKind: "executable",
      preparedImagePresent: false,
      capabilityLimitations: [HOPPER_COMPLETED_ANALYSIS_LIMITATION],
    });
    expect(
      limitations.some((entry) => entry.includes("Hopper byte reads stop")),
    ).toBe(true);
    expect(sessionLimitations).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
      HOPPER_PRIVATE_COPY_LIMITATION,
    ]);
    const referenced = hopperExecutionLimitations({
      operation: "procedure_references",
      targetKind: "database",
      preparedImagePresent: false,
      capabilityLimitations: [HOPPER_COMPLETED_ANALYSIS_LIMITATION],
      reconciliationReason: "Reconciled from caller inventories.",
    });
    expect(referenced.limitations[0]).toBe(
      "Reconciled from caller inventories.",
    );
    expect(referenced.sessionLimitations).toEqual([
      HOPPER_COMPLETED_ANALYSIS_LIMITATION,
    ]);
  });

  it("never names a session entry the result does not carry inline", () => {
    const { limitations, sessionLimitations } = hopperExecutionLimitations({
      operation: "comment",
      targetKind: "executable",
      preparedImagePresent: false,
      // No capability descriptor: the completed-analysis base is absent.
      capabilityLimitations: [],
    });
    // The loaded-image fact is still inline, so it stays a session entry;
    // the absent completed-analysis base is not named.
    expect(sessionLimitations).toEqual([HOPPER_PRIVATE_COPY_LIMITATION]);
    expect(limitations).toEqual([HOPPER_PRIVATE_COPY_LIMITATION]);
  });
});
