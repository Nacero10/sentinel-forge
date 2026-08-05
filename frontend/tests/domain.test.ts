import { describe, expect, it } from "vitest";
import { formatToolValue } from "../src/lib/tool-results";

import {
  buildIntersection,
  classifyThreatScore,
  isPortableExecutable,
  normalizeProgressEvent,
} from "../src/lib/domain";

describe("malware analysis domain helpers", () => {
  it("accepts a PE file only when the MZ signature is present", () => {
    expect(isPortableExecutable(new Uint8Array([0x4d, 0x5a, 0x90]))).toBe(true);
    expect(isPortableExecutable(new Uint8Array([0x50, 0x4b, 0x03]))).toBe(false);
  });

  it("maps threat scores to stable semantic severity labels", () => {
    expect(classifyThreatScore(12)).toBe("safe");
    expect(classifyThreatScore(45)).toBe("suspicious");
    expect(classifyThreatScore(78)).toBe("malicious");
    expect(classifyThreatScore(96)).toBe("critical");
  });

  it("builds a unique shared IOC intersection", () => {
    expect(
      buildIntersection([
        ["198.51.100.42", "evil.example", "evil.example"],
        ["evil.example", "203.0.113.8"],
      ]),
    ).toEqual(["evil.example"]);
  });

  it("normalizes server progress into a bounded UI event", () => {
    expect(
      normalizeProgressEvent({
        analysis_id: "a-1",
        file_index: 3,
        total_files: 10,
        progress: 140,
        tool: "capa",
        status: "running",
        message: "Running CAPA",
      }),
    ).toMatchObject({ progress: 100, fileLabel: "File 3/10", toolLabel: "CAPA" });
  });
});

describe("tool result formatting", () => {
  it("renders nested CLI JSON instead of object placeholders", () => {
    expect(formatToolValue({ detects: [{ filetype: "PE64" }] })).toContain('"filetype": "PE64"');
    expect(formatToolValue({ detects: [] })).not.toBe("[object Object]");
  });
});
