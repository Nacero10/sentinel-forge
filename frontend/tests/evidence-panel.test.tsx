import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { EvidencePanel } from "../src/components/EvidencePanel";

describe("EvidencePanel", () => {
  it("renders correlated capabilities, protection detections, and limitations", () => {
    render(
      <EvidencePanel
        capabilities={[{ name: "inject process", namespace: "host-interaction/process/inject", scope: "function", match_count: 2, locations: ["0x401000"], authors: [], references: [], attack: [], mbc: [] }]}
        detections={[{ filetype: "PE64", type: "Packer", name: "UPX", version: "4.2", info: "NRV", offset: "0", size: "29184", file_part: "Header", suspicious: true }]}
        correlations={[{ type: "process_injection", confidence: 0.9, evidence: ["CAPA mapped Process Injection", "FLOSS recovered an API"] }]}
        limitations={["YARA was unavailable"]}
        peHeaders={{ machine: "AMD64", entry_point: "0x140001000" }}
        overlay={{ present: true, offset: 24000, size: 5184 }}
      />,
    );

    expect(screen.getByText("inject process")).toBeTruthy();
    expect(screen.getByText("UPX 4.2")).toBeTruthy();
    expect(screen.getByText("Process injection")).toBeTruthy();
    expect(screen.getByText(/YARA was unavailable/)).toBeTruthy();
    expect(screen.getByText("AMD64")).toBeTruthy();
  });
});
