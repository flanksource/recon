// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ScanDetailView } from "./ScansView";
import type { Finding, Scan } from "./types";

const SCAN: Scan = {
  id: "scan-1",
  name: "Acme perimeter scan",
  engine: "nuclei",
  profile: "safe",
  selector: { hosts: ["app.acme.test"] },
  selectorLabel: "host app.acme.test",
  endpointCount: 101,
  phase: "done",
  startedAt: "2026-08-21T08:00:00Z",
  durationMs: 60_000,
  findings: 101,
  severities: {
    critical: 0,
    high: 101,
    medium: 0,
    low: 0,
    info: 0,
    unknown: 0,
  },
  hosts: ["app.acme.test"],
  resultPath: "/var/lib/recon/results/scan-1",
};

function finding(lineNo: number, values: Partial<Finding> = {}): Finding {
  return {
    scanId: "scan-1",
    lineNo,
    checkId: `shared-template-${lineNo}`,
    finding_info: {
      uid: `shared-template-${lineNo}`,
      title: `Shared finding ${lineNo}`,
    },
    severity_id: 4,
    host: "app.acme.test",
    matchedAt: `https://app.acme.test/${lineNo}`,
    engine: "nuclei",
    tags: ["internet-facing"],
    ...values,
  };
}

function mockRequests(findings: Finding[]) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const path = String(input);
    if (path === "/api/v1/finding?__lookup=filters") {
      return new Response(JSON.stringify({ filters: {} }), { status: 200 });
    }
    if (path === "/api/v1/finding?scan=scan-1&limit=500") {
      return new Response(JSON.stringify({
        data: findings,
        page: { limit: 500, offset: 0, total: findings.length },
      }), { status: 200 });
    }
    if (path === "/api/v1/scan/scan-1") {
      return new Response(JSON.stringify(SCAN), { status: 200 });
    }
    if (path === "/api/scan/scan-1/files/config.json") {
      return new Response(JSON.stringify({ "rate-limit": 50, headless: true }), {
        status: 200,
      });
    }
    throw new Error(`unexpected request: ${path}`);
  });
}

describe("ScanDetailView finding copy action", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/scans/scan-1");
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      value: vi.fn().mockReturnValue({
        matches: false,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      }),
    });
    vi.stubGlobal(
      "IntersectionObserver",
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    Reflect.deleteProperty(navigator, "clipboard");
    window.history.replaceState(null, "", "/");
  });

  it("copies unrevealed findings and then narrows the payload with table search", async () => {
    const findings = Array.from({ length: 101 }, (_, index) =>
      finding(index + 1),
    );
    findings[100] = finding(101, {
      checkId: "tail-only-template",
      finding_info: { uid: "tail-only-template", title: "Tail-only finding" },
    });
    mockRequests(findings);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    render(
      <ScanDetailView id="scan-1" onBack={vi.fn()} onOpenPlayground={vi.fn()} />,
    );

    const copy = await screen.findByRole("button", {
      name: "Copy visible findings for an LLM",
    });
    await waitFor(() => expect(copy).toBeEnabled());
    fireEvent.click(copy);

    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(writeText.mock.calls[0][0]).toContain("Tail-only finding");
    expect(writeText.mock.calls[0][0]).toContain('"rate-limit": 50');

    expect(screen.queryAllByText("Shared finding 1")).not.toHaveLength(0);
    fireEvent.change(
      screen.getByPlaceholderText("Search findings, hosts, templates…"),
      { target: { value: "tail-only-template" } },
    );
    // The search box applies its query after clicky-ui's 500ms input debounce,
    // so wait for the narrowed table rather than racing it.
    await waitFor(
      () => expect(screen.queryAllByText("Shared finding 1")).toHaveLength(0),
      { timeout: 3000 },
    );
    expect(screen.getAllByText("Tail-only finding")).not.toHaveLength(0);
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Copy visible findings for an LLM",
      }),
    );

    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(2));
    expect(writeText.mock.calls[1][0]).toContain("Visible findings: 1");
    expect(writeText.mock.calls[1][0]).toContain("Tail-only finding");
    expect(writeText.mock.calls[1][0]).not.toContain("Shared finding 1\n");
  });

  it("surfaces a rejected clipboard write", async () => {
    mockRequests([finding(1)]);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: vi.fn().mockRejectedValue(new Error("clipboard denied")),
      },
    });

    render(
      <ScanDetailView id="scan-1" onBack={vi.fn()} onOpenPlayground={vi.fn()} />,
    );

    const copy = await screen.findByRole("button", {
      name: "Copy visible findings for an LLM",
    });
    await waitFor(() => expect(copy).toBeEnabled());
    fireEvent.click(copy);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "clipboard denied",
    );
    expect(screen.getByRole("button", { name: "Copy failed" })).toBeEnabled();
  });
});
