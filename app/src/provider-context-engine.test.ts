import { describe, expect, it } from "vitest";
import { resolveProviderContextEngine } from "./TargetView";
import type { Engine } from "./types";

function reading(name: string, field: string): Engine {
  return {
    name,
    options: {
      discriminator: "provider",
      variants: [
        { id: "git-repository", schema: {}, contextSchema: { properties: { [field]: { type: "string" } } } },
      ],
    },
  } as unknown as Engine;
}

describe("resolveProviderContextEngine", () => {
  it("lets engines that declare the same context share a provider", () => {
    const engines = [reading("osv-scanner", "repository"), reading("trivy", "repository")];
    expect(resolveProviderContextEngine(engines, "git-repository").name).toBe("osv-scanner");
  });

  it("names the engines that disagree", () => {
    expect(() =>
      resolveProviderContextEngine([reading("osv-scanner", "repository"), reading("trivy", "url")], "git-repository"),
    ).toThrow("osv-scanner and trivy define different context options");
  });
});
