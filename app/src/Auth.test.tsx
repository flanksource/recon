// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticatedApp } from "./Auth";

vi.mock("./App", () => ({
  App: ({ accountControl }: { accountControl?: React.ReactNode }) => (
    <div>
      <h1>Inventory</h1>
      {accountControl}
    </div>
  ),
}));

function serve(config: unknown, logout = 204) {
  const requests: string[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    requests.push(`${init?.method ?? "GET"} ${String(input)}`);
    return String(input) === "/auth/logout"
      ? new Response(null, { status: logout })
      : new Response(JSON.stringify(config), { status: 200 });
  });
  return requests;
}

describe("OIDC sign-in", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("asks to sign in, and returns to the page that was opened", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { pathname: "/scans", search: "?phase=done", assign });
    serve({ enabled: true, provider: "oidc" });
    render(<AuthenticatedApp />);

    fireEvent.click(await screen.findByRole("button", { name: "Sign in" }));
    expect(assign).toHaveBeenCalledWith("/auth/login?next=%2Fscans%3Fphase%3Ddone");
    expect(screen.queryByText("Inventory")).not.toBeInTheDocument();
  });

  it("shows who is signed in, and signs them out", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { pathname: "/", search: "", assign });
    const requests = serve({ enabled: true, provider: "oidc", user: { email: "ada@example.com", name: "Ada" } });
    render(<AuthenticatedApp />);

    expect(await screen.findByText("Inventory")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Ada" }));
    expect(await screen.findByText("ada@example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/"));
    expect(requests).toContain("POST /auth/logout");
  });

  it("says so when signing out fails", async () => {
    serve({ enabled: true, provider: "oidc", user: { email: "ada@example.com" } }, 403);
    render(<AuthenticatedApp />);

    fireEvent.click(await screen.findByRole("button", { name: "ada@example.com" }));
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Sign-out failed: 403");
  });

  it("opens without sign-in when the server has none", async () => {
    serve({ enabled: false });
    render(<AuthenticatedApp />);
    expect(await screen.findByText("Inventory")).toBeInTheDocument();
  });
});
