// The serving Recon process says how people sign in, so one frontend build can be
// reused by every tenant deployment.
import {
  ClerkProvider,
  SignIn,
  SignOutButton,
  SignUp,
  UserButton,
  useAuth,
  useClerk,
  useSession,
  useUser,
} from "@clerk/react";
import { Button, DropdownMenu } from "@flanksource/clicky-ui/components";
import { useEffect, useState, type ReactNode } from "react";
import { App } from "./App";

type OIDCUser = { email: string; name?: string };

type PublicAuthConfig =
  | { enabled: false }
  | { enabled: true; provider: "clerk"; publishableKey: string; organizationId: string }
  | { enabled: true; provider: "oidc"; user?: OIDCUser };

type ConfigState =
  | { phase: "loading" }
  | { phase: "failed"; message: string }
  | { phase: "ready"; config: PublicAuthConfig };

/** Loads the non-secret sign-in settings before Clerk or the application mounts. */
async function loadAuthConfig(): Promise<PublicAuthConfig> {
  const response = await fetch("/api/auth/config");
  if (!response.ok) {
    throw new Error(`GET /api/auth/config failed: ${response.status}`);
  }

  const config = (await response.json()) as {
    enabled?: boolean;
    provider?: string;
    publishableKey?: string;
    organizationId?: string;
    user?: OIDCUser;
  };
  if (config.enabled === false) return { enabled: false };
  if (config.enabled === true && config.provider === "oidc") {
    return { enabled: true, provider: "oidc", user: config.user };
  }
  if (
    config.enabled !== true ||
    config.provider !== "clerk" ||
    typeof config.publishableKey !== "string" ||
    typeof config.organizationId !== "string"
  ) {
    throw new Error("GET /api/auth/config returned an invalid configuration");
  }
  return {
    enabled: true,
    provider: "clerk",
    publishableKey: config.publishableKey,
    organizationId: config.organizationId,
  };
}

/** Selects authenticated or local-only application startup from server config. */
export function AuthenticatedApp() {
  const [state, setState] = useState<ConfigState>({ phase: "loading" });

  useEffect(() => {
    let active = true;
    void loadAuthConfig()
      .then((config) => {
        if (active) setState({ phase: "ready", config });
      })
      .catch((error: unknown) => {
        if (active) {
          setState({
            phase: "failed",
            message: error instanceof Error ? error.message : String(error),
          });
        }
      });
    return () => {
      active = false;
    };
  }, []);

  if (state.phase === "loading") return <FullPageMessage>Loading Recon…</FullPageMessage>;
  if (state.phase === "failed") {
    return (
      <FullPageMessage title="Unable to load authentication configuration">
        {state.message}
      </FullPageMessage>
    );
  }
  if (!state.config.enabled) return <App />;
  if (state.config.provider === "oidc") {
    return state.config.user ? (
      <App accountControl={<OIDCAccount user={state.config.user} />} />
    ) : (
      <OIDCSignIn />
    );
  }

  return (
    <ClerkProvider
      publishableKey={state.config.publishableKey}
      signInUrl="/"
      signUpUrl="/sign-up"
      signInFallbackRedirectUrl="/"
      signUpFallbackRedirectUrl="/"
      afterSignOutUrl="/"
    >
      <TenantGate organizationId={state.config.organizationId} />
    </ClerkProvider>
  );
}

// A button, not a redirect: a browser that refuses the session cookie would go
// between here and the provider forever.
function OIDCSignIn() {
  const page = window.location.pathname + window.location.search;
  return (
    <FullPageMessage
      title="Recon"
      action={
        <Button onClick={() => window.location.assign(`/auth/login?next=${encodeURIComponent(page)}`)}>
          Sign in
        </Button>
      }
    >
      Sign in to access this tenant’s security inventory.
    </FullPageMessage>
  );
}

function OIDCAccount({ user }: { user: OIDCUser }) {
  const [error, setError] = useState<string>();
  const signOut = async () => {
    const response = await fetch("/auth/logout", { method: "POST" });
    if (!response.ok) {
      setError(`Sign-out failed: ${response.status}`);
      return;
    }
    window.location.assign("/");
  };
  return (
    <DropdownMenu label={user.name ?? user.email} role="dialog" menuLabel="Account" variant="ghost">
      {() => (
        <div className="flex flex-col gap-2 px-3 py-1.5 text-sm">
          <span className="text-muted-foreground">{user.email}</span>
          {error && <span role="alert">{error}</span>}
          <Button variant="secondary" onClick={() => void signOut()}>
            Sign out
          </Button>
        </div>
      )}
    </DropdownMenu>
  );
}

function TenantGate({ organizationId }: { organizationId: string }) {
  const { isLoaded, isSignedIn } = useAuth();
  const { session } = useSession();
  const { user } = useUser();
  const pendingOrganizationMember =
    session?.status === "pending" &&
    session.currentTask?.key === "choose-organization" &&
    (user?.organizationMemberships.length ?? 0) > 0;

  if (!isLoaded) return <FullPageMessage>Loading session…</FullPageMessage>;
  if (!isSignedIn && !pendingOrganizationMember) {
    return (
      <main className="flex min-h-full items-center justify-center bg-muted/30 p-6">
        <div className="flex flex-col items-center gap-6">
          <div className="text-center">
            <h1 className="text-2xl font-semibold text-foreground">Recon</h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Sign in to access this tenant’s security inventory.
            </p>
          </div>
          {window.location.pathname === "/sign-up" ? (
            <SignUp routing="hash" />
          ) : (
            <SignIn routing="hash" />
          )}
        </div>
      </main>
    );
  }

  return <OrganizationGate key={session?.id} organizationId={organizationId} />;
}

function OrganizationGate({ organizationId }: { organizationId: string }) {
  const { orgId } = useAuth();
  const clerk = useClerk();
  const [activation, setActivation] = useState<"pending" | "failed">("pending");

  useEffect(() => {
    if (orgId === organizationId || activation === "failed") return;
    let active = true;
    void clerk
      .setActive({ organization: organizationId })
      .catch(() => {
        if (active) setActivation("failed");
      });
    return () => {
      active = false;
    };
  }, [activation, clerk, orgId, organizationId]);

  if (orgId === organizationId) {
    return <App accountControl={<UserButton />} />;
  }
  if (activation === "failed") {
    return (
      <FullPageMessage
        title="You do not have access to this Recon tenant"
        action={
          <SignOutButton>
            <Button variant="secondary">Sign out</Button>
          </SignOutButton>
        }
      >
        Ask the tenant administrator to add your Clerk user to this organization.
      </FullPageMessage>
    );
  }
  return <FullPageMessage>Connecting to tenant…</FullPageMessage>;
}

function FullPageMessage({
  title,
  children,
  action,
}: {
  title?: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <main className="flex h-full items-center justify-center bg-background p-6 text-foreground">
      <div className="flex max-w-md flex-col items-center gap-3 text-center">
        {title && <h1 className="text-xl font-semibold">{title}</h1>}
        <div className="text-sm text-muted-foreground">{children}</div>
        {action}
      </div>
    </main>
  );
}
