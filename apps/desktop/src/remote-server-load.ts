import type { StartupAction } from "./local-view.js";

const ELECTRON_LOAD_ERROR_CODE = /\bERR_[A-Z_]+ \(-?\d+\)/u;

export const REMOTE_SERVER_RESPONSE_TIMEOUT_MS = 30_000;

interface RemoteServerStartupError {
  actions: StartupAction[];
  details: string;
  logs: string;
  title: string;
}

export interface LoadRemoteServerPageArgs {
  isCurrent(): boolean;
  loadStartupError(args: RemoteServerStartupError): Promise<void>;
  loadUrl(args: {
    responseTimeoutMs: number | null;
    url: string;
  }): Promise<void>;
  logWarning(message: string): void;
  serverUrl: string;
}

function describeServerUrl(serverUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(serverUrl);
  } catch {
    return "the saved bb server";
  }
  return `the bb server at ${parsed.origin}`;
}

function formatLoadFailure(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return ELECTRON_LOAD_ERROR_CODE.exec(message)?.[0] ?? "the page load failed";
}

export function describeRefusedServer(args: {
  known: boolean;
  serverUrl: string;
}): Pick<RemoteServerStartupError, "actions" | "details" | "title"> {
  const label = describeServerUrl(args.serverUrl);
  return {
    actions: [
      { id: "sign-in-server", label: "Enter a code…" },
      { id: "retry", label: "Try again" },
      { id: "choose-server", label: "Choose server…" },
    ],
    details: args.known
      ? `The computer that answers for ${label} has a different server key, so bb did not connect and sent nothing to it. ` +
        "If bb was reinstalled or moved to another computer, make a new code there in Settings → Devices and enter it here. Otherwise another computer may be answering at this address."
      : `This app doesn't know the server key of ${label} yet, so it did not connect. ` +
        "On the server computer, open Settings → Devices, choose Get a code, and enter the code here.",
    title: args.known
      ? "This is not the bb server you added"
      : "This bb server needs a code",
  };
}

export async function loadRemoteServerPage(
  args: LoadRemoteServerPageArgs,
): Promise<boolean> {
  try {
    await args.loadUrl({
      responseTimeoutMs: REMOTE_SERVER_RESPONSE_TIMEOUT_MS,
      url: args.serverUrl,
    });
    return true;
  } catch (error) {
    if (!args.isCurrent()) {
      return false;
    }
    const label = describeServerUrl(args.serverUrl);
    args.logWarning(
      `[desktop] could not load ${label}: ${formatLoadFailure(error)}`,
    );
    await args.loadStartupError({
      actions: [
        { id: "retry", label: "Try again" },
        { id: "choose-server", label: "Choose server…" },
      ],
      details:
        `${label.charAt(0).toUpperCase()}${label.slice(1)} did not answer. ` +
        "Check that the machine is awake and reachable.",
      logs: "",
      title: "Could not reach this bb server",
    });
    return false;
  }
}
