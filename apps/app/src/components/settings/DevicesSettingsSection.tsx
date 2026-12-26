import type {
  AccessCredential,
  AccessPairing,
  SetRequireSignInResponse,
} from "@bb/sdk/browser";
import {
  formatAppPairingLink,
  formatPairingLink,
  pairingLinkTarget,
  type PairingLinkTarget,
} from "@bb/config/server-key-pin";
import { ACCESS_SIGN_IN_THIS_DEVICE_FIRST_ERROR_CODE } from "@bb/server-contract";
import { Button } from "@bb/shared-ui/button";
import { Icon } from "@bb/shared-ui/icon";
import { Pill } from "@bb/shared-ui/pill";
import { Switch } from "@bb/shared-ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@bb/shared-ui/toggle-group";
import { cn } from "@bb/shared-ui/lib/utils";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { redeemPairingCode } from "@/components/access/redeem-pairing";
import { CopyButton } from "@/components/ui/copy-button";
import {
  SettingsRow,
  SettingsRowList,
  SettingsSection,
  SettingsWithControl,
} from "@bb/shared-ui/settings-section";
import { getHttpErrorMessage, asHttpError } from "@/lib/http-error";
import {
  isLoopbackUrl,
  isTrustedPageConnection,
} from "@/lib/loopback-hostname";
import { formatRelativeTime } from "@/lib/relative-time";
import {
  accessCredentialsQueryKey,
  invalidateAccessCredentials,
} from "@/hooks/cache-owners/access-credentials-cache-owner";
import { writeCachedRequireSignIn } from "@/hooks/cache-owners/system-config-cache-owner";
import { useSystemConfig } from "@/hooks/queries/system-queries";
import { getBbDesktopInfo } from "@/lib/bb-desktop";
import { sdk } from "@/lib/sdk";

function errorText(error: unknown): string {
  const httpError = asHttpError(error);
  return (
    (httpError === null ? null : getHttpErrorMessage(httpError)) ??
    "Request failed."
  );
}

async function changeRequireSignIn(
  enabled: boolean,
): Promise<SetRequireSignInResponse> {
  try {
    return await sdk.experimental_access.setRequireSignIn({ enabled });
  } catch (error) {
    if (
      asHttpError(error)?.code !== ACCESS_SIGN_IN_THIS_DEVICE_FIRST_ERROR_CODE
    ) {
      throw error;
    }
  }
  const pairing = await sdk.experimental_access.createPairing();
  await redeemPairingCode(pairing.code, getBbDesktopInfo());
  return sdk.experimental_access.setRequireSignIn({ enabled });
}

function useNow(intervalMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

function qrCodeDataUrl(value: string): Promise<string> {
  return import("qrcode").then((QRCode) =>
    QRCode.toDataURL(value, { margin: 1, width: 320 }),
  );
}

function QrCodeImage({ value, alt }: { value: string; alt: string }) {
  const [dataUrl, setDataUrl] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    void qrCodeDataUrl(value).then(
      (url) => {
        if (!cancelled) setDataUrl(url);
      },
      () => {
        if (!cancelled) setDataUrl(null);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [value]);
  if (dataUrl === null) return <div className="size-40" />;
  return (
    <img
      src={dataUrl}
      alt={alt}
      className="size-40 rounded-md border border-border"
    />
  );
}

function formatRemaining(ms: number): string {
  const seconds = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

interface PairingLinkTargets {
  encrypted: PairingLinkTarget | null;
  primary: PairingLinkTarget | null;
}

function usePairingLinkTargets(): PairingLinkTargets {
  const config = useSystemConfig().data;
  const pageOrigin = window.location.origin;
  const origin = [pageOrigin, config?.serverUrl].find(
    (url) => url !== undefined && !isLoopbackUrl(url),
  );
  if (config === undefined) return { encrypted: null, primary: null };
  const targetFor = (address: string | null) =>
    pairingLinkTarget({
      connectionTrusted: isTrustedPageConnection(
        pageOrigin,
        config.serverAccess.localNetwork.encryptedUrls,
      ),
      localNetwork: config.serverAccess.localNetwork,
      origin: address,
      plainHttpEnabled: config.generalSettings.localNetworkPlainHttpEnabled,
    });
  const primary = targetFor(
    origin === undefined ? null : new URL(origin).origin,
  );
  return {
    encrypted:
      [primary, targetFor(null)].find(
        (target) => target !== null && target.serverKey !== null,
      ) ?? null,
    primary,
  };
}

type PairingClient = "browser" | "app";

function isPairingClient(value: string): value is PairingClient {
  return value === "browser" || value === "app";
}

function pairingInstruction(args: {
  client: PairingClient;
  expired: boolean;
  hasLink: boolean;
}): string {
  if (args.expired) {
    return "Get a new code, then scan it or enter it on the other device.";
  }
  if (!args.hasLink) {
    return "Enter this code on the other device's sign-in screen.";
  }
  return args.client === "app"
    ? "Scan this under Add server in the bb app, or open the link below on the phone."
    : "Scan this on the other device, or enter the code on its sign-in screen.";
}

function PairingPanel({
  pairing,
  minting,
  onRenew,
}: {
  pairing: AccessPairing;
  minting: boolean;
  onRenew: () => void;
}) {
  const now = useNow(1000);
  const remainingMs = pairing.expiresAt - now;
  const expired = remainingMs <= 0;
  const [client, setClient] = useState<PairingClient>("browser");
  const { encrypted, primary: target } = usePairingLinkTargets();
  const formatLink =
    client === "app" ? formatAppPairingLink : formatPairingLink;
  const link =
    target === null ? null : formatLink({ ...target, code: pairing.code });
  return (
    <div className="@container/device-pairing min-w-0">
      <div className="flex flex-col gap-3 rounded-md border border-border bg-surface-recessed/50 px-3 py-3 @min-[32rem]/device-pairing:flex-row @min-[32rem]/device-pairing:items-start">
        {link !== null && (
          <div
            className={cn(
              "shrink-0 self-center @min-[32rem]/device-pairing:self-start",
              expired && "opacity-40 saturate-0",
            )}
          >
            <QrCodeImage
              key={link}
              value={link}
              alt={
                client === "app"
                  ? "QR code to sign the bb app in"
                  : "QR code to sign another device in"
              }
            />
          </div>
        )}
        <div className="min-w-0 flex-1 space-y-2">
          {link !== null && (
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              aria-label="Where to sign in"
              className="w-fit"
              value={client}
              onValueChange={(value) => {
                if (isPairingClient(value)) setClient(value);
              }}
            >
              <ToggleGroupItem value="browser">Browser</ToggleGroupItem>
              <ToggleGroupItem value="app">bb phone app</ToggleGroupItem>
            </ToggleGroup>
          )}
          <p className="text-sm">
            {pairingInstruction({ client, expired, hasLink: link !== null })}
          </p>
          <div className="flex w-full items-center gap-1 rounded-lg border border-border bg-surface-recessed py-1 pl-3.5 pr-1 @min-[32rem]/device-pairing:max-w-xs">
            <span
              aria-label="Pairing code"
              className={cn(
                "min-w-0 flex-1 truncate font-mono text-sm font-medium tracking-widest",
                expired
                  ? "text-muted-foreground line-through"
                  : "text-foreground",
              )}
            >
              {pairing.code}
            </span>
            {!expired && (
              <CopyButton text={pairing.code} label="Copy pairing code" />
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-subtle-foreground">
            {expired ? (
              <>
                <span>Code expired</span>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  disabled={minting}
                  onClick={onRenew}
                >
                  {minting ? "Making a code…" : "Get a new code"}
                </Button>
              </>
            ) : (
              <span role="timer" className="tabular-nums">
                Code expires in {formatRemaining(remainingMs)}
              </span>
            )}
          </div>
          {!expired && client === "app" && link !== null && (
            <div className="flex items-center gap-1 text-xs text-subtle-foreground">
              <span>Link for the bb app</span>
              <CopyButton
                text={link}
                label="Copy link for the bb app"
                className="shrink-0"
              />
            </div>
          )}
          {!expired && client === "browser" && encrypted !== null && (
            <div className="flex items-center gap-1 text-xs text-subtle-foreground">
              <span>
                {encrypted === target
                  ? "For an encrypted connection, copy the sign-in link"
                  : "For an encrypted connection on the local network, copy the local network sign-in link"}{" "}
                and run <code>bb access login &quot;&lt;link&gt;&quot;</code> on
                the other computer, or paste the link in bb Desktop under Server
                → Add Server.
              </span>
              <CopyButton
                text={formatPairingLink({ ...encrypted, code: pairing.code })}
                label={
                  encrypted === target
                    ? "Copy sign-in link"
                    : "Copy local network sign-in link"
                }
                className="shrink-0"
              />
            </div>
          )}
          <p className="text-xs text-subtle-foreground/75">
            This code works once. Revoke a device below to sign it out.
          </p>
        </div>
      </div>
    </div>
  );
}

function CredentialRow({
  credential,
  now,
  revoking,
  onRevoke,
}: {
  credential: AccessCredential;
  now: number;
  revoking: boolean;
  onRevoke: () => void;
}) {
  return (
    <li className="flex items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm">{credential.label}</span>
          {credential.current && (
            <Pill variant="secondary" size="sm">
              This device
            </Pill>
          )}
        </div>
        <p className="truncate text-xs text-subtle-foreground">
          {credential.origin.replace(/^[a-z][a-z0-9+.-]*:\/\//iu, "")} · used{" "}
          {formatRelativeTime({ timestamp: credential.lastUsedAt, now })}
        </p>
      </div>
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={revoking}
        onClick={onRevoke}
      >
        {credential.current ? "Sign out" : "Revoke"}
      </Button>
    </li>
  );
}

function SignInNote() {
  return (
    <div className="flex items-start gap-2 rounded-md border border-border bg-surface-recessed/50 px-3 py-2.5">
      <Icon
        name="Info"
        className="mt-px size-3.5 shrink-0 text-muted-foreground"
      />
      <div className="min-w-0 space-y-1.5 text-xs leading-snug text-subtle-foreground">
        <p>
          Turn on Require sign-in before you open bb to other devices through
          the Local network route, Tailscale or a proxy. This computer never has
          to sign in.
        </p>
        <p>
          While it&apos;s on, older mobile apps connect only through bb connect,
          and plugins that call bb&apos;s API directly are refused until
          they&apos;re updated.
        </p>
      </div>
    </div>
  );
}

export function DevicesSettingsSection() {
  const queryClient = useQueryClient();
  const now = useNow(60_000);
  const requireSignIn = useSystemConfig().data?.requireSignIn ?? false;
  const change = useMutation({
    mutationFn: changeRequireSignIn,
    meta: { errorMessage: "Could not change whether bb requires sign-in." },
    onSuccess: (result) => {
      writeCachedRequireSignIn(queryClient, result.requireSignIn);
      invalidateAccessCredentials(queryClient);
    },
  });
  const checked = change.isPending ? change.variables : requireSignIn;
  const credentials = useQuery({
    queryKey: accessCredentialsQueryKey,
    queryFn: ({ signal }) =>
      sdk.experimental_access.listCredentials({ signal }),
  });
  const [pairing, setPairing] = useState<AccessPairing | null>(null);
  const mint = useMutation({
    mutationFn: () => sdk.experimental_access.createPairing(),
    meta: { errorMessage: "Could not make a pairing code." },
    onSuccess: setPairing,
  });
  const revoke = useMutation({
    mutationFn: (credential: AccessCredential) =>
      sdk.experimental_access.revokeCredential({ id: credential.id }),
    meta: { errorMessage: "Could not revoke that device." },
    onSuccess: (_result, credential) => {
      if (credential.current) {
        window.location.reload();
        return;
      }
      invalidateAccessCredentials(queryClient);
    },
  });

  const list = credentials.data?.credentials ?? [];

  return (
    <>
      <SettingsSection title="Sign-in" banner={<SignInNote />}>
        <SettingsRowList>
          <SettingsRow>
            <SettingsWithControl
              label="Require sign-in"
              description={
                checked
                  ? "Other devices sign in once with a pairing code."
                  : "Off: anyone who can reach bb gets full access."
              }
            >
              <Switch
                checked={checked}
                aria-label="Require sign-in"
                onCheckedChange={(enabled) => change.mutate(enabled)}
              />
            </SettingsWithControl>
          </SettingsRow>
          <SettingsRow className="block">
            <SettingsWithControl
              label="Sign in another device"
              description="A one-time code, valid for 10 minutes."
              controlPlacement="trailing"
            >
              {pairing === null ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={mint.isPending}
                  onClick={() => mint.mutate()}
                >
                  {mint.isPending ? "Making a code…" : "Get a code"}
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setPairing(null)}
                >
                  Done
                </Button>
              )}
            </SettingsWithControl>
            {pairing !== null && (
              <div className="mt-3">
                <PairingPanel
                  key={pairing.code}
                  pairing={pairing}
                  minting={mint.isPending}
                  onRenew={() => mint.mutate()}
                />
              </div>
            )}
          </SettingsRow>
        </SettingsRowList>
      </SettingsSection>
      <SettingsSection
        title="Signed-in devices"
        description={
          checked
            ? undefined
            : "Revoking takes effect once sign-in is required."
        }
      >
        {credentials.isPending ? (
          <p className="text-sm text-subtle-foreground" role="status">
            Loading…
          </p>
        ) : credentials.isError ? (
          <p className="text-sm text-destructive" role="alert">
            {errorText(credentials.error)}
          </p>
        ) : list.length === 0 ? (
          <p className="text-sm text-subtle-foreground">
            No other devices are signed in.
          </p>
        ) : (
          <ul className="divide-y divide-border">
            {list.map((credential) => (
              <CredentialRow
                key={credential.id}
                credential={credential}
                now={now}
                revoking={
                  revoke.isPending && revoke.variables?.id === credential.id
                }
                onRevoke={() => revoke.mutate(credential)}
              />
            ))}
          </ul>
        )}
      </SettingsSection>
    </>
  );
}
