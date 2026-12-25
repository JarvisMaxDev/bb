import { Stack, useLocalSearchParams, useRouter } from "expo-router";
import { useRef, useState } from "react";
import { Alert, View, type TextInputInstance } from "react-native";
import { useProfiles } from "@/app-shell";
import {
  PROFILE_LABEL_MAX_LENGTH,
  checkDirectServer,
  checkServerAsIs,
  pairDirectServer,
  pairUnknownServer,
  parseServerLink,
  planServerSave,
  savedServerKey,
  serverLinkFromParams,
  validateDirectServerUrl,
  type AddServerSource,
  type DirectServerCheck,
  type ServerLink,
} from "@/lib/profiles";
import {
  getDeviceAccessStore,
  guardedFetch,
  nativeDeviceCrypto,
  nativePairingTls,
} from "@/lib/native";
import { describeError } from "@/lib/describe-error";
import { describeThisDevice } from "@/lib/device-label";
import { createMobileFetch } from "@/lib/sdk/mobile-fetch";
import { Button, GroupedRow, Input, Text, toast } from "@/ui";
import { connectEnrollHref, rawPathHref } from "../shell/hrefs";
import { QrScanner } from "../connect/QrScanner";
import { GroupedScreen } from "./GroupedScreen";
import { useBadgeColors } from "./settings-badges";
import { SettingsSection } from "./SettingsRows";

type SubmitState =
  | { phase: "idle" }
  | { phase: "probing" }
  | { phase: "failed"; message: string }
  | { phase: "needs-plain-http"; serverUrl: string; message: string }
  | {
      phase: "needs-code";
      serverUrl: string;
      encryption: "unknown" | "system" | "server-key";
      message: string;
    }
  | { phase: "pairing" }
  | { phase: "saving" };

interface PairTarget {
  serverUrl: string;
  encryption: "system" | "server-key";
}

const LINK_NOTE =
  "This came from a link. Check that the address is your server before you connect.";

function confirmServerChange(label: string): Promise<boolean> {
  return new Promise((resolve) => {
    Alert.alert(
      `Change how this phone connects to ${label}?`,
      "This link points a server you already saved to its own address and key. Continue only if you made this link yourself.",
      [
        { text: "Cancel", style: "cancel", onPress: () => resolve(false) },
        { text: "Change", onPress: () => resolve(true) },
      ],
      { cancelable: true, onDismiss: () => resolve(false) },
    );
  });
}

function defaultLabel(serverUrl: string): string {
  try {
    return new URL(serverUrl).host;
  } catch {
    return serverUrl;
  }
}

const systemFetch = createMobileFetch(guardedFetch);

const URL_HELP =
  "Use your server’s LAN or Tailscale address. Your phone must be able to reach it.";

export function AddServerScreen() {
  const router = useRouter();
  const params = useLocalSearchParams<{
    serverUrl?: string;
    code?: string;
    key?: string;
    next?: string;
    profileId?: string;
  }>();
  const colors = useBadgeColors();
  const { profiles, addProfile, updateProfile, setActiveProfile } =
    useProfiles();
  const repairProfile = profiles.find(
    (profile) => profile.id === params.profileId && profile.mode === "direct",
  );
  const repair = repairProfile?.mode === "direct" ? repairProfile : null;
  const incoming = repair === null ? serverLinkFromParams(params) : null;
  const incomingLink = incoming?.ok === true ? incoming.link : null;
  const [link, setLink] = useState<ServerLink | null>(incomingLink);
  const [source, setSource] = useState<AddServerSource>(
    repair === null && params.serverUrl !== undefined ? "link" : "typed",
  );
  const [url, setUrl] = useState(
    incomingLink?.serverUrl ?? params.serverUrl ?? repair?.serverUrl ?? "",
  );
  const [label, setLabel] = useState("");
  const [code, setCode] = useState(incomingLink?.code ?? "");
  const [scanning, setScanning] = useState(false);
  const [urlTouched, setUrlTouched] = useState(false);
  const [submit, setSubmit] = useState<SubmitState>(
    repair !== null
      ? {
          phase: "needs-code",
          serverUrl: repair.serverUrl,
          encryption: "unknown",
          message:
            "Enter a new sign-in code. On the server machine run “bb access pair”, or open Settings → Devices on a signed-in browser.",
        }
      : incoming?.ok === false
        ? { phase: "failed", message: incoming.message }
        : { phase: "idle" },
  );
  const labelRef = useRef<TextInputInstance>(null);

  const validation = validateDirectServerUrl(url);
  const showUrlError = urlTouched && !validation.ok && url.trim().length > 0;
  const insecure = validation.ok && validation.warning === "insecure-http";
  const busy =
    submit.phase === "probing" ||
    submit.phase === "pairing" ||
    submit.phase === "saving";
  const awaitingCode = submit.phase === "needs-code";
  const showsCode = awaitingCode || link !== null || submit.phase === "pairing";
  const firstRun = profiles.length === 0;

  const planSave = (
    serverUrl: string,
    serverKey: string | null,
    from: AddServerSource,
  ) =>
    planServerSave({
      profiles,
      repairProfileId: repair?.id ?? null,
      serverUrl,
      serverKey,
      source: from,
    });

  const save = async (
    ready: Extract<DirectServerCheck, { kind: "ready" }>,
    from: AddServerSource,
    confirmed: boolean,
  ): Promise<void> => {
    const { device, serverKey, serverUrl } = ready;
    const { needsConfirmation, profile: saved } = planSave(
      serverUrl,
      serverKey,
      from,
    );
    if (
      saved !== null &&
      needsConfirmation &&
      !confirmed &&
      !(await confirmServerChange(saved.label))
    ) {
      setSubmit({ phase: "failed", message: "Nothing was changed." });
      return;
    }
    setSubmit({ phase: "saving" });
    const access =
      device === null ? null : { credentialId: device.credentialId };
    const trimmedLabel = label.trim();
    try {
      if (device !== null) {
        await getDeviceAccessStore().write(device.credentialId, device);
      }
      if (saved !== null) {
        await updateProfile(saved.id, {
          access,
          serverKey,
          serverUrl,
          ...(trimmedLabel === "" ? {} : { label: trimmedLabel }),
        });
        if (
          saved.access !== null &&
          saved.access.credentialId !== device?.credentialId
        ) {
          await getDeviceAccessStore().remove(saved.access.credentialId);
        }
        await setActiveProfile(saved.id);
        toast.success(`Signed in to ${trimmedLabel || saved.label} again`);
      } else {
        const profile = await addProfile({
          mode: "direct",
          serverUrl,
          serverKey,
          label: (trimmedLabel || defaultLabel(serverUrl)).slice(
            0,
            PROFILE_LABEL_MAX_LENGTH,
          ),
          access,
        });
        await setActiveProfile(profile.id);
        toast.success(`Added ${profile.label}`);
      }
      router.dismissTo("/");
      if (params.next?.startsWith("/")) router.push(rawPathHref(params.next));
    } catch (error) {
      setSubmit({ phase: "failed", message: describeError(error) });
    }
  };

  const showCheck = (
    check: Exclude<DirectServerCheck, { kind: "ready" }>,
  ): void => {
    switch (check.kind) {
      case "needs-code":
        setSubmit({
          phase: "needs-code",
          serverUrl: check.serverUrl,
          encryption: check.encryption,
          message: check.message,
        });
        return;
      case "needs-plain-http":
        setSubmit({
          phase: "needs-plain-http",
          serverUrl: check.serverUrl,
          message: check.message,
        });
        return;
      case "failed":
        setSubmit({ phase: "failed", message: check.message });
        return;
    }
  };

  const pair = async (
    target: PairTarget,
    enteredCode: string,
    linkKey: string | null,
  ): Promise<DirectServerCheck> => {
    setSubmit({ phase: "pairing" });
    const args = {
      serverUrl: target.serverUrl,
      code: enteredCode,
      label: `bb mobile on ${describeThisDevice()}`,
      crypto: nativeDeviceCrypto,
    };
    if (linkKey !== null) {
      return pairDirectServer({
        ...args,
        serverKey: linkKey,
        fetchImpl: createMobileFetch(nativePairingTls.fetchWithKey(linkKey)),
      });
    }
    return target.encryption === "server-key"
      ? pairUnknownServer({
          ...args,
          savedKey: savedServerKey(profiles, target.serverUrl),
          tls: nativePairingTls,
        })
      : pairDirectServer({
          ...args,
          serverKey: null,
          fetchImpl: systemFetch,
        });
  };

  const settle = async (
    check: DirectServerCheck,
    enteredCode: string,
    from: AddServerSource,
    confirmed: boolean,
  ): Promise<void> => {
    const result =
      check.kind === "needs-code" && enteredCode !== ""
        ? await pair(check, enteredCode, null)
        : check;
    if (result.kind === "ready") await save(result, from, confirmed);
    else showCheck(result);
  };

  const check = async (serverUrl: string): Promise<DirectServerCheck> => {
    setSubmit({ phase: "probing" });
    return checkDirectServer({
      serverUrl,
      savedKey: savedServerKey(profiles, serverUrl),
      fetchImpl: guardedFetch,
      tls: nativePairingTls,
    });
  };

  const connect = async (args: {
    serverUrl: string;
    serverKey: string | null;
    code: string;
    source: AddServerSource;
  }): Promise<void> => {
    const { serverKey, serverUrl } = args;
    const plan = planSave(serverUrl, serverKey, args.source);
    const confirmed = plan.needsConfirmation && plan.profile !== null;
    if (
      confirmed &&
      plan.profile !== null &&
      !(await confirmServerChange(plan.profile.label))
    ) {
      return;
    }
    if (serverKey === null) {
      await settle(await check(serverUrl), args.code, args.source, confirmed);
      return;
    }
    const result = await pair(
      { serverUrl, encryption: "server-key" },
      args.code,
      serverKey,
    );
    if (result.kind === "ready") await save(result, args.source, confirmed);
    else if (result.kind === "needs-code") {
      setSubmit({ phase: "failed", message: result.message });
    } else showCheck(result);
  };

  const onSubmit = async () => {
    setUrlTouched(true);
    if (!validation.ok) {
      setSubmit({ phase: "failed", message: validation.message });
      return;
    }
    await connect({
      serverUrl: link?.serverUrl ?? validation.serverUrl,
      serverKey: link?.serverKey ?? null,
      code: code.trim(),
      source,
    });
  };

  const onPair = async () => {
    if (submit.phase !== "needs-code") return;
    const { encryption, serverUrl } = submit;
    const enteredCode = code.trim();
    if (encryption === "unknown") {
      await settle(await check(serverUrl), enteredCode, source, false);
      return;
    }
    await settle(
      await pair({ serverUrl, encryption }, enteredCode, null),
      "",
      source,
      false,
    );
  };

  const onPlainHttp = async () => {
    if (submit.phase !== "needs-plain-http") return;
    const { serverUrl } = submit;
    setSubmit({ phase: "probing" });
    await settle(
      await checkServerAsIs(serverUrl, guardedFetch),
      code.trim(),
      source,
      false,
    );
  };

  const applyLink = (next: ServerLink, from: AddServerSource) => {
    setLink(next);
    setSource(from);
    setUrl(next.serverUrl);
    setCode(next.code);
    setSubmit({ phase: "idle" });
  };

  const onChangeUrl = (next: string) => {
    const pasted = parseServerLink(next);
    if (pasted?.ok === true) {
      applyLink(pasted.link, "link");
      return;
    }
    if (link !== null) {
      setLink(null);
      setCode("");
    }
    setSource("typed");
    setUrl(next);
    setSubmit(
      pasted === null
        ? { phase: "idle" }
        : { phase: "failed", message: pasted.message },
    );
  };

  const onScanned = (scanned: ServerLink) => {
    setScanning(false);
    applyLink(scanned, "scanner");
    void connect({ ...scanned, source: "scanner" });
  };

  return (
    <>
      <Stack.Screen
        options={{
          title:
            repair !== null
              ? `Sign in to ${repair.label}`
              : firstRun
                ? "Connect to a bb server"
                : "Add server",
        }}
      />
      <GroupedScreen testID="add-server-screen">
        {repair === null ? (
          <SettingsSection footnote="bb connect works from anywhere: its code is in bb Settings → Mobile. For a direct connection, get a QR code in Settings → Devices on the server computer.">
            <GroupedRow
              title="Connect with bb connect"
              badge={{ icon: "Globe", symbol: "globe", color: colors.blue }}
              trailing="chevron"
              onPress={() => router.push(connectEnrollHref())}
              disabled={busy}
              testID="add-server-connect"
            />
            <GroupedRow
              title={scanning ? "Stop scanning" : "Scan a sign-in QR code"}
              badge={{
                icon: "GridView",
                symbol: "qrcode.viewfinder",
                color: scanning ? colors.gray : colors.blue,
              }}
              onPress={() => setScanning((value) => !value)}
              disabled={busy}
              testID="add-server-scan-toggle"
            />
          </SettingsSection>
        ) : null}
        {scanning ? (
          <QrScanner
            active={!busy}
            help="Point the camera at the QR code from bb Settings → Devices."
            onScanned={onScanned}
            parse={(data) => {
              const parsed = parseServerLink(data);
              return parsed?.ok === true ? parsed.link : null;
            }}
          />
        ) : null}

        {repair === null ? (
          <SettingsSection
            title="Server URL"
            footnote={
              showUrlError ? (
                <Text
                  variant="footnote"
                  tone="destructive"
                  testID="server-url-error"
                >
                  {validation.message}
                </Text>
              ) : source === "link" ? (
                <Text
                  variant="footnote"
                  tone="warning"
                  testID="server-link-note"
                >
                  {LINK_NOTE}
                </Text>
              ) : insecure ? (
                <Text variant="footnote" testID="server-url-warning">
                  The app tries an encrypted connection first and asks you
                  before it uses plain http.
                </Text>
              ) : (
                URL_HELP
              )
            }
          >
            <View className="px-1">
              <Input
                value={url}
                onChangeText={onChangeUrl}
                onBlur={() => setUrlTouched(true)}
                placeholder="https://bb.example.ts.net"
                keyboardType="url"
                textContentType="URL"
                autoCapitalize="none"
                autoCorrect={false}
                autoFocus={link === null}
                returnKeyType="next"
                submitBehavior="submit"
                onSubmitEditing={() => labelRef.current?.focus()}
                invalid={showUrlError}
                mono
                grouped
                editable={!busy}
                testID="server-url-input"
              />
            </View>
            <View className="px-1">
              <Input
                ref={labelRef}
                value={label}
                onChangeText={setLabel}
                placeholder={
                  validation.ok
                    ? `Label (${defaultLabel(validation.serverUrl)})`
                    : "Label (optional)"
                }
                maxLength={PROFILE_LABEL_MAX_LENGTH}
                autoCapitalize="words"
                returnKeyType="go"
                onSubmitEditing={() => void onSubmit()}
                grouped
                editable={!busy}
                testID="server-label-input"
              />
            </View>
          </SettingsSection>
        ) : null}

        {showsCode ? (
          <SettingsSection
            title="Sign-in code"
            footnote={
              submit.phase === "needs-code" ? (
                <Text variant="footnote" testID="server-code-help">
                  {submit.message}
                </Text>
              ) : null
            }
          >
            <View className="px-1">
              <Input
                value={code}
                onChangeText={setCode}
                placeholder="XXXXX-XXXXX"
                autoCapitalize="characters"
                autoCorrect={false}
                autoFocus={awaitingCode}
                returnKeyType="go"
                onSubmitEditing={() =>
                  void (awaitingCode ? onPair() : onSubmit())
                }
                mono
                grouped
                editable={!busy}
                testID="server-code-input"
              />
            </View>
          </SettingsSection>
        ) : null}

        {submit.phase === "needs-plain-http" ? (
          <SettingsSection
            title="No encryption"
            footnote={
              <Text
                variant="footnote"
                tone="warning"
                testID="plain-http-warning"
              >
                {submit.message}
              </Text>
            }
          >
            <GroupedRow
              title="Connect without encryption"
              onPress={() => void onPlainHttp()}
              testID="plain-http-accept"
            />
          </SettingsSection>
        ) : null}

        <View className="gap-2">
          <Button
            onPress={() => void (awaitingCode ? onPair() : onSubmit())}
            loading={busy}
            disabled={
              awaitingCode ? code.trim().length === 0 : url.trim().length === 0
            }
            icon="ArrowRight"
            iconPosition="right"
            testID="add-server-submit"
          >
            {submit.phase === "needs-plain-http"
              ? "Try again"
              : submit.phase === "probing"
                ? "Checking server…"
                : submit.phase === "pairing"
                  ? "Signing in…"
                  : submit.phase === "saving"
                    ? "Saving…"
                    : awaitingCode
                      ? "Sign in"
                      : "Connect"}
          </Button>
          {submit.phase === "failed" ? (
            <Text
              variant="footnote"
              tone="destructive"
              className="px-4"
              selectable
              testID="add-server-error"
            >
              {submit.message}
            </Text>
          ) : null}
        </View>
      </GroupedScreen>
    </>
  );
}
