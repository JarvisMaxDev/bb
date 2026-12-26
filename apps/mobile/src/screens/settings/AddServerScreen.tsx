import { Stack, useLocalSearchParams, useRouter } from "expo-router";
import { useRef, useState } from "react";
import { Alert, View, type TextInputInstance } from "react-native";
import { useProfiles } from "@/app-shell";
import {
  PROFILE_LABEL_MAX_LENGTH,
  addServerStart,
  checkDirectServer,
  checkServerAsIs,
  createServerConnect,
  pairDirectServer,
  pairLocalServer,
  editAddress,
  parseServerLink,
  savedServerKey,
  validateDirectServerUrl,
  type AddServerSource,
  type DirectServerCheck,
  type PairTarget,
  type ServerChange,
  type ServerConnectResult,
  type ServerLink,
  type ServerSave,
} from "@/lib/profiles";
import {
  getDeviceAccessStore,
  getProfileStore,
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
  | {
      phase: "needs-plain-http";
      serverUrl: string;
      message: string;
      confirmed: string | null;
    }
  | {
      phase: "needs-code";
      serverUrl: string;
      encryption: "unknown" | "system" | "server-key";
      message: string;
      confirmed: string | null;
    }
  | { phase: "pairing" }
  | { phase: "saving" };

const LINK_NOTE =
  "This came from a link. Check that the address is your server before you connect.";

function serverChangeText(
  change: ServerChange,
  label: string,
): { title: string; message: string; action: string } {
  switch (change) {
    case "link":
      return {
        title: `Change how this phone connects to ${label}?`,
        message:
          "This link points a server you already saved to its own address and key. Continue only if you made this link yourself.",
        action: "Change",
      };
    case "other-server":
      return {
        title: `Replace ${label}?`,
        message: `This phone can't tell whether this is the same bb. Continue to connect here instead of to the ${label} saved before.`,
        action: "Replace",
      };
    case "new-address":
      return {
        title: `Use the new address for ${label}?`,
        message: `${label} answers at this address too. This phone saves one address for each server.`,
        action: "Use new address",
      };
  }
}

function confirmServerChange(
  change: ServerChange,
  label: string,
): Promise<boolean> {
  const { action, message, title } = serverChangeText(change, label);
  return new Promise((resolve) => {
    Alert.alert(
      title,
      message,
      [
        { text: "Cancel", style: "cancel", onPress: () => resolve(false) },
        { text: action, onPress: () => resolve(true) },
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
  const params = useLocalSearchParams();
  const colors = useBadgeColors();
  const { profiles, addProfile, updateProfile, setActiveProfile } =
    useProfiles();
  const start = addServerStart(params, profiles);
  const { repair } = start;
  const [link, setLink] = useState<ServerLink | null>(start.link);
  const [source, setSource] = useState<AddServerSource>(start.source);
  const [url, setUrl] = useState(start.url);
  const [label, setLabel] = useState("");
  const [code, setCode] = useState(start.code);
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
          confirmed: null,
        }
      : start.problem !== null
        ? { phase: "failed", message: start.problem }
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
  const showsCode =
    awaitingCode ||
    link !== null ||
    repair !== null ||
    submit.phase === "pairing";
  const firstRun = profiles.length === 0;

  const save = async ({
    access,
    device,
    profile: saved,
    replacedCredentialId,
    serverKey,
    serverUrl,
  }: ServerSave): Promise<void> => {
    setSubmit({ phase: "saving" });
    const trimmedLabel = label.trim();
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
      if (replacedCredentialId !== null) {
        await getDeviceAccessStore().remove(replacedCredentialId);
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
    const { next } = params;
    if (typeof next === "string" && next.startsWith("/")) {
      router.push(rawPathHref(next));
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
    return target.encryption === "server-key"
      ? pairLocalServer({
          ...args,
          linkKey,
          savedKey: savedServerKey(profiles, target.serverUrl),
          tls: nativePairingTls,
        })
      : pairDirectServer({
          ...args,
          serverKey: null,
          fetchImpl: systemFetch,
        });
  };

  const fail = (message: string): void => {
    if (repair === null) {
      setSubmit({ phase: "failed", message });
      return;
    }
    setLink(null);
    setSource("typed");
    setUrl(repair.serverUrl);
    setCode("");
    setSubmit({
      phase: "needs-code",
      serverUrl: repair.serverUrl,
      encryption: "unknown",
      message,
      confirmed: null,
    });
  };

  const servers = createServerConnect({
    listProfiles: () => getProfileStore().listProfiles(),
    repairProfileId: repair?.id ?? null,
    check: (serverUrl) => {
      setSubmit({ phase: "probing" });
      return checkDirectServer({
        serverUrl,
        savedKey: savedServerKey(profiles, serverUrl),
        fetchImpl: guardedFetch,
        tls: nativePairingTls,
      });
    },
    checkPlainHttp: (serverUrl) => {
      setSubmit({ phase: "probing" });
      return checkServerAsIs(serverUrl, guardedFetch);
    },
    pair,
    confirmChange: ({ label: savedLabel }, change) =>
      confirmServerChange(change, savedLabel),
    save,
  });

  const show = async (work: Promise<ServerConnectResult>): Promise<void> => {
    try {
      const result = await work;
      switch (result.kind) {
        case "saved":
          return;
        case "cancelled":
          fail(
            result.signedIn
              ? "This phone kept what it had saved. The code is used up, and the new sign-in stays listed in Settings → Devices on that server."
              : "Nothing was changed.",
          );
          return;
        case "needs-code":
          setSubmit({
            phase: "needs-code",
            serverUrl: result.serverUrl,
            encryption: result.encryption,
            message: result.message,
            confirmed: result.confirmed,
          });
          return;
        case "needs-plain-http":
          setSubmit({
            phase: "needs-plain-http",
            serverUrl: result.serverUrl,
            message: result.message,
            confirmed: result.confirmed,
          });
          return;
        case "failed":
          fail(result.message);
          return;
      }
    } catch (error) {
      fail(describeError(error));
    }
  };

  const onSubmit = async () => {
    setUrlTouched(true);
    if (!validation.ok) {
      setSubmit({ phase: "failed", message: validation.message });
      return;
    }
    await show(
      servers.connect(
        {
          serverUrl: link?.serverUrl ?? validation.serverUrl,
          serverKey: link?.serverKey ?? null,
        },
        { code: code.trim(), source },
      ),
    );
  };

  const onPair = async () => {
    if (submit.phase !== "needs-code") return;
    const { encryption, serverUrl } = submit;
    const entry = { code: code.trim(), source };
    await show(
      encryption === "unknown"
        ? servers.connect({ serverUrl, serverKey: null }, entry)
        : servers.enterCode({ serverUrl, encryption }, entry, submit.confirmed),
    );
  };

  const onPlainHttp = async () => {
    if (submit.phase !== "needs-plain-http") return;
    await show(
      servers.acceptPlainHttp(
        submit.serverUrl,
        { code: code.trim(), source },
        submit.confirmed,
      ),
    );
  };

  const onChangeUrl = (text: string) => {
    const edit = editAddress(text);
    setLink(edit.link);
    setSource(edit.source);
    setUrl(edit.url);
    setCode(edit.link?.code ?? "");
    setSubmit(
      edit.problem === null
        ? { phase: "idle" }
        : { phase: "failed", message: edit.problem },
    );
  };

  const onScanned = (scanned: ServerLink) => {
    setScanning(false);
    setLink(scanned);
    setSource("scanner");
    setUrl(scanned.serverUrl);
    setCode(scanned.code);
    void show(
      servers.connect(scanned, { code: scanned.code, source: "scanner" }),
    );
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
        <SettingsSection
          footnote={
            repair === null
              ? "bb connect works from anywhere: its code is in bb Settings → Mobile. For a direct connection, get a QR code in Settings → Devices on the server computer."
              : "Get a QR code in Settings → Devices on the server computer, or type its code below."
          }
        >
          {repair === null ? (
            <GroupedRow
              title="Connect with bb connect"
              badge={{ icon: "Globe", symbol: "globe", color: colors.blue }}
              trailing="chevron"
              onPress={() => router.push(connectEnrollHref())}
              disabled={busy}
              testID="add-server-connect"
            />
          ) : null}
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
        {scanning ? (
          <QrScanner
            active={!busy}
            help="Point the camera at the QR code from bb Settings → Devices."
            onScanned={onScanned}
            parse={(data) => {
              const parsed = parseServerLink(data);
              if (parsed === null) return null;
              return parsed.ok
                ? { input: parsed.link }
                : { problem: parsed.message };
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
              awaitingCode || (link !== null && link.serverKey !== null)
                ? code.trim().length === 0
                : url.trim().length === 0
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
