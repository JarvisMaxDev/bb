import { CameraView, useCameraPermissions } from "expo-camera";
import { useEffect, useRef, useState } from "react";
import { Linking, View } from "react-native";
import { Button, GROUPED_CARD_RADIUS, Icon, Text } from "@/ui";

export type QrScanResult<T> = { input: T } | { problem: string } | null;

interface QrScannerProps<T> {
  active: boolean;
  help: string;
  onScanned: (input: T) => void;
  parse: (data: string) => QrScanResult<T>;
}

const NOT_A_PAIRING_CODE = "This is not a bb pairing code.";

const CARD_STYLE = {
  borderRadius: GROUPED_CARD_RADIUS,
  borderCurve: "continuous" as const,
};

export function QrScanner<T>({
  active,
  help,
  onScanned,
  parse,
}: QrScannerProps<T>) {
  const [permission, requestPermission] = useCameraPermissions();
  const [problem, setProblem] = useState<string | null>(null);
  const handledRef = useRef(false);
  useEffect(() => {
    if (active) handledRef.current = false;
  }, [active]);

  if (!permission) return null;
  if (!permission.granted) {
    return (
      <View
        className="items-center gap-4 border border-border bg-surface-grouped-cell px-6 py-6"
        style={CARD_STYLE}
        testID="qr-scanner-permission"
      >
        <Icon name="Camera" size={32} />
        <Text variant="bodyLarge" className="text-center">
          bb needs the camera to scan the pairing QR code.
        </Text>
        {permission.canAskAgain ? (
          <Button onPress={() => void requestPermission()}>Allow camera</Button>
        ) : (
          <Button
            variant="outline"
            onPress={() => void Linking.openSettings()}
            icon="Settings"
          >
            Open Settings
          </Button>
        )}
      </View>
    );
  }

  return (
    <View className="gap-2">
      <View
        className="overflow-hidden bg-surface-grouped-cell"
        style={[CARD_STYLE, { height: 240 }]}
        testID="qr-scanner"
      >
        <CameraView
          style={{ flex: 1 }}
          facing="back"
          barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
          onBarcodeScanned={
            active
              ? ({ data }) => {
                  if (handledRef.current) return;
                  const result = parse(data);
                  if (result === null || "problem" in result) {
                    setProblem(result?.problem ?? NOT_A_PAIRING_CODE);
                    return;
                  }
                  handledRef.current = true;
                  setProblem(null);
                  onScanned(result.input);
                }
              : undefined
          }
        />
      </View>
      <Text variant="footnote" tone="muted" className="px-4">
        {problem ?? help}
      </Text>
    </View>
  );
}
