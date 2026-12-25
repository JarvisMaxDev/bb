#!/usr/bin/env bash
# Builds the probe APK with the SDK tools of the runner, without Gradle: build.sh <empty output folder>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/lib" "$out/classes" "$out/dex"

fetch() {
  curl -fsSL --retry 3 -o "$out/lib/$(basename "$2")" "https://repo1.maven.org/maven2/$2"
  echo "$1  $out/lib/$(basename "$2")" | sha256sum -c -
}
# The versions React Native 0.88.1 uses.
fetch 3b2ee1b768c1df28c30d2fe6b38dda4d2c519210e30ca3d27950618c563c92de com/squareup/okhttp3/okhttp/4.9.2/okhttp-4.9.2.jar
fetch 4496b06e73982fcdd8a5393f46e5df2ce2fa4465df5895454cac68a32f09bbc8 com/squareup/okio/okio/2.8.0/okio-2.8.0.jar
fetch 01ecb09782c042b931c1839acf21a188340b295d05400afd6e3415d4475b8daa org/jetbrains/kotlin/kotlin-stdlib/1.4.10/kotlin-stdlib-1.4.10.jar

tools=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | grep -E '/[0-9.]+$' | sort -V | tail -1)
platform=$ANDROID_HOME/platforms/android-36/android.jar
test -f "$platform"
echo "build tools: $(basename "$tools")"

libraries=$(find "$out/lib" -name '*.jar' | sort | paste -sd: -)
find "$here/java" "$here/android" -name '*.java' | sort > "$out/sources.txt"
javac -Xlint:-options -encoding UTF-8 -source 8 -target 8 \
  -bootclasspath "$platform:$tools/core-lambda-stubs.jar" -cp "$libraries" \
  -d "$out/classes" @"$out/sources.txt"
jar cf "$out/probe.jar" -C "$out/classes" .
"$tools/d8" --release --min-api 24 --lib "$platform" --output "$out/dex" "$out/probe.jar" "$out"/lib/*.jar

"$tools/aapt2" link -I "$platform" --manifest "$here/android/AndroidManifest.xml" \
  --min-sdk-version 24 --target-sdk-version 36 -o "$out/unsigned.apk"
(cd "$out/dex" && zip -q "$out/unsigned.apk" classes*.dex)
"$tools/zipalign" -f 4 "$out/unsigned.apk" "$out/aligned.apk"
# A throwaway key: the APK only ever runs in this emulator.
keytool -genkeypair -keystore "$out/throwaway.jks" -storepass probepass -keypass probepass \
  -alias probe -keyalg RSA -keysize 2048 -validity 2 -dname "CN=probe"
"$tools/apksigner" sign --ks "$out/throwaway.jks" --ks-pass pass:probepass --out "$out/probe.apk" "$out/aligned.apk"
ls -l "$out/probe.apk"
