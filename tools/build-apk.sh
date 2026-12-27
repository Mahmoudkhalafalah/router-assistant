#!/usr/bin/env bash
# Builds the signed APK. Needs: JDK 17 or newer, Gradle, aapt2, zipalign and apksigner (Android build tools, or the Debian/Ubuntu packages),
# and R8 as R8_JAR (https://storage.googleapis.com/r8-releases/raw/8.11.18/r8.jar).
# The key in KEYSTORE signs every version. An update installs over the old app only with the same key.
# Without KEYSTORE it stops at the unsigned file, which is enough for the tests.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${R8_JAR:?Set R8_JAR to the path of r8.jar}"
CERT=${CERT:-3699cba634160affa3b01c32dc56c7edad51f6e146219973e95feb1995917d0b} # the public fingerprint of the release key
name=$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' app/src/main/AndroidManifest.xml)
grep -q "const val VERSION = \"$name\"" core/src/main/kotlin/ra/Engine.kt || { echo "The version in Engine.kt is not $name, the one in the manifest"; exit 1; }
GRADLE=${GRADLE:-./gradlew}; OUT=app/build/apk; rm -rf app/build/apk app/build/gen; mkdir -p $OUT app/build/gen
find_jar() { find "${GRADLE_USER_HOME:-$HOME/.gradle}" -name "android-all-14-robolectric-10818077.jar" 2>/dev/null | head -1 || true; }
ANDROID_JAR=${ANDROID_JAR:-$(find_jar)}
[ -n "$ANDROID_JAR" ] || { $GRADLE -q :app:androidJar >/dev/null; ANDROID_JAR=$(find_jar); }
aapt2 compile --dir app/src/main/res -o $OUT/res.zip
aapt2 link -I "$ANDROID_JAR" --manifest app/src/main/AndroidManifest.xml -A app/src/main/assets --java app/build/gen --custom-package ra.app --proguard $OUT/aapt.pro -o $OUT/base.apk $OUT/res.zip
JDK=${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")} # the Android jar on Maven Central leaves out java.util.concurrent and a few others
JARS=$($GRADLE ${GRADLE_ARGS:-} -q :app:runtimeJars | tail -1)
java -cp "$R8_JAR" com.android.tools.r8.R8 --release --min-api 26 --lib "$ANDROID_JAR" --lib "$JDK" --pg-conf tools/keep.pro --pg-conf $OUT/aapt.pro --output $OUT ${JARS//:/ }
(cd $OUT && jar uf base.apk classes*.dex)
zipalign -f 4 $OUT/base.apk $OUT/aligned.apk
[ -n "${KEYSTORE:-}" ] || { echo "No KEYSTORE, so the app stays unsigned: $OUT/aligned.apk"; exit 0; }
: "${KEYSTORE_PASS:?Set KEYSTORE_PASS}"
apksigner sign --ks "$KEYSTORE" --ks-pass env:KEYSTORE_PASS --out $OUT/router-assistant.apk $OUT/aligned.apk
signer=$(apksigner verify --print-certs $OUT/router-assistant.apk)
[[ $signer == *"SHA-256 digest: $CERT"* ]] || { echo "This is not the release key, so the app would not install over a published version. Its fingerprint should be $CERT"; exit 1; }
ls -l $OUT/router-assistant.apk
