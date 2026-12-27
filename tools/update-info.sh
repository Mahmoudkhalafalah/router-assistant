#!/usr/bin/env bash
# Prints the facts about a new version that the app reads before it offers an update: tools/update-info.sh router-assistant-1.2.3.apk
set -euo pipefail
file=${1:?Which APK?}; cd_to=$(dirname "$0")/..
manifest=$cd_to/app/src/main/AndroidManifest.xml
get() { sed -n "s/.*android:$1=\"\([^\"]*\)\".*/\1/p" "$manifest" | head -1; }
jq -n --arg version "$(get versionName)" --argjson code "$(get versionCode)" --argjson android "$(get minSdkVersion)" \
  --argjson size "$(stat -c %s "$file")" --arg sha256 "$(sha256sum "$file" | cut -d' ' -f1)" --rawfile notes "$cd_to/RELEASE_NOTES.md" \
  '{version: $version, code: $code, android: $android, size: $size, sha256: $sha256, notes: $notes}'
