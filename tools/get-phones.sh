#!/usr/bin/env bash
# Downloads the simulated phones for tools/android-test, checked against known sums. It asks Google's copy of Maven Central first, because Maven Central turns busy build machines away.
set -euo pipefail
cd "$(dirname "$0")/android-test"; mkdir -p sdk; cd sdk
while read -r sum version; do
  file="android-all-instrumented-$version.jar"
  for try in 1 2 3 4; do
    [ -f "$file" ] && echo "$sum  $file" | sha256sum -c --quiet - 2>/dev/null && break
    for from in https://maven-central.storage-download.googleapis.com/maven2 https://repo1.maven.org/maven2; do
      curl -fsSL --max-time 300 -o "$file" "$from/org/robolectric/android-all-instrumented/$version/$file" && break || sleep $((try * 5))
    done
  done
  echo "$sum  $file" | sha256sum -c -
done <<'LIST'
712196356bf61fbcb186f41135c33e6d3416be31543d7be120a33bc898cc1208 8.0.0_r4-robolectric-r1-i7
3fdac2d463f431c6b8d83b9d0ca739e795de75fffedee648c6761bd4bd864701 14-robolectric-10818077-i7
33c2d7cc4186d4605269d5d411fa1818972c5b30a9f70bfbbd3d430b076af52f 15-robolectric-12650502-i7
LIST
