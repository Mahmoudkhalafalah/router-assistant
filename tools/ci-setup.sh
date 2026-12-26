#!/usr/bin/env bash
# On a GitHub runner: finds the Android build tools that are installed there, and downloads R8 after checking what it is.
set -euo pipefail
tools=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | grep -E '/[0-9.]+$' | sort -V | tail -1)
echo "$tools" >> "$GITHUB_PATH"
echo "Android build tools: $tools"
curl -fsSL --retry 4 -o "$RUNNER_TEMP/r8.jar" https://storage.googleapis.com/r8-releases/raw/8.11.18/r8.jar
echo "6f0c51d85f266ffdd6e428cc384bc83ece01ade6b3a5fbebbb2fefa4858fc78b  $RUNNER_TEMP/r8.jar" | sha256sum -c -
echo "R8_JAR=$RUNNER_TEMP/r8.jar" >> "$GITHUB_ENV"
