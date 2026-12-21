#!/usr/bin/env bash
# Ensure Java 17/21 and Android SDK platform 36, build-tools 36.0.0, and NDK 27.1.12297006
# are available on CI runners without pulling unpinned third-party GitHub Actions.
set -euo pipefail

ANDROID_SDK_PLATFORM="${ANDROID_SDK_PLATFORM:-android-36}"
ANDROID_BUILD_TOOLS="${ANDROID_BUILD_TOOLS:-36.0.0}"
ANDROID_NDK_VERSION="${ANDROID_NDK_VERSION:-27.1.12297006}"

# 1. Resolve JDK 21 (preferred) or JDK 17+.
choose_java_home() {
  local cand
  for cand in \
    "${JAVA_HOME_21_X64:-}" \
    "${JAVA_HOME_21_ARM64:-}" \
    "${JAVA_HOME:-}" \
    "${JAVA_HOME_17_X64:-}" \
    "${JAVA_HOME_17_ARM64:-}" \
    /usr/lib/jvm/temurin-21-jdk-amd64 \
    /usr/lib/jvm/temurin-21-jdk-arm64 \
    /usr/lib/jvm/java-21-openjdk-amd64 \
    /usr/lib/jvm/java-21-openjdk-arm64 \
    /usr/lib/jvm/temurin-17-jdk-amd64 \
    /usr/lib/jvm/java-17-openjdk-amd64; do
    if [[ -n "$cand" && -x "$cand/bin/java" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

if resolved_java="$(choose_java_home)"; then
  export JAVA_HOME="$resolved_java"
  export PATH="$JAVA_HOME/bin:$PATH"
fi

if ! command -v java >/dev/null 2>&1; then
  echo "error: Java 17+ is required for Android Gradle builds" >&2
  exit 1
fi

java_major="$(java -version 2>&1 | sed -n 's/.*version "\([0-9]*\).*/\1/p' | head -n 1)"
if [[ -z "$java_major" || "$java_major" -lt 17 ]]; then
  echo "error: Java 17+ is required, found major version '${java_major:-unknown}'" >&2
  exit 1
fi

# 2. Locate Android SDK root.
SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$SDK_ROOT" ]]; then
  for cand in /usr/local/lib/android/sdk "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
    if [[ -d "$cand" ]]; then
      SDK_ROOT="$cand"
      break
    fi
  done
fi

if [[ -z "$SDK_ROOT" || ! -d "$SDK_ROOT" ]]; then
  echo "error: Android SDK root not found (checked ANDROID_HOME, ANDROID_SDK_ROOT, and standard paths)" >&2
  exit 1
fi

export ANDROID_HOME="$SDK_ROOT"
export ANDROID_SDK_ROOT="$SDK_ROOT"

# 3. Locate sdkmanager if any pinned package needs installation.
find_sdkmanager() {
  local cand
  for cand in \
    "$SDK_ROOT/cmdline-tools/latest/bin/sdkmanager" \
    "$SDK_ROOT"/cmdline-tools/*/bin/sdkmanager \
    "$SDK_ROOT/tools/bin/sdkmanager"; do
    if [[ -x "$cand" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  command -v sdkmanager 2>/dev/null || return 1
}

missing_packages=()
[[ -d "$SDK_ROOT/platforms/$ANDROID_SDK_PLATFORM" ]] || missing_packages+=("platforms;$ANDROID_SDK_PLATFORM")
[[ -d "$SDK_ROOT/build-tools/$ANDROID_BUILD_TOOLS" ]] || missing_packages+=("build-tools;$ANDROID_BUILD_TOOLS")
[[ -d "$SDK_ROOT/ndk/$ANDROID_NDK_VERSION" ]] || missing_packages+=("ndk;$ANDROID_NDK_VERSION")

if [[ "${#missing_packages[@]}" -gt 0 ]]; then
  SDKMANAGER="$(find_sdkmanager || true)"
  if [[ -z "$SDKMANAGER" ]]; then
    echo "error: Missing Android SDK packages (${missing_packages[*]}) and sdkmanager was not found under $SDK_ROOT" >&2
    exit 1
  fi
  echo "Installing missing Android SDK packages: ${missing_packages[*]}"
  # Accept SDK licenses non-interactively before installing pinned components.
  set +o pipefail
  yes | "$SDKMANAGER" --sdk_root="$SDK_ROOT" --licenses >/dev/null
  set -o pipefail
  "$SDKMANAGER" --sdk_root="$SDK_ROOT" --install "${missing_packages[@]}"
fi

NDK_DIR="$SDK_ROOT/ndk/$ANDROID_NDK_VERSION"
BUILD_TOOLS_DIR="$SDK_ROOT/build-tools/$ANDROID_BUILD_TOOLS"

for req_dir in "$SDK_ROOT/platforms/$ANDROID_SDK_PLATFORM" "$BUILD_TOOLS_DIR" "$NDK_DIR"; do
  if [[ ! -d "$req_dir" ]]; then
    echo "error: Required Android SDK directory missing after setup: $req_dir" >&2
    exit 1
  fi
done

for tool in aapt2 apksigner zipalign; do
  if [[ ! -x "$BUILD_TOOLS_DIR/$tool" ]]; then
    echo "error: Expected Android build-tool missing: $BUILD_TOOLS_DIR/$tool" >&2
    exit 1
  fi
done

export ANDROID_NDK_HOME="$NDK_DIR"
export ANDROID_NDK_ROOT="$NDK_DIR"

if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    [[ -n "${JAVA_HOME:-}" ]] && echo "JAVA_HOME=$JAVA_HOME"
    echo "ANDROID_HOME=$ANDROID_HOME"
    echo "ANDROID_SDK_ROOT=$ANDROID_SDK_ROOT"
    echo "ANDROID_NDK_HOME=$ANDROID_NDK_HOME"
    echo "ANDROID_NDK_ROOT=$ANDROID_NDK_ROOT"
  } >> "$GITHUB_ENV"
fi

if [[ -n "${GITHUB_PATH:-}" ]]; then
  {
    [[ -n "${JAVA_HOME:-}" ]] && echo "$JAVA_HOME/bin"
    echo "$BUILD_TOOLS_DIR"
  } >> "$GITHUB_PATH"
fi

echo "Android SDK ready: platform=$ANDROID_SDK_PLATFORM build-tools=$ANDROID_BUILD_TOOLS ndk=$ANDROID_NDK_VERSION java=$java_major"
