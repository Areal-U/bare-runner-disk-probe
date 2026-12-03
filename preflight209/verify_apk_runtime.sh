#!/usr/bin/env bash
# Run the terminal APK checks with Jammy's system Python and pinned public inputs.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for tool in docker curl unzip; do command -v "$tool" >/dev/null; done

fetch() {
  local file=$1 size=$2 digest=$3 url=$4
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 2 --max-time 240 -o "$work/$file" "$url"
  [[ $(stat -c %s "$work/$file") == "$size" ]]
  echo "$digest  $work/$file" | sha256sum -c -
}
fetch official.apk 310878044 4108fe2788a79933ee21b504c4b3515f8fd7d3302f809384ea4114966f27ed6b \
  https://github.com/BareBrowser/bare-browser/releases/download/v2.0.10/Bare-2.0.10-arm64-v8a.apk
fetch tools.zip 66135704 01af179347cbcd9c208b7f8171f7b21f6dd1d2f85bcd15e88caa51d5d7b86060 \
  https://dl.google.com/android/repository/build-tools_r37_linux.zip
fetch platform.zip 67281901 840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d \
  https://dl.google.com/android/repository/platform-37.0_r02.zip
fetch public-chromium.keystore 2223 43ca0449e656278af91d7d1e95f5b14f559a633c156e6353ff1ecb690359b322 \
  https://raw.githubusercontent.com/chromium/chromium/52bdd21723d5db0c9ab11716d38feac74828cf84/build/android/chromium-debug.keystore
unzip -q "$work/tools.zip" 'android-37.0/aapt2' 'android-37.0/zipalign' 'android-37.0/lib64/libc++.so' 'android-37.0/lib/apksigner.jar' -d "$work/tools"
unzip -p "$work/platform.zip" android-37.0/android.jar > "$work/android.jar"
# Build the small QC image on the exact S6 builder base and signed package snapshot.
# No repository or owner files are copied into the image.
image=$(python3 -B -c 'import sys; sys.path.insert(0,"preflight209"); import builder_environment as b; print(b.IMAGE)')
snapshot=$(python3 -B -c 'import sys; sys.path.insert(0,"preflight209"); import builder_environment as b; print(b.SNAPSHOT)')
mkdir "$work/image"
cp /etc/ssl/certs/ca-certificates.crt "$work/image/ubuntu-mirror.crt"
cat > "$work/image/Dockerfile" <<'DOCKER'
ARG BASE
FROM ${BASE}
ARG SNAPSHOT
COPY ubuntu-mirror.crt /tmp/ubuntu-mirror.crt
RUN set -eu; \
    sed -i -E "s@http://(archive|security).ubuntu.com/ubuntu/?@${SNAPSHOT}/@g" /etc/apt/sources.list; \
    grep -qF "deb ${SNAPSHOT}/ jammy-security " /etc/apt/sources.list; \
    apt-get -qq -o Acquire::Retries=2 -o Acquire::https::CaInfo=/tmp/ubuntu-mirror.crt -o APT::Update::Error-Mode=any update; \
    DEBIAN_FRONTEND=noninteractive apt-get -qq -o Acquire::Retries=2 -o Acquire::https::CaInfo=/tmp/ubuntu-mirror.crt \
      install -y --no-install-recommends python3 python3.10=3.10.12-1~22.04.18 age openjdk-17-jre-headless; \
    rm -rf /var/lib/apt/lists/* /tmp/ubuntu-mirror.crt
DOCKER
docker build --platform linux/amd64 --build-arg "BASE=$image" --build-arg "SNAPSHOT=$snapshot" \
  --iidfile "$work/image-id" "$work/image"
printf 'QC builder base=%s snapshot=%s\n' "$image" "$snapshot"
docker run --rm --platform linux/amd64 --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$PWD/preflight209,dst=/exchange/r209,readonly" \
  --mount "type=bind,src=$PWD/preflight28,dst=/exchange/preflight28,readonly" \
  --mount "type=bind,src=$work,dst=/fixtures,readonly" \
  -w /exchange -e HOME=/tmp -e RUNNER_TEMP=/tmp -e R209_TEST_SDK=/fixtures/tools/android-37.0 \
  -e R209_ANDROID_JAR=/fixtures/android.jar -e R209_PUBLIC_TEST_KEY=/fixtures/public-chromium.keystore \
  -e R209_OFFICIAL_APK=/fixtures/official.apk "$(cat "$work/image-id")" /bin/bash -euc '
    dpkg-query -W python3.10 python3.10-minimal libpython3.10-minimal libpython3.10-stdlib
    echo "a2f33a6e006989270f4340528eb61f8f97366e00a5d1b602ac8672ea44fc56ae  /usr/bin/python3.10" | sha256sum -c -
    java -version
    age --version
    sha256sum "$R209_TEST_SDK/aapt2" "$R209_TEST_SDK/zipalign" "$R209_TEST_SDK/lib/apksigner.jar"
    /usr/bin/python3 -B /exchange/r209/verify_apk_runtime.py'
