#!/usr/bin/env bash
# Run the terminal APK checks with Jammy's system Python and pinned public inputs.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for tool in docker curl unzip dpkg-deb tar; do command -v "$tool" >/dev/null; done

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
# Build offline from the same immutable base. Each package is pinned to the bytes
# in the signed Ubuntu index, including libexpat, which the base image does not contain.
image=$(python3 -B -c 'import sys; sys.path.insert(0,"preflight209"); import builder_environment as b; print(b.IMAGE)')
runtime="$work/image/root"
mkdir -p "$runtime"
pool=https://security.ubuntu.com/ubuntu/pool/main/p/python3.10
deb() {
  local name=$1 size=$2 digest=$3 url=$4
  fetch "$name" "$size" "$digest" "$url"
  dpkg-deb -x "$work/$name" "$runtime"
}
python_deb() {
  local name="${1}_3.10.12-1~22.04.18_amd64.deb"
  deb "$name" "$2" "$3" "$pool/$name"
}
python_deb python3.10-minimal 2277402 34e4c7383fdf2562d78321acfee5aa1f7b92be371dd79410496ad35cb773f326
python_deb python3.10 508494 10b62fd31bd0310a0b6391c04b67a1f6b33d180820b4a6cf7d25b55b993a15d7
python_deb libpython3.10-minimal 816508 ccbd08562769e0a38b34005dc8bde200838e6c6530cc04ac34525129ed42d847
python_deb libpython3.10-stdlib 1850286 ee09afbc981a4aaa00053f019eab6b45dcc4dbeb4ca4fcc4277eff539e09f228
expat=libexpat1_2.4.7-1ubuntu0.9_amd64.deb
deb "$expat" 96926 0ee31596316d2275ab351d11290c63e7547fff0ecd7f431e56855cb7c5f18588 \
  "https://launchpadlibrarian.net/877865687/$expat"
# The package uses /lib. Preserve the base image's /lib -> usr/lib link when copying the overlay.
mv "$runtime/lib/x86_64-linux-gnu"/libexpat.so.* "$runtime/usr/lib/x86_64-linux-gnu/"
rmdir "$runtime/lib/x86_64-linux-gnu" "$runtime/lib"
ln -s python3.10 "$runtime/usr/bin/python3"
fetch age.tar.gz 19405817 cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10 \
  https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz
fetch temurin.tar.gz 46737725 5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009 \
  'https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jre_x64_linux_hotspot_17.0.21.1_2.tar.gz'
mkdir -p "$runtime/usr/local/bin" "$runtime/opt/qc-jre"
tar -xzf "$work/age.tar.gz" --strip-components=1 -C "$runtime/usr/local/bin" age/age age/age-keygen
tar -xzf "$work/temurin.tar.gz" --strip-components=1 -C "$runtime/opt/qc-jre"
# Docker COPY makes the files root-owned. Only these public runtime inputs need to be readable by the test UID.
chmod -R a+rX "$runtime"
printf 'FROM %s\nCOPY root/ /\n' "$image" > "$work/image/Dockerfile"
docker build --platform linux/amd64 --network none --iidfile "$work/image-id" "$work/image"
printf 'QC builder base=%s; verified runtime packages copied without a package index\n' "$image"
docker run --rm --platform linux/amd64 --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$PWD/preflight209,dst=/exchange/r209,readonly" \
  --mount "type=bind,src=$PWD/preflight28,dst=/exchange/preflight28,readonly" \
  --mount "type=bind,src=$work,dst=/fixtures,readonly" \
  -w /exchange -e HOME=/tmp -e RUNNER_TEMP=/tmp -e R209_TEST_SDK=/fixtures/tools/android-37.0 \
  -e R209_ANDROID_JAR=/fixtures/android.jar -e R209_PUBLIC_TEST_KEY=/fixtures/public-chromium.keystore \
  -e R209_OFFICIAL_APK=/fixtures/official.apk "$(cat "$work/image-id")" /bin/bash -euc '
    export JAVA_HOME=/opt/qc-jre PATH="/opt/qc-jre/bin:/usr/local/bin:$PATH"
    echo "a2f33a6e006989270f4340528eb61f8f97366e00a5d1b602ac8672ea44fc56ae  /usr/bin/python3.10" | sha256sum -c -
    java -version
    age --version
    sha256sum "$R209_TEST_SDK/aapt2" "$R209_TEST_SDK/zipalign" "$R209_TEST_SDK/lib/apksigner.jar"
    /usr/bin/python3 -B /exchange/r209/verify_apk_runtime.py'
