#!/bin/bash
# Makes the application: build.sh [aarch64] [x86_64]
# Needs the SDK (ANDROID_HOME) with an NDK, a JDK, and rust for aarch64-linux-android and
# x86_64-linux-android. The program that loads the others, crates/guest, and the one for ARM of 32
# bits, crates/arm, are for Linux, and are built here too: in Windows, give their folder in
# SILOBOX_GUEST, with one for each processor.
# It is signed with SILOBOX_KEYSTORE, its key SILOBOX_KEY and its password SILOBOX_KEY_PASSWORD, or
# else with one that is only for tests. With SILOBOX_TEST=1 it also runs scripts, for tests/android.
set -eo pipefail
here=$(cd "$(dirname "$0")" && pwd); top=$here/../..
cd "$top"
own() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
sdk=$(own "${ANDROID_HOME:?where the SDK is}")
ndk=${ANDROID_NDK_HOME:-$(ls -d "$sdk"/ndk/* | sort -V | tail -1)}; ndk=$(own "$ndk")
tools=$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)
platform=$(ls -d "$sdk"/platforms/android-3[5-9]* | sort -V | tail -1)/android.jar
clang=$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin)
exe=; [[ "$OS" == Windows_NT ]] && exe=.exe
least=31
out=$(own "$top/target/android"); rm -rf "$out"; mkdir -p "$out/classes" "$out/java"
[ $# -gt 0 ] || set -- aarch64 x86_64
for processor in "$@"; do
    target=$processor-linux-android; name=${target//-/_}
    export "CARGO_TARGET_${name^^}_LINKER=$clang/clang$exe"
    # Newer telephones have pages of 16 KB.
    export "CARGO_TARGET_${name^^}_RUSTFLAGS=-Clink-arg=--target=$target$least -Clink-arg=-Wl,-z,max-page-size=16384"
    export "CC_$name=$clang/clang$exe" "AR_$name=$clang/llvm-ar$exe" "CFLAGS_$name=--target=$target$least"
    cargo build --release --locked --target "$target" -p silobox -p silobox-android
    case $processor in aarch64) folder=arm64-v8a ;; *) folder=$processor ;; esac
    mkdir -p "$out/lib/$folder"
    cp "target/$target/release/silobox" "$out/lib/$folder/libsilobox.so"
    cp "target/$target/release/libsilobox_android.so" "$out/lib/$folder/"
    if [ -n "$SILOBOX_GUEST" ]; then
        for one in guest arm; do
            [ $one = arm ] && [ "$processor" != aarch64 ] && continue
            cp "$SILOBOX_GUEST/$processor/silobox-$one" "$out/lib/$folder/libsilobox-$one.so"
        done
    else
        linux=$processor-unknown-linux-gnu
        for one in guest arm; do
            [ $one = arm ] && [ "$processor" != aarch64 ] && continue
            (cd crates/$one && CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=${AARCH64_LINKER:-aarch64-linux-gnu-gcc} \
                cargo build --release --locked --target "$linux")
            cp "crates/$one/target/$linux/release/silobox-$one" "$out/lib/$folder/libsilobox-$one.so"
        done
    fi
done
version=$(sed -n '/^\[workspace.package\]/,/^$/s/^version = "\(.*\)"/\1/p' Cargo.toml)
IFS=. read -r major minor patch <<< "${version%%-*}"
"$tools/aapt2$exe" compile --dir crates/android/res -o "$out/res.zip"
manifest=$out/AndroidManifest.xml; cp crates/android/AndroidManifest.xml "$manifest"
sources=(crates/android/java/dev/silobox/*.java); more=()
if [ -n "$SILOBOX_TEST" ]; then
    sources+=(tests/android/Test.java); more=(--debug-mode)
    sed -i 's|</application>|<activity android:name=".Test" android:exported="true" android:launchMode="singleTask" />&|' "$manifest"
fi
"$tools/aapt2$exe" link "${more[@]}" -o "$out/base.zip" -I "$platform" --manifest "$manifest" \
    --java "$out/java" --min-sdk-version $least --target-sdk-version 36 \
    --version-name "$version" --version-code $((major * 10000 + minor * 100 + patch)) "$out/res.zip"
javac -nowarn -source 11 -target 11 -cp "$platform" -d "$out/classes" \
    "${sources[@]}" "$out"/java/dev/silobox/*.java 2>&1 | grep -v "^warning\|^[0-9]* warning" || true
# shellcheck disable=SC2046
java -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --release --min-api $least --lib "$platform" \
    --output "$out" $(find "$out/classes" -name '*.class')
(cd "$out" && jar uf base.zip classes.dex lib)
if [ -n "$SILOBOX_TEST" ]; then
    # Another one, to be run inside.
    mkdir -p "$out/hello/classes"
    "$tools/aapt2$exe" link -o "$out/hello.apk" -I "$platform" --manifest tests/apk/AndroidManifest.xml
    javac -nowarn -source 11 -target 11 -cp "$platform" -d "$out/hello/classes" tests/apk/Main.java 2>/dev/null
    # shellcheck disable=SC2046
    java -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 --lib "$platform" \
        --output "$out/hello" $(find "$out/hello/classes" -name '*.class')
    jar uf "$out/hello.apk" -C "$out/hello" classes.dex
fi
apk=$out/silobox-v$version-android.apk
"$tools/zipalign$exe" -f -P 16 4 "$out/base.zip" "$apk"
key=${SILOBOX_KEY:-test}; export SILOBOX_KEY_PASSWORD=${SILOBOX_KEY_PASSWORD:-for-tests}
store=$SILOBOX_KEYSTORE
if [ -z "$store" ]; then
    store=$out/test.jks
    keytool -genkeypair -keystore "$store" -storepass "$SILOBOX_KEY_PASSWORD" -keypass "$SILOBOX_KEY_PASSWORD" \
        -alias "$key" -keyalg RSA -keysize 2048 -dname CN=test -validity 3650 2>/dev/null
fi
java -jar "$tools/lib/apksigner.jar" sign --ks "$store" --ks-key-alias "$key" \
    --ks-pass env:SILOBOX_KEY_PASSWORD --key-pass env:SILOBOX_KEY_PASSWORD "$apk"
rm -f "$apk.idsig"; ls -l "$apk"
