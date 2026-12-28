#!/usr/bin/env bash
set -Eeuo pipefail

# Sets up an iOS toolchain on Ubuntu 24.04 (x86_64), so NeoFreeBird builds
# without a Mac:
#
#   THEOS=<theos checkout> cloud/linux/setup-toolchain.sh <bin-dir>
#   PATH=<bin-dir>:$PATH make SIDELOADED=1
#
# The iOS 26.5 SDK's module maps need clang 20 or newer, and the clang that Theos
# ships for Linux is 11, so clang, lld and the Mach-O tools come from apt.llvm.org.
# The iPhoneOS26.5 and iPhoneOS16.5 SDKs must already be in $THEOS/sdks.

LLVM=21
KEY_FINGERPRINT=6084F3CF814B57C1CF12EFD515CF4D18AF4F7421

BIN="${1:?usage: setup-toolchain.sh <bin-dir>}"
: "${THEOS:?set THEOS to a Theos checkout}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$BIN"
BIN="$(cd "$BIN" && pwd)"
SDK="$THEOS/sdks/iPhoneOS26.5.sdk"
[[ -d "$SDK" ]] || { echo "Error: $SDK not found" >&2; exit 1; }

sudo=()
[[ "$(id -u)" -eq 0 ]] || sudo=(sudo)

if [[ ! -x "/usr/lib/llvm-$LLVM/bin/clang" || ! -x "/usr/lib/llvm-$LLVM/bin/ld64.lld" ]]; then
    key="$(mktemp)"
    curl -fsSL --retry 3 https://apt.llvm.org/llvm-snapshot.gpg.key -o "$key"
    gpg --show-keys --with-colons "$key" | grep -q "^fpr:.*:$KEY_FINGERPRINT:" ||
        { echo "Error: unexpected apt.llvm.org signing key" >&2; exit 1; }
    "${sudo[@]}" install -m 644 "$key" /etc/apt/keyrings/llvm.asc
    echo "deb [signed-by=/etc/apt/keyrings/llvm.asc] https://apt.llvm.org/noble/ llvm-toolchain-noble-$LLVM main" |
        "${sudo[@]}" tee /etc/apt/sources.list.d/llvm.list >/dev/null
    "${sudo[@]}" apt-get update -qq
    "${sudo[@]}" apt-get install -y -qq "clang-$LLVM" "lld-$LLVM" "llvm-$LLVM"
fi
LLVM_BIN="/usr/lib/llvm-$LLVM/bin"

# Theos looks for its tools here on Linux.
TOOLS="$THEOS/toolchain/linux/iphone/bin"
mkdir -p "$TOOLS"
wrap() { # wrap <file> <command line>
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$1.new"
    chmod +x "$1.new"
    mv -f "$1.new" "$1"
}
for c in clang clang++; do
    wrap "$TOOLS/$c" "exec $LLVM_BIN/$c -fuse-ld=lld -Wno-unused-command-line-argument \"\$@\""
done
wrap "$TOOLS/ld" "exec $LLVM_BIN/ld64.lld \"\$@\""
# Theos ad-hoc signs each dylib with ldid. sign_ipa_linux.py signs every one of
# them again with the real certificate, so nothing is needed here.
wrap "$TOOLS/ldid" "exit 0"
for t in ar ranlib nm strip lipo otool install-name-tool dsymutil libtool-darwin; do
    case "$t" in
        dsymutil) from="$LLVM_BIN/dsymutil" to=dsymutil ;;
        libtool-darwin) from="$LLVM_BIN/llvm-libtool-darwin" to=libtool ;;
        *) from="$LLVM_BIN/llvm-$t" to="${t//-/_}" ;;
    esac
    ln -sfn "$from" "$TOOLS/$to"
done
# The names Makefiles and scripts call directly on a Mac.
ln -sfn "$LLVM_BIN/llvm-otool" "$BIN/otool"
ln -sfn "$LLVM_BIN/llvm-install-name-tool" "$BIN/install_name_tool"

# Just enough xcrun for OpenSSL's ios64-xcrun target (build-ffmpeg.sh).
cat > "$BIN/xcrun" <<EOF
#!/usr/bin/env bash
while [[ "\${1:-}" == -sdk || "\${1:-}" == --sdk ]]; do shift 2; done
tool="\$1"; shift
case "\$tool" in
    cc|clang) exec "$TOOLS/clang" -target arm64-apple-ios15.0 -isysroot "$SDK" "\$@" ;;
    *) exec "$TOOLS/\$tool" "\$@" ;;
esac
EOF
chmod +x "$BIN/xcrun"

# clang links this by itself when it exists; see os_version_check.c.
RT="$("$LLVM_BIN/clang" -print-resource-dir)/lib/darwin"
obj="$(mktemp -d)/os_version_check.o"
"$BIN/xcrun" clang -Os -c "$HERE/os_version_check.c" -o "$obj"
"$LLVM_BIN/llvm-ar" rcs "${obj%.o}.a" "$obj"
"${sudo[@]}" install -D -m 644 "${obj%.o}.a" "$RT/libclang_rt.ios.a"

# Two spots in upstream's source, left as upstream has them, compile only with
# Apple's clang, so this checkout gets a patch that changes no behaviour. If
# upstream edits those spots, this stops the build rather than skipping it.
REPO="$(cd "$HERE/../.." && pwd)"
PATCH="$HERE/upstream-clang.patch"
if ! git -C "$REPO" apply --reverse --check "$PATCH" 2>/dev/null; then
    git -C "$REPO" apply "$PATCH"
fi

echo "iOS toolchain ready: $("$TOOLS/clang" --version | head -1)"
