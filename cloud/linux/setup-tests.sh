#!/usr/bin/env bash
set -Eeuo pipefail

# Lets test.sh run on Ubuntu 24.04, without a Mac:
#
#   cloud/linux/setup-tests.sh <prefix>
#   PATH=<prefix>/shims:$PATH ./test.sh
#
# Builds GNUstep's Objective-C runtime and Foundation, which have the ARC, blocks
# and associated objects the tests use (Ubuntu's own packages don't), and adds the
# xcrun and plutil that test.sh calls. <prefix> can be cached: when it is already
# built, only the packages are installed.

PREFIX="${1:?usage: setup-tests.sh <prefix>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$PREFIX"
PREFIX="$(cd "$PREFIX" && pwd)"

sudo=()
[[ "$(id -u)" -eq 0 ]] || sudo=(sudo)
"${sudo[@]}" apt-get update -qq
"${sudo[@]}" apt-get install -y -qq --no-install-recommends clang lld cmake ninja-build make pkg-config \
    robin-map-dev libicu-dev libffi-dev libxml2-dev libcurl4-openssl-dev >/dev/null

fetch() { # fetch <directory> <repository> <commit>
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "https://github.com/$2" "$3"
    git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

build() {
    local src="$1"
    export CC=clang CXX=clang++ LDFLAGS="-fuse-ld=lld -L$PREFIX/lib -Wl,-rpath,$PREFIX/lib" CPPFLAGS="-I$PREFIX/include"
    local cmake=(cmake -G Ninja -B build -DCMAKE_BUILD_TYPE=Release "-DCMAKE_INSTALL_PREFIX=$PREFIX")

    fetch "$src/libobjc2" gnustep/libobjc2 e877e782fb965c4e870d2ecf6aff58dddc6290ae # v2.3
    (cd "$src/libobjc2" && "${cmake[@]}" -DTESTS=OFF -DGNUSTEP_INSTALL_TYPE=NONE && ninja -C build install)

    fetch "$src/libdispatch" swiftlang/swift-corelibs-libdispatch 137b6cf3060eae87d9b367c263619c2eca5d3aac # swift-6.0-RELEASE
    (cd "$src/libdispatch" && "${cmake[@]}" -DBUILD_TESTING=OFF "-DBlocksRuntime_INCLUDE_DIR=$PREFIX/include" \
        "-DBlocksRuntime_LIBRARIES=$PREFIX/lib/libobjc.so" && ninja -C build install)

    fetch "$src/make" gnustep/tools-make 14b3387a721c0bd74c83facb03a0b21bda2ea00f # 2.9.4
    (cd "$src/make" && ./configure "--prefix=$PREFIX" --with-layout=fhs --with-library-combo=ng-gnu-gnu \
        --with-runtime-abi=gnustep-2.0 && make install)

    fetch "$src/base" gnustep/libs-base 6307e474dd39e36eb2c5f6ee15ade8b51e337970 # 1.31.1
    (
        cd "$src/base"
        set +u
        # shellcheck disable=SC1091
        . "$PREFIX/share/GNUstep/Makefiles/GNUstep.sh"
        export LD_LIBRARY_PATH="$PREFIX/lib"
        ./configure --disable-tls --disable-xslt --disable-xml --disable-zeroconf
        make -j"$(nproc)" install
    )
    # Apple declares these with their real type, which property syntax needs.
    sed -i -E 's/^\+ \(id\)( *[A-Za-z]*[cC]haracterSet)/+ (NSCharacterSet*)\1/' "$PREFIX/include/Foundation/NSCharacterSet.h"
}

if [[ ! -f "$PREFIX/built" ]]; then
    src="$(mktemp -d)"
    if ! build "$src" >"$src/log" 2>&1; then
        tail -60 "$src/log" >&2
        echo "Error: building GNUstep failed" >&2
        exit 1
    fi
    rm -rf "$src"
    touch "$PREFIX/built"
fi

mkdir -p "$PREFIX/shims"
cat >"$PREFIX/shims/plutil" <<EOF
#!/usr/bin/env bash
exec python3 "$HERE/tests/lint_strings.py" "\$@"
EOF

# xcrun --sdk macosx clang ...: the same command against GNUstep. Apple's
# frameworks are dropped; tests/ has what the tests need from them.
cat >"$PREFIX/shims/xcrun" <<EOF
#!/usr/bin/env bash
set -euo pipefail
while [[ "\${1:-}" == --sdk || "\${1:-}" == -sdk ]]; do shift 2; done
[[ "\${1:-}" == clang ]] || { echo "xcrun (Linux): only clang is supported, not '\${1:-}'" >&2; exit 1; }
shift
args=() objc=0
while [[ \$# -gt 0 ]]; do
    case "\$1" in
        -framework) shift ;;
        *.m) objc=1 args+=("\$1") ;;
        *) args+=("\$1") ;;
    esac
    shift
done
if [[ "\$objc" -eq 1 ]]; then
    args=(-fobjc-runtime=gnustep-2.0 -fobjc-arc -fblocks -fexceptions -fobjc-exceptions
        -fconstant-string-class=NSConstantString -DGNUSTEP -DGNUSTEP_BASE_LIBRARY=1 -DGNU_GUI_LIBRARY=0
        -DGNU_RUNTIME=1 -DGNUSTEP_RUNTIME=1 -D_NONFRAGILE_ABI=1 -DOBJC2RUNTIME=1 -D_NATIVE_OBJC_EXCEPTIONS
        -include "$HERE/tests/prefix.h" "$HERE/tests/support.m" "\${args[@]}"
        "-L$PREFIX/lib" "-Wl,-rpath,$PREFIX/lib" -lgnustep-base -lobjc -ldispatch -licuuc)
fi
exec clang -fuse-ld=lld "-I$PREFIX/include" "-I$HERE/tests" "\${args[@]}" -lm
EOF
chmod +x "$PREFIX/shims/plutil" "$PREFIX/shims/xcrun"
echo "Tests can run with PATH=$PREFIX/shims:\$PATH"
