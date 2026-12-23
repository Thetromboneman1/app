// Runtime for @available(...) when building on Linux. Apple's clang links this
// from its own libclang_rt.ios.a, which no Linux toolchain ships. Same check as
// LLVM's compiler-rt (lib/builtins/os_version_check.c), without its fallback for
// iOS 12 and older.
#include <stdbool.h>
#include <stdint.h>

struct build_version {
    uint32_t platform;
    uint32_t version;
};

extern bool _availability_version_check(uint32_t count, struct build_version versions[]);

int32_t __isPlatformVersionAtLeast(uint32_t platform, uint32_t major, uint32_t minor,
                                   uint32_t subminor) {
    struct build_version version = {
        platform, ((major & 0xffff) << 16) | ((minor & 0xff) << 8) | (subminor & 0xff)};
    return _availability_version_check(1, &version);
}
