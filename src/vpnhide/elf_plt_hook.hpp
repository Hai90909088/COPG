#pragma once

#include <cstddef>
#include <cstdint>

namespace vpnhide {

struct PltHookSpec {
    const char *symbol;
    void *replacement;
};

// Patches GOT/PLT entries in all currently loaded ELF objects that have not yet
// been patched (excluding self, libcopg_core, libc/libdl/linker/vdso).
// Safe to call after dlopen()/android_dlopen_ext() for newly loaded app .so libs.
void patch_newly_loaded_elfs(uintptr_t self_base,
                             uintptr_t core_base,
                             const PltHookSpec *specs,
                             size_t spec_count);

// Marks all currently loaded ELF base addresses as already handled (e.g., right
// after Zygisk's own pltHookCommit() finishes in postAppSpecialize).
void snapshot_loaded_elfs(uintptr_t self_base, uintptr_t core_base);

}  // namespace vpnhide
