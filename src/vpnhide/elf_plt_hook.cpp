#include "elf_plt_hook.hpp"

#include <cstring>
#include <elf.h>
#include <link.h>
#include <mutex>
#include <sys/mman.h>
#include <unistd.h>
#include <unordered_set>

namespace vpnhide {

namespace {

std::mutex g_elf_mu;
std::unordered_set<uintptr_t> g_patched_bases;

bool should_skip_elf(const char *name, uintptr_t base,
                     uintptr_t self_base, uintptr_t core_base) {
    if (base == 0 || base == self_base || base == core_base) return true;
    if (!name || name[0] == '\0') return false;
    if (std::strstr(name, "libcopg_core") != nullptr) return true;
    if (std::strstr(name, "libvpnhide") != nullptr) return true;
    if (std::strstr(name, "[vdso]") != nullptr) return true;

    const char *slash = std::strrchr(name, '/');
    const char *base_name = slash ? (slash + 1) : name;
    if (std::strcmp(base_name, "libc.so") == 0 ||
        std::strcmp(base_name, "libdl.so") == 0 ||
        std::strcmp(base_name, "libm.so") == 0 ||
        std::strcmp(base_name, "liblog.so") == 0 ||
        std::strcmp(base_name, "libz.so") == 0 ||
        std::strcmp(base_name, "linker") == 0 ||
        std::strcmp(base_name, "linker64") == 0) {
        return true;
    }
    return false;
}

inline uintptr_t resolve_dyn_addr(uintptr_t base, uintptr_t val) {
    if (val == 0) return 0;
    return (base != 0 && val >= base) ? val : (base + val);
}

inline bool is_plt_or_got_reloc(unsigned long r_type) {
#if defined(__aarch64__)
    return r_type == R_AARCH64_JUMP_SLOT || r_type == R_AARCH64_GLOB_DAT;
#elif defined(__arm__)
    return r_type == R_ARM_JUMP_SLOT || r_type == R_ARM_GLOB_DAT;
#elif defined(__x86_64__)
    return r_type == R_X86_64_JUMP_SLOT || r_type == R_X86_64_GLOB_DAT;
#elif defined(__i386__)
    return r_type == R_386_JMP_SLOT || r_type == R_386_GLOB_DAT;
#else
    (void)r_type;
    return false;
#endif
}

void *find_replacement(const char *sym_name, const PltHookSpec *specs, size_t count) {
    if (!sym_name || sym_name[0] == '\0') return nullptr;
    for (size_t i = 0; i < count; ++i) {
        if (specs[i].replacement && std::strcmp(sym_name, specs[i].symbol) == 0) {
            return specs[i].replacement;
        }
    }
    return nullptr;
}

void write_got_slot(uintptr_t slot_addr, void *replacement) {
    if (slot_addr == 0 || !replacement) return;
    auto *slot = reinterpret_cast<void **>(slot_addr);
    if (*slot == replacement) return;

    const long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return;
    const uintptr_t page_mask = ~static_cast<uintptr_t>(page_size - 1);
    void *page_start = reinterpret_cast<void *>(slot_addr & page_mask);

    if (::mprotect(page_start, static_cast<size_t>(page_size),
                   PROT_READ | PROT_WRITE) != 0) {
        return;
    }
    *slot = replacement;
    __builtin___clear_cache(reinterpret_cast<char *>(slot),
                            reinterpret_cast<char *>(slot + 1));
    ::mprotect(page_start, static_cast<size_t>(page_size), PROT_READ);
}

template <typename RelT>
void process_relocs(uintptr_t base, uintptr_t rel_addr, size_t rel_bytes,
                    const ElfW(Sym) *symtab, const char *strtab,
                    const PltHookSpec *specs, size_t spec_count) {
    if (rel_addr == 0 || rel_bytes == 0 || !symtab || !strtab) return;
    const size_t count = rel_bytes / sizeof(RelT);
    const auto *rels = reinterpret_cast<const RelT *>(rel_addr);
    for (size_t i = 0; i < count; ++i) {
        const unsigned long r_type =
#if defined(__LP64__)
            ELF64_R_TYPE(rels[i].r_info);
#else
            ELF32_R_TYPE(rels[i].r_info);
#endif
        if (!is_plt_or_got_reloc(r_type)) continue;

        const unsigned long r_sym =
#if defined(__LP64__)
            ELF64_R_SYM(rels[i].r_info);
#else
            ELF32_R_SYM(rels[i].r_info);
#endif
        const ElfW(Sym) &sym = symtab[r_sym];
        if (sym.st_name == 0) continue;
        const char *sym_name = strtab + sym.st_name;
        void *repl = find_replacement(sym_name, specs, spec_count);
        if (repl) {
            write_got_slot(base + rels[i].r_offset, repl);
        }
    }
}

void patch_single_elf(const struct dl_phdr_info *info,
                      const PltHookSpec *specs, size_t spec_count) {
    const uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
    const ElfW(Dyn) *dynamic = nullptr;

    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<const ElfW(Dyn) *>(base + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dynamic) return;

    uintptr_t symtab_addr = 0;
    uintptr_t strtab_addr = 0;
    uintptr_t jmprel_addr = 0;
    size_t pltrelsz = 0;
    uint64_t pltrel_type = 0;
    uintptr_t rela_addr = 0;
    size_t relasz = 0;
    uintptr_t rel_addr = 0;
    size_t relsz = 0;

    for (const ElfW(Dyn) *d = dynamic; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB:   symtab_addr = resolve_dyn_addr(base, d->d_un.d_ptr); break;
            case DT_STRTAB:   strtab_addr = resolve_dyn_addr(base, d->d_un.d_ptr); break;
            case DT_JMPREL:   jmprel_addr = resolve_dyn_addr(base, d->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz    = static_cast<size_t>(d->d_un.d_val);    break;
            case DT_PLTREL:   pltrel_type = static_cast<uint64_t>(d->d_un.d_val);  break;
            case DT_RELA:     rela_addr   = resolve_dyn_addr(base, d->d_un.d_ptr); break;
            case DT_RELASZ:   relasz      = static_cast<size_t>(d->d_un.d_val);    break;
            case DT_REL:      rel_addr    = resolve_dyn_addr(base, d->d_un.d_ptr); break;
            case DT_RELSZ:    relsz       = static_cast<size_t>(d->d_un.d_val);    break;
            default: break;
        }
    }

    if (!symtab_addr || !strtab_addr) return;
    const auto *symtab = reinterpret_cast<const ElfW(Sym) *>(symtab_addr);
    const char *strtab = reinterpret_cast<const char *>(strtab_addr);

    if (jmprel_addr && pltrelsz) {
        if (pltrel_type == DT_RELA) {
            process_relocs<ElfW(Rela)>(base, jmprel_addr, pltrelsz, symtab, strtab, specs, spec_count);
        } else if (pltrel_type == DT_REL) {
            process_relocs<ElfW(Rel)>(base, jmprel_addr, pltrelsz, symtab, strtab, specs, spec_count);
        }
    }
    if (rela_addr && relasz) {
        process_relocs<ElfW(Rela)>(base, rela_addr, relasz, symtab, strtab, specs, spec_count);
    }
    if (rel_addr && relsz) {
        process_relocs<ElfW(Rel)>(base, rel_addr, relsz, symtab, strtab, specs, spec_count);
    }
}

}  // namespace

void snapshot_loaded_elfs(uintptr_t self_base, uintptr_t core_base) {
    struct Ctx {
        uintptr_t self_base;
        uintptr_t core_base;
    } ctx{self_base, core_base};

    std::lock_guard<std::mutex> lock(g_elf_mu);
    ::dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
        auto *c = static_cast<Ctx *>(data);
        const uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
        if (base != 0) {
            g_patched_bases.insert(base);
        }
        (void)c;
        return 0;
    }, &ctx);
    if (self_base) g_patched_bases.insert(self_base);
    if (core_base) g_patched_bases.insert(core_base);
}

void patch_newly_loaded_elfs(uintptr_t self_base,
                             uintptr_t core_base,
                             const PltHookSpec *specs,
                             size_t spec_count) {
    if (!specs || spec_count == 0) return;

    struct Ctx {
        uintptr_t self_base;
        uintptr_t core_base;
        const PltHookSpec *specs;
        size_t spec_count;
    } ctx{self_base, core_base, specs, spec_count};

    std::lock_guard<std::mutex> lock(g_elf_mu);
    ::dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
        auto *c = static_cast<Ctx *>(data);
        const uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
        if (g_patched_bases.find(base) != g_patched_bases.end()) return 0;
        if (should_skip_elf(info->dlpi_name, base, c->self_base, c->core_base)) {
            g_patched_bases.insert(base);
            return 0;
        }
        g_patched_bases.insert(base);
        patch_single_elf(info, c->specs, c->spec_count);
        return 0;
    }, &ctx);
}

}  // namespace vpnhide
