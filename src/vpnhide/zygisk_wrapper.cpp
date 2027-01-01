#include "vpn_filter.hpp"
#include "vpn_hooks.hpp"
#include "zygisk_abi.hpp"

#include <android/dlext.h>
#include <android/log.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <mutex>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>

#define LOG_TAG "COPG_WRAPPER"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef CORE_SO_NAME
#if defined(__aarch64__)
#define CORE_SO_NAME "libcopg_core_arm64-v8a.so"
#elif defined(__arm__)
#define CORE_SO_NAME "libcopg_core_armeabi-v7a.so"
#elif defined(__x86_64__)
#define CORE_SO_NAME "libcopg_core_x86_64.so"
#else
#define CORE_SO_NAME "libcopg_core.so"
#endif
#endif

namespace {

constexpr const char *kModuleRoot = "/data/adb/modules/COPG";
constexpr const char *kCoreBareSoname = "libcopg_core.so";

using FnZygiskModuleEntry    = void (*)(zygisk_abi::api_table *, JNIEnv *);
using FnZygiskCompanionEntry = void (*)(int);

zygisk_abi::api_table *g_host_table = nullptr;
zygisk_abi::api_table  g_proxy_table{};
zygisk_abi::module_abi g_wrapper_abi{};
zygisk_abi::module_abi *g_core_abi = nullptr;

JNIEnv   *g_env = nullptr;
void     *g_core_handle = nullptr;
uintptr_t g_self_base = 0;
uintptr_t g_core_base = 0;
long      g_registered_api_version = 4;
bool      g_host_registered = false;
bool      g_core_init_attempted = false;

bool        g_vpnhide_active = false;
bool        g_core_requested_dlclose = false;
std::string g_current_pkg;

uintptr_t find_symbol_base(const void *sym) {
    Dl_info info{};
    if (sym && ::dladdr(sym, &info) != 0) {
        return reinterpret_cast<uintptr_t>(info.dli_fbase);
    }
    return 0;
}

// Creates a non-isolated ANDROID_NAMESPACE_TYPE_SHARED (2) linker namespace
// linked to the default namespace so Bionic's is_accessible() check allows
// loading libcopg_core from /data/adb or an anonymous memfd even when Zygisk
// injected our wrapper inside an isolated namespace.
struct android_namespace_t *create_unrestricted_namespace() {
    static struct android_namespace_t *cached_ns = nullptr;
    static bool attempted = false;
    if (attempted) return cached_ns;
    attempted = true;

    constexpr uint64_t kNsTypeShared = 2;  // ANDROID_NAMESPACE_TYPE_SHARED (non-isolated)
    const char *search_paths =
#if defined(__LP64__)
        "/data/adb/modules/COPG/zygisk:/system/lib64:/system_ext/lib64:/vendor/lib64";
#else
        "/data/adb/modules/COPG/zygisk:/system/lib:/system_ext/lib:/vendor/lib";
#endif

    using FnCreateNs = struct android_namespace_t *(*)(
        const char *, const char *, const char *, uint64_t, const char *,
        struct android_namespace_t *);
    using FnLoaderCreateNs = struct android_namespace_t *(*)(
        const char *, const char *, const char *, uint64_t, const char *,
        struct android_namespace_t *, const void *);

    void *libdl_android = ::dlopen("libdl_android.so", RTLD_NOLOAD | RTLD_NOW);
    if (!libdl_android) libdl_android = ::dlopen("libdl_android.so", RTLD_NOW);

    FnCreateNs fn_create = nullptr;
    if (libdl_android) {
        fn_create = reinterpret_cast<FnCreateNs>(
            ::dlsym(libdl_android, "android_create_namespace"));
    }
    if (!fn_create) {
        fn_create = reinterpret_cast<FnCreateNs>(
            ::dlsym(RTLD_DEFAULT, "android_create_namespace"));
    }
    if (fn_create) {
        cached_ns = fn_create("copg_core_ns", search_paths, search_paths,
                              kNsTypeShared, "/:/data/adb/modules/COPG/zygisk", nullptr);
        if (cached_ns) {
            LOGI("Created unrestricted shared linker namespace via android_create_namespace");
            return cached_ns;
        }
    }

    auto fn_loader = reinterpret_cast<FnLoaderCreateNs>(
        ::dlsym(RTLD_DEFAULT, "__loader_android_create_namespace"));
    if (fn_loader) {
        void *libc_caller = ::dlsym(RTLD_DEFAULT, "malloc");
        cached_ns = fn_loader("copg_core_ns", search_paths, search_paths,
                              kNsTypeShared, "/:/data/adb/modules/COPG/zygisk",
                              nullptr, libc_caller);
        if (cached_ns) {
            LOGI("Created unrestricted shared linker namespace via __loader_android_create_namespace");
        }
    }
    return cached_ns;
}

void *try_dlopen_fd(int fd, struct android_namespace_t *ns, const char *label) {
    ::lseek(fd, 0, SEEK_SET);
    android_dlextinfo ext{};
    ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    ext.library_fd = fd;
    if (ns) {
        ext.flags |= ANDROID_DLEXT_USE_NAMESPACE;
        ext.library_namespace = ns;
    }
    void *h = ::android_dlopen_ext(kCoreBareSoname, RTLD_NOW | RTLD_LOCAL, &ext);
    if (h) {
        LOGI("Loaded %s via %s", CORE_SO_NAME, label);
    } else {
        LOGW("%s failed: %s", label, ::dlerror());
    }
    return h;
}

// Loads a shared object from an already-open file descriptor while bypassing
// Android's linker namespace path restrictions (/data/adb/... is rejected by
// isolated namespaces when passed as a filesystem path).
void *dlopen_from_fd_bypass(int src_fd) {
    if (src_fd < 0) return nullptr;

    struct android_namespace_t *unrestricted_ns = create_unrestricted_namespace();

    // Method 1: ANDROID_DLEXT_USE_LIBRARY_FD (+ unrestricted namespace if available).
    if (unrestricted_ns) {
        if (void *h = try_dlopen_fd(src_fd, unrestricted_ns, "library_fd+shared_ns")) {
            return h;
        }
    }
    if (void *h = try_dlopen_fd(src_fd, nullptr, "library_fd")) {
        return h;
    }

    // Method 2: copy bytes into anonymous memfd_create and dlopen via fd / /proc/self/fd.
    // Works even if /data/adb is mounted noexec or SELinux denies execute on adb_data_file.
    int mfd = static_cast<int>(::syscall(__NR_memfd_create, kCoreBareSoname, MFD_CLOEXEC));
    if (mfd >= 0) {
        ::lseek(src_fd, 0, SEEK_SET);
        char buf[16384];
        ssize_t n;
        bool copy_ok = true;
        while ((n = ::read(src_fd, buf, sizeof(buf))) > 0) {
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = ::write(mfd, buf + off, static_cast<size_t>(n - off));
                if (w <= 0) {
                    copy_ok = false;
                    break;
                }
                off += w;
            }
            if (!copy_ok) break;
        }
        if (copy_ok) {
            if (unrestricted_ns) {
                if (void *h = try_dlopen_fd(mfd, unrestricted_ns, "memfd+shared_ns")) {
                    ::close(mfd);
                    return h;
                }
            }
            if (void *h = try_dlopen_fd(mfd, nullptr, "memfd+library_fd")) {
                ::close(mfd);
                return h;
            }

            char fd_path[64];
            std::snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", mfd);
            void *h = ::dlopen(fd_path, RTLD_NOW | RTLD_LOCAL);
            if (h) {
                ::close(mfd);
                LOGI("Loaded %s via memfd + /proc/self/fd", CORE_SO_NAME);
                return h;
            }
            LOGW("memfd /proc/self/fd dlopen failed: %s", ::dlerror());
        }
        ::close(mfd);
    } else {
        LOGW("memfd_create failed: errno=%d", errno);
    }

    // Method 3: /proc/self/fd on the original fd directly.
    {
        char fd_path[64];
        std::snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", src_fd);
        void *h = ::dlopen(fd_path, RTLD_NOW | RTLD_LOCAL);
        if (h) {
            LOGI("Loaded %s via /proc/self/fd", CORE_SO_NAME);
            return h;
        }
        LOGW("/proc/self/fd dlopen failed: %s", ::dlerror());
    }

    return nullptr;
}

void *open_core_library(int module_dir_fd) {
    if (g_core_handle) return g_core_handle;

    const std::string rel = std::string("zygisk/") + CORE_SO_NAME;
    const std::string abs = std::string(kModuleRoot) + "/" + rel;

    int fd = -1;
    if (module_dir_fd >= 0) {
        fd = ::openat(module_dir_fd, rel.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            LOGW("openat(mod_dir_fd, %s) failed: errno=%d", rel.c_str(), errno);
        }
    }
    if (fd < 0) {
        fd = ::open(abs.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            LOGW("open(%s) failed: errno=%d", abs.c_str(), errno);
        }
    }

    if (fd >= 0) {
        g_core_handle = dlopen_from_fd_bypass(fd);
        ::close(fd);
        if (g_core_handle) return g_core_handle;
    }

    // Final fallback: direct path dlopen (works in root companion / permissive devices).
    g_core_handle = ::dlopen(abs.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (g_core_handle) {
        LOGI("Loaded %s via direct dlopen", CORE_SO_NAME);
    } else {
        LOGW("All load strategies failed for %s: %s", abs.c_str(), ::dlerror());
    }
    return g_core_handle;
}

// Forward declarations.
bool proxy_register_module(zygisk_abi::api_table *table, zygisk_abi::module_abi *core_mod);
void proxy_set_option(void *impl, zygisk_abi::Option opt);

// Ensures upstream COPG core is loaded and initialized via zygisk_module_entry().
// Safe to call in zygisk_module_entry (with module_dir_fd=-1) and lazily in
// preAppSpecialize / preServerSpecialize (with the valid getModuleDir() fd).
void ensure_core_loaded(int module_dir_fd) {
    if (g_core_abi) return;
    if (g_core_init_attempted && module_dir_fd < 0) return;

    void *core = open_core_library(module_dir_fd);
    if (!core) return;

    g_core_init_attempted = true;
    auto core_entry = reinterpret_cast<FnZygiskModuleEntry>(
        ::dlsym(core, "zygisk_module_entry"));
    if (!core_entry) {
        LOGW("Core library %s missing zygisk_module_entry", CORE_SO_NAME);
        return;
    }

    g_core_base = find_symbol_base(reinterpret_cast<const void *>(core_entry));
    g_proxy_table = *g_host_table;
    g_proxy_table.registerModule = &proxy_register_module;
    g_proxy_table.setOption = &proxy_set_option;
    core_entry(&g_proxy_table, g_env);
    LOGI("Initialized upstream COPG core (registered=%d, core_api=%ld)",
         g_core_abi ? 1 : 0, g_core_abi ? g_core_abi->api_version : -1L);
}

// Intercept setOption so DLCLOSE_MODULE_LIBRARY does not unload our wrapper
// when upgraded VPN hooks must remain resident inside a :vpnn target app.
void proxy_set_option(void *impl, zygisk_abi::Option opt) {
    if (opt == zygisk_abi::DLCLOSE_MODULE_LIBRARY) {
        g_core_requested_dlclose = true;
        if (g_vpnhide_active) {
            return;
        }
    }
    if (g_host_table && g_host_table->setOption) {
        g_host_table->setOption(impl, opt);
    }
}

void wrapper_pre_app_specialize(void *, void *args) {
    g_vpnhide_active = false;
    g_core_requested_dlclose = false;
    g_current_pkg.clear();

    int mod_dir_fd = -1;
    if (g_host_table && g_host_table->getModuleDir) {
        mod_dir_fd = g_host_table->getModuleDir(g_host_table->impl);
    }

    // Lazily load upstream COPG core if it couldn't open during zygisk_module_entry.
    if (!g_core_abi) {
        ensure_core_loaded(mod_dir_fd);
    }

    if (g_env && args) {
        jstring jnice = zygisk_abi::extract_nice_name(g_registered_api_version, args);
        if (jnice) {
            const char *raw = g_env->GetStringUTFChars(jnice, nullptr);
            if (raw) {
                g_current_pkg = raw;
                g_env->ReleaseStringUTFChars(jnice, raw);
            }
        }
    }

    std::string base_pkg = g_current_pkg;
    const size_t colon = base_pkg.find(':');
    if (colon != std::string::npos) base_pkg.resize(colon);

    if (!base_pkg.empty()) {
        g_vpnhide_active = vpnhide::is_package_vpnn_enabled(base_pkg.c_str(), mod_dir_fd);
    }

    if (mod_dir_fd >= 0) {
        ::close(mod_dir_fd);
    }

    if (g_core_abi && g_core_abi->preAppSpecialize) {
        g_core_abi->preAppSpecialize(g_core_abi->impl, args);
    }

    if (!g_vpnhide_active && !g_core_abi && g_host_table && g_host_table->setOption) {
        g_host_table->setOption(g_host_table->impl, zygisk_abi::DLCLOSE_MODULE_LIBRARY);
    }
}

void wrapper_post_app_specialize(void *, const void *args) {
    if (g_core_abi && g_core_abi->postAppSpecialize) {
        g_core_abi->postAppSpecialize(g_core_abi->impl, args);
    }

    if (g_vpnhide_active) {
        LOGI("Activating upgraded native VPN/tun0 hider for %s", g_current_pkg.c_str());
        vpnhide::install_vpn_hooks(g_host_table, g_registered_api_version,
                                   g_self_base, g_core_base);
    }
}

void wrapper_pre_server_specialize(void *, zygisk_abi::ServerSpecializeArgs *args) {
    if (!g_core_abi) {
        int mod_dir_fd = -1;
        if (g_host_table && g_host_table->getModuleDir) {
            mod_dir_fd = g_host_table->getModuleDir(g_host_table->impl);
        }
        ensure_core_loaded(mod_dir_fd);
        if (mod_dir_fd >= 0) ::close(mod_dir_fd);
    }

    if (g_core_abi && g_core_abi->preServerSpecialize) {
        g_core_abi->preServerSpecialize(g_core_abi->impl, args);
    }
}

void wrapper_post_server_specialize(void *, const zygisk_abi::ServerSpecializeArgs *args) {
    if (g_core_abi && g_core_abi->postServerSpecialize) {
        g_core_abi->postServerSpecialize(g_core_abi->impl, args);
    }
}

bool init_host_registration(long api_version) {
    if (g_host_registered) return true;
    g_registered_api_version = api_version;
    g_wrapper_abi.api_version = api_version;
    g_wrapper_abi.impl = nullptr;
    g_wrapper_abi.preAppSpecialize = &wrapper_pre_app_specialize;
    g_wrapper_abi.postAppSpecialize = &wrapper_post_app_specialize;
    g_wrapper_abi.preServerSpecialize = &wrapper_pre_server_specialize;
    g_wrapper_abi.postServerSpecialize = &wrapper_post_server_specialize;

    if (!g_host_table || !g_host_table->registerModule) return false;
    g_host_registered = g_host_table->registerModule(g_host_table, &g_wrapper_abi);
    return g_host_registered;
}

bool proxy_register_module(zygisk_abi::api_table *table, zygisk_abi::module_abi *core_mod) {
    if (!core_mod) return false;
    g_core_abi = core_mod;

    if (!g_host_registered) {
        if (!init_host_registration(core_mod->api_version)) {
            return false;
        }
    }

    *table = *g_host_table;
    table->registerModule = &proxy_register_module;
    table->setOption = &proxy_set_option;
    return true;
}

}  // namespace

extern "C" [[gnu::visibility("default")]]
void zygisk_module_entry(zygisk_abi::api_table *table, JNIEnv *env) {
    if (!table) return;
    g_host_table = table;
    g_env = env;
    g_self_base = find_symbol_base(reinterpret_cast<const void *>(&zygisk_module_entry));

    // Try loading upstream COPG core early (via fd/memfd bypass) so we can match
    // its exact Zygisk API version if /data/adb/modules/COPG is readable now.
    ensure_core_loaded(-1);

    // If core wasn't readable in onLoad (e.g., strict Zygisk Next SELinux where
    // getModuleDir() is only valid inside preAppSpecialize/preServerSpecialize),
    // register API v4 now and lazy-load core inside pre*Specialize using getModuleDir().
    if (!g_host_registered) {
        init_host_registration(4);
    }
}

extern "C" [[gnu::visibility("default")]]
void zygisk_companion_entry(int fd) {
    static std::once_flag once;
    static FnZygiskCompanionEntry core_companion = nullptr;

    std::call_once(once, []() {
        const std::string abs = std::string(kModuleRoot) + "/zygisk/" + CORE_SO_NAME;
        void *h = ::dlopen(abs.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            int f = ::open(abs.c_str(), O_RDONLY | O_CLOEXEC);
            if (f >= 0) {
                h = dlopen_from_fd_bypass(f);
                ::close(f);
            }
        }
        if (h) {
            core_companion = reinterpret_cast<FnZygiskCompanionEntry>(
                ::dlsym(h, "zygisk_companion_entry"));
        } else {
            LOGW("Companion dlopen(%s) failed: %s", abs.c_str(), ::dlerror());
        }
    });

    if (core_companion) {
        core_companion(fd);
    }
}
