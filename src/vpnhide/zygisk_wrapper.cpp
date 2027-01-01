#include "vpn_filter.hpp"
#include "vpn_hooks.hpp"
#include "zygisk_abi.hpp"

#include <android/dlext.h>
#include <android/log.h>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <unistd.h>

#define LOG_TAG "COPG_WRAPPER"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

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

void *open_core_library(int module_dir_fd) {
    if (g_core_handle) return g_core_handle;

    const std::string rel = std::string("zygisk/") + CORE_SO_NAME;
    const std::string abs = std::string(kModuleRoot) + "/" + rel;

    // Strategy 1: open via module dirfd + ANDROID_DLEXT_USE_LIBRARY_FD (works under strict Zygisk SELinux).
    if (module_dir_fd >= 0) {
        int fd = ::openat(module_dir_fd, rel.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            android_dlextinfo ext{};
            ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
            ext.library_fd = fd;
            g_core_handle = ::android_dlopen_ext(abs.c_str(), RTLD_NOW | RTLD_LOCAL, &ext);
            ::close(fd);
            if (g_core_handle) return g_core_handle;
            LOGW("android_dlopen_ext(fd) failed for %s: %s", abs.c_str(), ::dlerror());
        }
    }

    // Strategy 2: direct dlopen path (covered by sepolicy.rule + system_lib_file context).
    g_core_handle = ::dlopen(abs.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!g_core_handle) {
        LOGW("dlopen(%s) failed: %s", abs.c_str(), ::dlerror());
    }
    return g_core_handle;
}

// Intercept setOption so DLCLOSE_MODULE_LIBRARY does not unload our wrapper
// when upgraded VPN hooks must remain resident inside a :vpnn target app.
void proxy_set_option(void *impl, zygisk_abi::Option opt) {
    if (opt == zygisk_abi::DLCLOSE_MODULE_LIBRARY) {
        g_core_requested_dlclose = true;
        if (g_vpnhide_active) {
            // Defer/suppress unload — hooks stay resident for this process.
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

    // Strip ":process_suffix" to get base package name for COPG.json lookup.
    std::string base_pkg = g_current_pkg;
    const size_t colon = base_pkg.find(':');
    if (colon != std::string::npos) base_pkg.resize(colon);

    if (!base_pkg.empty()) {
        g_vpnhide_active = vpnhide::is_package_vpnn_enabled(base_pkg.c_str(), mod_dir_fd);
    }

    if (mod_dir_fd >= 0) {
        ::close(mod_dir_fd);
    }

    // Forward to upstream COPG core.
    if (g_core_abi && g_core_abi->preAppSpecialize) {
        g_core_abi->preAppSpecialize(g_core_abi->impl, args);
    }

    // If neither COPG core nor our VPN hider needs this process, let Zygisk unload cleanly.
    if (!g_vpnhide_active && !g_core_abi && g_host_table && g_host_table->setOption) {
        g_host_table->setOption(g_host_table->impl, zygisk_abi::DLCLOSE_MODULE_LIBRARY);
    }
}

void wrapper_post_app_specialize(void *, const void *args) {
    // 1. Let upstream COPG core finish its own postAppSpecialize first (Java hooks, etc.).
    if (g_core_abi && g_core_abi->postAppSpecialize) {
        g_core_abi->postAppSpecialize(g_core_abi->impl, args);
    }

    // 2. Install our upgraded multi-layer native tun0/VPN hooks on top.
    if (g_vpnhide_active) {
        LOGI("Activating upgraded native VPN/tun0 hider for %s", g_current_pkg.c_str());
        vpnhide::install_vpn_hooks(g_host_table, g_registered_api_version,
                                   g_self_base, g_core_base);
    }
}

void wrapper_pre_server_specialize(void *, zygisk_abi::ServerSpecializeArgs *args) {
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

    // Register with the Zygisk host using the EXACT API version requested by COPG core.
    if (!g_host_registered) {
        if (!init_host_registration(core_mod->api_version)) {
            return false;
        }
    }

    // Populate proxy_table with the host's filled function pointers.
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

    // Attempt 1: load upstream COPG core BEFORE host registerModule so we inherit its exact
    // Zygisk API version (v2/v3/v4) automatically.
    void *core = open_core_library(-1);
    if (!core) {
        // Attempt 2: register v4 first so we can use getModuleDir() + ANDROID_DLEXT_USE_LIBRARY_FD.
        if (!init_host_registration(4)) return;
        int dir_fd = g_host_table->getModuleDir ? g_host_table->getModuleDir(g_host_table->impl) : -1;
        core = open_core_library(dir_fd);
        if (dir_fd >= 0) ::close(dir_fd);
    }

    if (core) {
        auto core_entry = reinterpret_cast<FnZygiskModuleEntry>(
            ::dlsym(core, "zygisk_module_entry"));
        if (core_entry) {
            g_core_base = find_symbol_base(reinterpret_cast<const void *>(core_entry));
            g_proxy_table = *g_host_table;
            g_proxy_table.registerModule = &proxy_register_module;
            g_proxy_table.setOption = &proxy_set_option;
            core_entry(&g_proxy_table, env);
        } else {
            LOGW("Core library %s missing zygisk_module_entry", CORE_SO_NAME);
        }
    }

    // Ensure wrapper is registered even if core library wasn't present (standalone VPN-hide mode).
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
