#pragma once

#include <jni.h>
#include <stdint.h>
#include <sys/types.h>

namespace zygisk_abi {

enum Option : int {
    FORCE_DENYLIST_UNMOUNT = 0,
    DLCLOSE_MODULE_LIBRARY = 1,
};

struct AppSpecializeArgsV1 {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;

    jboolean *const is_child_zygote;
    jboolean *const is_top_app;
    jobjectArray *const pkg_data_info_list;
    jobjectArray *const whitelisted_data_info_list;
    jboolean *const mount_data_dirs;
    jboolean *const mount_storage_dirs;
};

struct AppSpecializeArgsV4 {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jobjectArray &rlimits;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;

    jintArray *const fds_to_ignore;
    jboolean *const is_child_zygote;
    jboolean *const is_top_app;
    jobjectArray *const pkg_data_info_list;
    jobjectArray *const whitelisted_data_info_list;
    jboolean *const mount_data_dirs;
    jboolean *const mount_storage_dirs;
};

struct ServerSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jlong &permitted_capabilities;
    jlong &effective_capabilities;
};

// Binary-compatible layout for Zygisk module_abi (v1..v4).
struct module_abi {
    long api_version;
    void *impl;

    void (*preAppSpecialize)(void *, void *);
    void (*postAppSpecialize)(void *, const void *);
    void (*preServerSpecialize)(void *, ServerSpecializeArgs *);
    void (*postServerSpecialize)(void *, const ServerSpecializeArgs *);
};

// Binary-compatible layout for Zygisk api_table (v1..v4).
// Note: slots 3 and 4 differ in signature between v1-v3 and v4, so they are
// represented as unions matching the exact official zygisk.hpp ABI.
struct api_table {
    void *impl;
    bool (*registerModule)(api_table *, module_abi *);

    void (*hookJniNativeMethods)(JNIEnv *, const char *, JNINativeMethod *, int);

    union {
        void (*pltHookRegisterV3)(const char *, const char *, void *, void **);
        void (*pltHookRegisterV4)(dev_t, ino_t, const char *, void *, void **);
    };

    union {
        void (*pltHookExcludeV3)(const char *, const char *);
        void (*exemptFdV4)(int);
    };

    bool (*pltHookCommit)();
    int (*connectCompanion)(void *);
    void (*setOption)(void *, Option);
    int (*getModuleDir)(void *);
    uint32_t (*getFlags)(void *);
};

inline jstring extract_nice_name(long api_version, const void *args) {
    if (!args) return nullptr;
    if (api_version >= 4) {
        return static_cast<const AppSpecializeArgsV4 *>(args)->nice_name;
    }
    return static_cast<const AppSpecializeArgsV1 *>(args)->nice_name;
}

inline jint extract_uid(long api_version, const void *args) {
    if (!args) return -1;
    if (api_version >= 4) {
        return static_cast<const AppSpecializeArgsV4 *>(args)->uid;
    }
    return static_cast<const AppSpecializeArgsV1 *>(args)->uid;
}

}  // namespace zygisk_abi
