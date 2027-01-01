#include "vpn_hooks.hpp"
#include "elf_plt_hook.hpp"
#include "vpn_filter.hpp"

#include <algorithm>
#include <android/dlext.h>
#include <android/log.h>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <link.h>
#include <linux/if_packet.h>
#include <linux/memfd.h>
#include <linux/netlink.h>
#include <linux/sockios.h>
#include <mutex>
#include <net/if.h>
#include <netinet/in.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef HAVE_SHADOWHOOK
#include "shadowhook.h"
#endif

#define LOG_TAG "COPG_VPNHIDE"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace vpnhide {

namespace {

uintptr_t g_self_base = 0;
uintptr_t g_core_base = 0;
bool g_hooks_installed = false;

// Thread-local re-entrancy guard prevents any possible recursion/deadlock when
// inline hooks are active on libc.so functions (openat, close, stat, recv, etc.).
thread_local int g_hook_depth = 0;

struct HookGuard {
    bool reentered;
    HookGuard() : reentered(g_hook_depth > 0) { ++g_hook_depth; }
    ~HookGuard() { --g_hook_depth; }
};

// ── Real libc / libdl function pointers (updated to trampolines by ShadowHook)
using FnGetifaddrs       = int (*)(struct ifaddrs **);
using FnFreeifaddrs      = void (*)(struct ifaddrs *);
using FnIfNameindex      = struct if_nameindex *(*)();
using FnIfFreenameindex  = void (*)(struct if_nameindex *);
using FnIfNametoindex    = unsigned int (*)(const char *);
using FnIfIndextoname    = char *(*)(unsigned int, char *);
using FnIoctl            = int (*)(int, int, ...);
using FnSocket           = int (*)(int, int, int);
using FnClose            = int (*)(int);
using FnDup              = int (*)(int);
using FnDup2             = int (*)(int, int);
using FnRecv             = ssize_t (*)(int, void *, size_t, int);
using FnRecvfrom         = ssize_t (*)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
using FnRecvmsg          = ssize_t (*)(int, struct msghdr *, int);
using FnSetsockopt       = int (*)(int, int, int, const void *, socklen_t);
using FnOpen             = int (*)(const char *, int, ...);
using FnOpen2            = int (*)(const char *, int);
using FnOpenat           = int (*)(int, const char *, int, ...);
using FnOpenat2          = int (*)(int, const char *, int);
using FnFopen            = FILE *(*)(const char *, const char *);
using FnAccess           = int (*)(const char *, int);
using FnFaccessat        = int (*)(int, const char *, int, int);
using FnStatRaw          = int (*)(const char *, void *);
using FnFstatatRaw       = int (*)(int, const char *, void *, int);
using FnOpendir          = DIR *(*)(const char *);
using FnReaddir          = struct dirent *(*)(DIR *);
using FnReaddir64        = struct dirent64 *(*)(DIR *);
using FnClosedir         = int (*)(DIR *);
using FnDlopen           = void *(*)(const char *, int);
using FnAndroidDlopenExt = void *(*)(const char *, int, const android_dlextinfo *);

FnGetifaddrs       real_getifaddrs       = nullptr;
FnFreeifaddrs      real_freeifaddrs      = nullptr;
FnIfNameindex      real_if_nameindex     = nullptr;
FnIfFreenameindex  real_if_freenameindex = nullptr;
FnIfNametoindex    real_if_nametoindex   = nullptr;
FnIfIndextoname    real_if_indextoname   = nullptr;
FnIoctl            real_ioctl            = nullptr;
FnSocket           real_socket           = nullptr;
FnClose            real_close            = nullptr;
FnDup              real_dup              = nullptr;
FnDup2             real_dup2             = nullptr;
FnRecv             real_recv             = nullptr;
FnRecvfrom         real_recvfrom         = nullptr;
FnRecvmsg          real_recvmsg          = nullptr;
FnSetsockopt       real_setsockopt       = nullptr;
FnOpen             real_open             = nullptr;
FnOpen2            real_open_2           = nullptr;
FnOpen             real_open64           = nullptr;
FnOpenat           real_openat           = nullptr;
FnOpenat2          real_openat_2         = nullptr;
FnOpenat           real_openat64         = nullptr;
FnFopen            real_fopen            = nullptr;
FnFopen            real_fopen64          = nullptr;
FnAccess           real_access           = nullptr;
FnFaccessat        real_faccessat        = nullptr;
FnStatRaw          real_stat             = nullptr;
FnStatRaw          real_stat64           = nullptr;
FnStatRaw          real_lstat            = nullptr;
FnStatRaw          real_lstat64          = nullptr;
FnFstatatRaw       real_fstatat          = nullptr;
FnFstatatRaw       real_fstatat64        = nullptr;
FnOpendir          real_opendir          = nullptr;
FnReaddir          real_readdir          = nullptr;
FnReaddir64        real_readdir64        = nullptr;
FnClosedir         real_closedir         = nullptr;
FnDlopen           real_dlopen           = nullptr;
FnAndroidDlopenExt real_android_dlopen_ext = nullptr;

// ── Tracking tables ──────────────────────────────────────────────────────────
std::mutex g_nl_mu;
std::unordered_set<int> g_nl_route_fds;

std::mutex g_dir_mu;
std::unordered_set<DIR *> g_filtered_dirs;

// Inline-storage node matching Bionic's single-free-per-node ifaddrs ABI.
// Bionic's real freeifaddrs() simply calls free(node) in a loop, so every
// InlineIfAddrNode is freed completely with zero memory leak.
struct InlineIfAddrNode {
    struct ifaddrs ifa;
    char name[IFNAMSIZ + 8];
    struct sockaddr_storage addr;
    struct sockaddr_storage netmask;
    struct sockaddr_storage ifu;
};

template <typename Fn>
void resolve_sym(void *lib, const char *name, Fn &out) {
    void *p = lib ? ::dlsym(lib, name) : nullptr;
    if (!p) p = ::dlsym(RTLD_DEFAULT, name);
    out = reinterpret_cast<Fn>(p);
}

bool resolve_real_symbols(void *&out_libc) {
    void *libc = ::dlopen("libc.so", RTLD_NOLOAD | RTLD_NOW);
    if (!libc) libc = ::dlopen("libc.so", RTLD_NOW);
    void *libdl = ::dlopen("libdl.so", RTLD_NOLOAD | RTLD_NOW);
    out_libc = libc;

    resolve_sym(libc, "getifaddrs", real_getifaddrs);
    resolve_sym(libc, "freeifaddrs", real_freeifaddrs);
    resolve_sym(libc, "if_nameindex", real_if_nameindex);
    resolve_sym(libc, "if_freenameindex", real_if_freenameindex);
    resolve_sym(libc, "if_nametoindex", real_if_nametoindex);
    resolve_sym(libc, "if_indextoname", real_if_indextoname);
    resolve_sym(libc, "ioctl", real_ioctl);
    resolve_sym(libc, "socket", real_socket);
    resolve_sym(libc, "close", real_close);
    resolve_sym(libc, "dup", real_dup);
    resolve_sym(libc, "dup2", real_dup2);
    resolve_sym(libc, "recv", real_recv);
    resolve_sym(libc, "recvfrom", real_recvfrom);
    resolve_sym(libc, "recvmsg", real_recvmsg);
    resolve_sym(libc, "setsockopt", real_setsockopt);
    resolve_sym(libc, "open", real_open);
    resolve_sym(libc, "__open_2", real_open_2);
    resolve_sym(libc, "open64", real_open64);
    resolve_sym(libc, "openat", real_openat);
    resolve_sym(libc, "__openat_2", real_openat_2);
    resolve_sym(libc, "openat64", real_openat64);
    resolve_sym(libc, "fopen", real_fopen);
    resolve_sym(libc, "fopen64", real_fopen64);
    resolve_sym(libc, "access", real_access);
    resolve_sym(libc, "faccessat", real_faccessat);
    resolve_sym(libc, "stat", real_stat);
    resolve_sym(libc, "stat64", real_stat64);
    resolve_sym(libc, "lstat", real_lstat);
    resolve_sym(libc, "lstat64", real_lstat64);
    resolve_sym(libc, "fstatat", real_fstatat);
    resolve_sym(libc, "fstatat64", real_fstatat64);
    resolve_sym(libc, "opendir", real_opendir);
    resolve_sym(libc, "readdir", real_readdir);
    resolve_sym(libc, "readdir64", real_readdir64);
    resolve_sym(libc, "closedir", real_closedir);

    resolve_sym(libdl, "dlopen", real_dlopen);
    resolve_sym(libdl, "android_dlopen_ext", real_android_dlopen_ext);

    return real_getifaddrs != nullptr && real_openat != nullptr;
}

const char *real_ifindex_resolver(unsigned int idx, char *buf) {
    if (!real_if_indextoname) return nullptr;
    return real_if_indextoname(idx, buf);
}

bool is_vpn_ifindex_live(int ifindex) {
    if (ifindex <= 0) return false;
    if (real_if_indextoname) {
        char buf[IFNAMSIZ + 1]{};
        if (real_if_indextoname(static_cast<unsigned int>(ifindex), buf) != nullptr) {
            const bool vpn = is_vpn_interface(buf);
            mark_vpn_ifindex(ifindex, vpn);
            return vpn;
        }
    }
    return is_cached_vpn_ifindex(ifindex);
}

size_t sockaddr_len(const struct sockaddr *sa) {
    if (!sa) return 0;
    switch (sa->sa_family) {
        case AF_INET:   return sizeof(struct sockaddr_in);
        case AF_INET6:  return sizeof(struct sockaddr_in6);
        case AF_PACKET: return sizeof(struct sockaddr_ll);
        default:        return sizeof(struct sockaddr);
    }
}

void copy_sockaddr(const struct sockaddr *src, struct sockaddr_storage &dst,
                   struct sockaddr **out_ptr) {
    if (!src) {
        *out_ptr = nullptr;
        return;
    }
    size_t sz = sockaddr_len(src);
    if (sz > sizeof(dst)) sz = sizeof(dst);
    std::memcpy(&dst, src, sz);
    *out_ptr = reinterpret_cast<struct sockaddr *>(&dst);
}

// ── 1. getifaddrs ────────────────────────────────────────────────────────────
int hook_getifaddrs(struct ifaddrs **ifap) {
    if (!real_getifaddrs) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (guard.reentered) {
        return real_getifaddrs(ifap);
    }

    struct ifaddrs *raw = nullptr;
    const int ret = real_getifaddrs(&raw);
    if (ret != 0 || !ifap) {
        if (raw && real_freeifaddrs) real_freeifaddrs(raw);
        return ret;
    }

    struct ifaddrs *head = nullptr;
    struct ifaddrs *tail = nullptr;

    for (struct ifaddrs *cur = raw; cur != nullptr; cur = cur->ifa_next) {
        if (cur->ifa_name && is_vpn_interface(cur->ifa_name)) {
            if (real_if_nametoindex) {
                unsigned int idx = real_if_nametoindex(cur->ifa_name);
                if (idx > 0) mark_vpn_ifindex(static_cast<int>(idx), true);
            }
            continue;
        }

        auto *node = static_cast<InlineIfAddrNode *>(std::calloc(1, sizeof(InlineIfAddrNode)));
        if (!node) continue;

        if (cur->ifa_name) {
            std::strncpy(node->name, cur->ifa_name, sizeof(node->name) - 1);
            node->ifa.ifa_name = node->name;
        }
        node->ifa.ifa_flags = cur->ifa_flags;
        copy_sockaddr(cur->ifa_addr, node->addr, &node->ifa.ifa_addr);
        copy_sockaddr(cur->ifa_netmask, node->netmask, &node->ifa.ifa_netmask);
        copy_sockaddr(cur->ifa_ifu.ifu_broadaddr, node->ifu, &node->ifa.ifa_ifu.ifu_broadaddr);
        node->ifa.ifa_data = nullptr;
        node->ifa.ifa_next = nullptr;

        if (!head) {
            head = &node->ifa;
            tail = &node->ifa;
        } else {
            tail->ifa_next = &node->ifa;
            tail = &node->ifa;
        }
    }

    if (real_freeifaddrs && raw) {
        real_freeifaddrs(raw);
    }
    *ifap = head;
    return 0;
}

// ── 2. if_nameindex / if_nametoindex / if_indextoname ────────────────────────
struct if_nameindex *hook_if_nameindex() {
    if (!real_if_nameindex) return nullptr;
    HookGuard guard;
    if (guard.reentered) return real_if_nameindex();

    struct if_nameindex *raw = real_if_nameindex();
    if (!raw) return nullptr;

    size_t keep = 0;
    for (size_t i = 0; raw[i].if_index != 0 || raw[i].if_name != nullptr; ++i) {
        if (raw[i].if_name && is_vpn_interface(raw[i].if_name)) {
            mark_vpn_ifindex(static_cast<int>(raw[i].if_index), true);
            continue;
        }
        ++keep;
    }

    auto *out = static_cast<struct if_nameindex *>(
        std::calloc(keep + 1, sizeof(struct if_nameindex)));
    if (!out) {
        if (real_if_freenameindex) real_if_freenameindex(raw);
        return nullptr;
    }

    size_t w = 0;
    for (size_t i = 0; raw[i].if_index != 0 || raw[i].if_name != nullptr; ++i) {
        if (raw[i].if_name && is_vpn_interface(raw[i].if_name)) continue;
        out[w].if_index = raw[i].if_index;
        out[w].if_name = raw[i].if_name ? ::strdup(raw[i].if_name) : nullptr;
        ++w;
    }
    out[w].if_index = 0;
    out[w].if_name = nullptr;

    if (real_if_freenameindex) real_if_freenameindex(raw);
    return out;
}

unsigned int hook_if_nametoindex(const char *ifname) {
    if (!real_if_nametoindex) return 0;
    HookGuard guard;
    if (!guard.reentered && is_vpn_interface(ifname)) {
        errno = ENODEV;
        return 0;
    }
    return real_if_nametoindex(ifname);
}

char *hook_if_indextoname(unsigned int ifindex, char *ifname) {
    if (!real_if_indextoname) {
        errno = ENXIO;
        return nullptr;
    }
    HookGuard guard;
    char *res = real_if_indextoname(ifindex, ifname);
    if (!guard.reentered && res && is_vpn_interface(res)) {
        mark_vpn_ifindex(static_cast<int>(ifindex), true);
        if (ifname) ifname[0] = '\0';
        errno = ENXIO;
        return nullptr;
    }
    return res;
}

// ── 3. ioctl ─────────────────────────────────────────────────────────────────
int hook_ioctl(int fd, int request, ...) {
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (!real_ioctl) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (guard.reentered) {
        return real_ioctl(fd, request, arg);
    }

    switch (static_cast<unsigned int>(request)) {
        case SIOCGIFFLAGS:
        case SIOCGIFADDR:
        case SIOCGIFDSTADDR:
        case SIOCGIFBRDADDR:
        case SIOCGIFNETMASK:
        case SIOCGIFMTU:
        case SIOCGIFHWADDR:
        case SIOCGIFINDEX:
        case SIOCGIFMETRIC:
        case SIOCGIFTXQLEN: {
            if (arg) {
                const auto *ifr = static_cast<const struct ifreq *>(arg);
                if (is_vpn_interface_n(ifr->ifr_name, IFNAMSIZ)) {
                    errno = ENODEV;
                    return -1;
                }
            }
            return real_ioctl(fd, request, arg);
        }
        case SIOCGIFNAME: {
            const int ret = real_ioctl(fd, request, arg);
            if (ret == 0 && arg) {
                auto *ifr = static_cast<struct ifreq *>(arg);
                if (is_vpn_interface_n(ifr->ifr_name, IFNAMSIZ)) {
                    mark_vpn_ifindex(ifr->ifr_ifindex, true);
                    ifr->ifr_name[0] = '\0';
                    errno = ENODEV;
                    return -1;
                }
            }
            return ret;
        }
        case SIOCGIFCONF: {
            const int ret = real_ioctl(fd, request, arg);
            if (ret == 0 && arg) {
                auto *ifc = static_cast<struct ifconf *>(arg);
                if (ifc->ifc_buf && ifc->ifc_len > 0) {
                    const size_t total = static_cast<size_t>(ifc->ifc_len) / sizeof(struct ifreq);
                    auto *reqs = ifc->ifc_req;
                    size_t kept = 0;
                    for (size_t i = 0; i < total; ++i) {
                        if (is_vpn_interface_n(reqs[i].ifr_name, IFNAMSIZ)) continue;
                        if (kept != i) {
                            std::memmove(&reqs[kept], &reqs[i], sizeof(struct ifreq));
                        }
                        ++kept;
                    }
                    ifc->ifc_len = static_cast<int>(kept * sizeof(struct ifreq));
                }
            }
            return ret;
        }
        default:
            return real_ioctl(fd, request, arg);
    }
}

// ── 4. Netlink socket tracking & recv / recvfrom / recvmsg / setsockopt ──────
bool is_tracked_nl_route(int fd, const struct sockaddr *src_addr) {
    if (src_addr && src_addr->sa_family == AF_NETLINK) return true;
    std::lock_guard<std::mutex> lock(g_nl_mu);
    return g_nl_route_fds.find(fd) != g_nl_route_fds.end();
}

int hook_socket(int domain, int type, int protocol) {
    if (!real_socket) {
        errno = ENOSYS;
        return -1;
    }
    const int fd = real_socket(domain, type, protocol);
    if (fd >= 0 && domain == AF_NETLINK && protocol == NETLINK_ROUTE) {
        HookGuard guard;
        if (!guard.reentered) {
            std::lock_guard<std::mutex> lock(g_nl_mu);
            g_nl_route_fds.insert(fd);
        }
    }
    return fd;
}

int hook_close(int fd) {
    if (fd >= 0 && g_hook_depth == 0) {
        HookGuard guard;
        if (!guard.reentered) {
            std::lock_guard<std::mutex> lock(g_nl_mu);
            g_nl_route_fds.erase(fd);
        }
    }
    return real_close ? real_close(fd) : -1;
}

int hook_dup(int oldfd) {
    const int newfd = real_dup ? real_dup(oldfd) : -1;
    if (newfd >= 0 && g_hook_depth == 0) {
        HookGuard guard;
        if (!guard.reentered) {
            std::lock_guard<std::mutex> lock(g_nl_mu);
            if (g_nl_route_fds.find(oldfd) != g_nl_route_fds.end()) {
                g_nl_route_fds.insert(newfd);
            }
        }
    }
    return newfd;
}

int hook_dup2(int oldfd, int newfd) {
    const int res = real_dup2 ? real_dup2(oldfd, newfd) : -1;
    if (res >= 0 && g_hook_depth == 0) {
        HookGuard guard;
        if (!guard.reentered) {
            std::lock_guard<std::mutex> lock(g_nl_mu);
            if (g_nl_route_fds.find(oldfd) != g_nl_route_fds.end()) {
                g_nl_route_fds.insert(res);
            } else {
                g_nl_route_fds.erase(res);
            }
        }
    }
    return res;
}

ssize_t hook_recv(int fd, void *buf, size_t len, int flags) {
    if (!real_recv) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (guard.reentered || !buf || (flags & MSG_PEEK) || !is_tracked_nl_route(fd, nullptr)) {
        return real_recv(fd, buf, len, flags);
    }
    for (int attempt = 0; attempt < 32; ++attempt) {
        const ssize_t n = real_recv(fd, buf, len, flags);
        if (n <= 0) return n;
        bool retry = false;
        const size_t out = filter_netlink_route_buffer(
            static_cast<uint8_t *>(buf), static_cast<size_t>(n),
            real_ifindex_resolver, &retry);
        if (out > 0 || !retry) return static_cast<ssize_t>(out);
    }
    return 0;
}

ssize_t hook_recvfrom(int fd, void *buf, size_t len, int flags,
                      struct sockaddr *src_addr, socklen_t *addrlen) {
    if (!real_recvfrom) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (guard.reentered || !buf || (flags & MSG_PEEK)) {
        return real_recvfrom(fd, buf, len, flags, src_addr, addrlen);
    }
    const bool known_nl = is_tracked_nl_route(fd, src_addr);
    for (int attempt = 0; attempt < 32; ++attempt) {
        const ssize_t n = real_recvfrom(fd, buf, len, flags, src_addr, addrlen);
        if (n <= 0) return n;
        if (!known_nl && (!src_addr || src_addr->sa_family != AF_NETLINK)) {
            return n;
        }
        bool retry = false;
        const size_t out = filter_netlink_route_buffer(
            static_cast<uint8_t *>(buf), static_cast<size_t>(n),
            real_ifindex_resolver, &retry);
        if (out > 0 || !retry) return static_cast<ssize_t>(out);
    }
    return 0;
}

ssize_t hook_recvmsg(int fd, struct msghdr *msg, int flags) {
    if (!real_recvmsg) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (guard.reentered || !msg || !msg->msg_iov || msg->msg_iovlen == 0 || (flags & MSG_PEEK)) {
        return real_recvmsg(fd, msg, flags);
    }
    const auto *sa = static_cast<const struct sockaddr *>(msg->msg_name);
    const bool known_nl = is_tracked_nl_route(fd, sa);

    for (int attempt = 0; attempt < 32; ++attempt) {
        const ssize_t n = real_recvmsg(fd, msg, flags);
        if (n <= 0) return n;

        const auto *post_sa = static_cast<const struct sockaddr *>(msg->msg_name);
        if (!known_nl && (!post_sa || post_sa->sa_family != AF_NETLINK)) {
            return n;
        }

        bool retry = false;
        size_t out = 0;

        if (msg->msg_iovlen == 1) {
            out = filter_netlink_route_buffer(
                static_cast<uint8_t *>(msg->msg_iov[0].iov_base),
                static_cast<size_t>(n),
                real_ifindex_resolver, &retry);
        } else {
            std::vector<uint8_t> flat(static_cast<size_t>(n));
            size_t copied = 0;
            for (size_t i = 0; i < static_cast<size_t>(msg->msg_iovlen) && copied < flat.size(); ++i) {
                const size_t chunk = std::min(msg->msg_iov[i].iov_len, flat.size() - copied);
                std::memcpy(flat.data() + copied, msg->msg_iov[i].iov_base, chunk);
                copied += chunk;
            }
            out = filter_netlink_route_buffer(flat.data(), flat.size(),
                                              real_ifindex_resolver, &retry);
            size_t written = 0;
            for (size_t i = 0; i < static_cast<size_t>(msg->msg_iovlen) && written < out; ++i) {
                const size_t chunk = std::min(msg->msg_iov[i].iov_len, out - written);
                std::memcpy(msg->msg_iov[i].iov_base, flat.data() + written, chunk);
                written += chunk;
            }
        }

        if (out > 0 || !retry) return static_cast<ssize_t>(out);
    }
    return 0;
}

int hook_setsockopt(int sockfd, int level, int optname,
                    const void *optval, socklen_t optlen) {
    if (!real_setsockopt) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (!guard.reentered && level == SOL_SOCKET && optval && optlen > 0) {
        if (optname == SO_BINDTODEVICE) {
            if (is_vpn_interface_n(static_cast<const char *>(optval),
                                   static_cast<size_t>(optlen))) {
                errno = ENODEV;
                return -1;
            }
        }
#ifdef SO_BINDTOIFINDEX
        if (optname == SO_BINDTOIFINDEX && optlen >= sizeof(int)) {
            int idx = 0;
            std::memcpy(&idx, optval, sizeof(int));
            if (is_vpn_ifindex_live(idx)) {
                errno = ENODEV;
                return -1;
            }
        }
#endif
    }
    return real_setsockopt(sockfd, level, optname, optval, optlen);
}

// ── 5. /proc/net/* & /sys/class/net/* interception ───────────────────────────
std::string resolve_at_path(int dirfd, const char *path) {
    if (!path) return {};
    if (path[0] == '/' || dirfd == AT_FDCWD || dirfd < 0) return path;

    const bool interesting =
        is_vpn_interface(path) ||
        std::strcmp(path, "route") == 0 ||
        std::strcmp(path, "ipv6_route") == 0 ||
        std::strcmp(path, "dev") == 0 ||
        std::strcmp(path, "if_inet6") == 0 ||
        std::strcmp(path, "arp") == 0 ||
        std::strcmp(path, "igmp") == 0 ||
        std::strcmp(path, "igmp6") == 0 ||
        std::strstr(path, "net/") != nullptr;
    if (!interesting) return path;

    char link_path[64];
    char dir_buf[512];
    std::snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", dirfd);
    const ssize_t n = ::readlink(link_path, dir_buf, sizeof(dir_buf) - 1);
    if (n <= 0) return path;
    dir_buf[n] = '\0';
    return std::string(dir_buf) + "/" + path;
}

int create_filtered_memfd(int real_fd, ProcNetKind kind, int flags) {
    std::string raw;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(real_fd, buf, sizeof(buf))) > 0) {
        if (raw.size() + static_cast<size_t>(n) > 2 * 1024 * 1024) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    const std::string clean = filter_proc_net_content(kind, raw);

    const unsigned int mfd_flags = (flags & O_CLOEXEC) ? MFD_CLOEXEC : 0U;
    int mfd = static_cast<int>(::syscall(__NR_memfd_create, "net", mfd_flags));
    if (mfd < 0) {
        ::lseek(real_fd, 0, SEEK_SET);
        return real_fd;
    }

    size_t written = 0;
    while (written < clean.size()) {
        const ssize_t w = ::write(mfd, clean.data() + written, clean.size() - written);
        if (w <= 0) break;
        written += static_cast<size_t>(w);
    }
    ::lseek(mfd, 0, SEEK_SET);
    if (real_close) real_close(real_fd); else ::syscall(__NR_close, real_fd);
    return mfd;
}

int common_openat(FnOpenat orig_openat, int dirfd, const char *pathname, int flags, mode_t mode) {
    if (!orig_openat) {
        errno = ENOSYS;
        return -1;
    }
    HookGuard guard;
    if (!guard.reentered && pathname) {
        const std::string full = resolve_at_path(dirfd, pathname);
        if (is_blocked_vpn_path(full.c_str())) {
            errno = ENOENT;
            return -1;
        }
        const ProcNetKind kind = classify_proc_net_file(full.c_str());
        if (kind != ProcNetKind::NONE && (flags & O_ACCMODE) == O_RDONLY) {
            const int real_fd = orig_openat(dirfd, pathname, flags, mode);
            if (real_fd < 0) return real_fd;
            return create_filtered_memfd(real_fd, kind, flags);
        }
    }
    return orig_openat(dirfd, pathname, flags, mode);
}

int hook_open(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || ((flags & O_TMPFILE) == O_TMPFILE)
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    return common_openat(real_openat, AT_FDCWD, pathname, flags, mode);
}

int hook_open_2(const char *pathname, int flags) {
    return common_openat(real_openat, AT_FDCWD, pathname, flags, 0);
}

int hook_open64(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || ((flags & O_TMPFILE) == O_TMPFILE)
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    return common_openat(real_openat64 ? real_openat64 : real_openat,
                         AT_FDCWD, pathname, flags, mode);
}

int hook_openat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || ((flags & O_TMPFILE) == O_TMPFILE)
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    return common_openat(real_openat, dirfd, pathname, flags, mode);
}

int hook_openat_2(int dirfd, const char *pathname, int flags) {
    return common_openat(real_openat, dirfd, pathname, flags, 0);
}

int hook_openat64(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT)
#ifdef O_TMPFILE
        || ((flags & O_TMPFILE) == O_TMPFILE)
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    return common_openat(real_openat64 ? real_openat64 : real_openat,
                         dirfd, pathname, flags, mode);
}

FILE *common_fopen(FnFopen orig_fopen, const char *pathname, const char *mode) {
    if (!orig_fopen) {
        errno = ENOSYS;
        return nullptr;
    }
    HookGuard guard;
    if (!guard.reentered && pathname) {
        if (is_blocked_vpn_path(pathname)) {
            errno = ENOENT;
            return nullptr;
        }
        const ProcNetKind kind = classify_proc_net_file(pathname);
        if (kind != ProcNetKind::NONE && mode && mode[0] == 'r') {
            int open_flags = O_RDONLY;
            if (std::strchr(mode, 'e') != nullptr) open_flags |= O_CLOEXEC;
            const int real_fd = real_openat ? real_openat(AT_FDCWD, pathname, open_flags, 0) : -1;
            if (real_fd < 0) return nullptr;
            const int fd = create_filtered_memfd(real_fd, kind, open_flags);
            FILE *fp = ::fdopen(fd, mode);
            if (!fp) {
                if (real_close) real_close(fd); else ::syscall(__NR_close, fd);
            }
            return fp;
        }
    }
    return orig_fopen(pathname, mode);
}

FILE *hook_fopen(const char *pathname, const char *mode) {
    return common_fopen(real_fopen, pathname, mode);
}

FILE *hook_fopen64(const char *pathname, const char *mode) {
    return common_fopen(real_fopen64 ? real_fopen64 : real_fopen, pathname, mode);
}

int hook_access(const char *pathname, int mode) {
    if (!real_access) return -1;
    HookGuard guard;
    if (!guard.reentered && is_blocked_vpn_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return real_access(pathname, mode);
}

int hook_faccessat(int dirfd, const char *pathname, int mode, int flags) {
    if (!real_faccessat) return -1;
    HookGuard guard;
    if (!guard.reentered && pathname &&
        is_blocked_vpn_path(resolve_at_path(dirfd, pathname).c_str())) {
        errno = ENOENT;
        return -1;
    }
    return real_faccessat(dirfd, pathname, mode, flags);
}

int hook_stat(const char *pathname, void *statbuf) {
    if (!real_stat) return -1;
    HookGuard guard;
    if (!guard.reentered && is_blocked_vpn_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return real_stat(pathname, statbuf);
}

int hook_stat64(const char *pathname, void *statbuf) {
    auto fn = real_stat64 ? real_stat64 : real_stat;
    if (!fn) return -1;
    HookGuard guard;
    if (!guard.reentered && is_blocked_vpn_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return fn(pathname, statbuf);
}

int hook_lstat(const char *pathname, void *statbuf) {
    if (!real_lstat) return -1;
    HookGuard guard;
    if (!guard.reentered && is_blocked_vpn_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return real_lstat(pathname, statbuf);
}

int hook_lstat64(const char *pathname, void *statbuf) {
    auto fn = real_lstat64 ? real_lstat64 : real_lstat;
    if (!fn) return -1;
    HookGuard guard;
    if (!guard.reentered && is_blocked_vpn_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return fn(pathname, statbuf);
}

int hook_fstatat(int dirfd, const char *pathname, void *statbuf, int flags) {
    if (!real_fstatat) return -1;
    HookGuard guard;
    if (!guard.reentered && pathname &&
        is_blocked_vpn_path(resolve_at_path(dirfd, pathname).c_str())) {
        errno = ENOENT;
        return -1;
    }
    return real_fstatat(dirfd, pathname, statbuf, flags);
}

int hook_fstatat64(int dirfd, const char *pathname, void *statbuf, int flags) {
    auto fn = real_fstatat64 ? real_fstatat64 : real_fstatat;
    if (!fn) return -1;
    HookGuard guard;
    if (!guard.reentered && pathname &&
        is_blocked_vpn_path(resolve_at_path(dirfd, pathname).c_str())) {
        errno = ENOENT;
        return -1;
    }
    return fn(dirfd, pathname, statbuf, flags);
}

// ── 6. opendir / readdir / readdir64 / closedir ──────────────────────────────
DIR *hook_opendir(const char *name) {
    if (!real_opendir) return nullptr;
    HookGuard guard;
    if (!guard.reentered && is_blocked_vpn_path(name)) {
        errno = ENOENT;
        return nullptr;
    }
    DIR *dir = real_opendir(name);
    if (!guard.reentered && dir && is_net_dir_path(name)) {
        std::lock_guard<std::mutex> lock(g_dir_mu);
        g_filtered_dirs.insert(dir);
    }
    return dir;
}

struct dirent *hook_readdir(DIR *dirp) {
    if (!real_readdir) return nullptr;
    HookGuard guard;
    if (guard.reentered) return real_readdir(dirp);

    bool filtered = false;
    {
        std::lock_guard<std::mutex> lock(g_dir_mu);
        filtered = (g_filtered_dirs.find(dirp) != g_filtered_dirs.end());
    }
    if (!filtered) return real_readdir(dirp);

    struct dirent *ent = nullptr;
    while ((ent = real_readdir(dirp)) != nullptr) {
        if (!is_vpn_interface(ent->d_name)) return ent;
    }
    return nullptr;
}

struct dirent64 *hook_readdir64(DIR *dirp) {
    if (!real_readdir64) return nullptr;
    HookGuard guard;
    if (guard.reentered) return real_readdir64(dirp);

    bool filtered = false;
    {
        std::lock_guard<std::mutex> lock(g_dir_mu);
        filtered = (g_filtered_dirs.find(dirp) != g_filtered_dirs.end());
    }
    if (!filtered) return real_readdir64(dirp);

    struct dirent64 *ent = nullptr;
    while ((ent = real_readdir64(dirp)) != nullptr) {
        if (!is_vpn_interface(ent->d_name)) return ent;
    }
    return nullptr;
}

int hook_closedir(DIR *dirp) {
    if (dirp && g_hook_depth == 0) {
        HookGuard guard;
        if (!guard.reentered) {
            std::lock_guard<std::mutex> lock(g_dir_mu);
            g_filtered_dirs.erase(dirp);
        }
    }
    return real_closedir ? real_closedir(dirp) : -1;
}

const PltHookSpec *get_hook_table(size_t &count);

// ── 7. dlopen / android_dlopen_ext (backup ELF patcher for non-ShadowHook ABIs)
void *hook_dlopen(const char *filename, int flag) {
    void *handle = real_dlopen ? real_dlopen(filename, flag) : nullptr;
    if (handle && g_hooks_installed) {
        size_t count = 0;
        const PltHookSpec *specs = get_hook_table(count);
        patch_newly_loaded_elfs(g_self_base, g_core_base, specs, count);
    }
    return handle;
}

void *hook_android_dlopen_ext(const char *filename, int flag,
                              const android_dlextinfo *extinfo) {
    void *handle = real_android_dlopen_ext
                       ? real_android_dlopen_ext(filename, flag, extinfo)
                       : nullptr;
    if (handle && g_hooks_installed) {
        size_t count = 0;
        const PltHookSpec *specs = get_hook_table(count);
        patch_newly_loaded_elfs(g_self_base, g_core_base, specs, count);
    }
    return handle;
}

const PltHookSpec *get_hook_table(size_t &count) {
    static const PltHookSpec kSpecs[] = {
        {"getifaddrs",         reinterpret_cast<void *>(&hook_getifaddrs)},
        {"if_nameindex",       reinterpret_cast<void *>(&hook_if_nameindex)},
        {"if_nametoindex",     reinterpret_cast<void *>(&hook_if_nametoindex)},
        {"if_indextoname",     reinterpret_cast<void *>(&hook_if_indextoname)},
        {"ioctl",              reinterpret_cast<void *>(&hook_ioctl)},
        {"socket",             reinterpret_cast<void *>(&hook_socket)},
        {"close",              reinterpret_cast<void *>(&hook_close)},
        {"dup",                reinterpret_cast<void *>(&hook_dup)},
        {"dup2",               reinterpret_cast<void *>(&hook_dup2)},
        {"recv",               reinterpret_cast<void *>(&hook_recv)},
        {"recvfrom",           reinterpret_cast<void *>(&hook_recvfrom)},
        {"recvmsg",            reinterpret_cast<void *>(&hook_recvmsg)},
        {"setsockopt",         reinterpret_cast<void *>(&hook_setsockopt)},
        {"open",               reinterpret_cast<void *>(&hook_open)},
        {"__open_2",           reinterpret_cast<void *>(&hook_open_2)},
        {"open64",             reinterpret_cast<void *>(&hook_open64)},
        {"openat",             reinterpret_cast<void *>(&hook_openat)},
        {"__openat_2",         reinterpret_cast<void *>(&hook_openat_2)},
        {"openat64",           reinterpret_cast<void *>(&hook_openat64)},
        {"fopen",              reinterpret_cast<void *>(&hook_fopen)},
        {"fopen64",            reinterpret_cast<void *>(&hook_fopen64)},
        {"access",             reinterpret_cast<void *>(&hook_access)},
        {"faccessat",          reinterpret_cast<void *>(&hook_faccessat)},
        {"stat",               reinterpret_cast<void *>(&hook_stat)},
        {"stat64",             reinterpret_cast<void *>(&hook_stat64)},
        {"lstat",              reinterpret_cast<void *>(&hook_lstat)},
        {"lstat64",            reinterpret_cast<void *>(&hook_lstat64)},
        {"fstatat",            reinterpret_cast<void *>(&hook_fstatat)},
        {"fstatat64",          reinterpret_cast<void *>(&hook_fstatat64)},
        {"opendir",            reinterpret_cast<void *>(&hook_opendir)},
        {"readdir",            reinterpret_cast<void *>(&hook_readdir)},
        {"readdir64",          reinterpret_cast<void *>(&hook_readdir64)},
        {"closedir",           reinterpret_cast<void *>(&hook_closedir)},
        {"dlopen",             reinterpret_cast<void *>(&hook_dlopen)},
        {"android_dlopen_ext", reinterpret_cast<void *>(&hook_android_dlopen_ext)},
    };
    count = sizeof(kSpecs) / sizeof(kSpecs[0]);
    return kSpecs;
}

bool should_skip_zygisk_elf(const char *name, uintptr_t base) {
    if (base == 0 || base == g_self_base || base == g_core_base) return true;
    if (!name || name[0] == '\0') return true;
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

#ifdef HAVE_SHADOWHOOK
template <typename Fn>
bool inline_hook_sym(void *libc, const char *name, Fn replacement, Fn &orig_slot) {
    void *target = libc ? ::dlsym(libc, name) : ::dlsym(RTLD_DEFAULT, name);
    if (!target) return false;

    // Avoid hooking the exact same address twice (e.g. openat64 == openat on 64-bit),
    // while still updating orig_slot to the existing ShadowHook trampoline!
    static std::unordered_map<void *, void *> hooked_addrs;
    auto it = hooked_addrs.find(target);
    if (it != hooked_addrs.end()) {
        orig_slot = reinterpret_cast<Fn>(it->second);
        return true;
    }

    void *orig = nullptr;
    void *stub = shadowhook_hook_func_addr(target, reinterpret_cast<void *>(replacement), &orig);
    if (stub && orig) {
        hooked_addrs.emplace(target, orig);
        orig_slot = reinterpret_cast<Fn>(orig);
        return true;
    }
    LOGW("ShadowHook(%s) failed: %s", name, shadowhook_to_errmsg(shadowhook_get_errno()));
    return false;
}

int install_shadowhook_libc(void *libc) {
    const int rc = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
    if (rc != 0) {
        LOGW("shadowhook_init failed: rc=%d (%s)", rc,
             shadowhook_to_errmsg(shadowhook_get_errno()));
        return 0;
    }

    int ok = 0;
    // Order: hook low-level Netlink & ioctl first so even if getifaddrs was already
    // patched by another library, Bionic's internal getifaddrs() netlink recv is scrubbed!
    ok += inline_hook_sym(libc, "socket",          &hook_socket,          real_socket) ? 1 : 0;
    ok += inline_hook_sym(libc, "close",           &hook_close,           real_close) ? 1 : 0;
    ok += inline_hook_sym(libc, "dup",             &hook_dup,             real_dup) ? 1 : 0;
    ok += inline_hook_sym(libc, "dup2",            &hook_dup2,            real_dup2) ? 1 : 0;
    ok += inline_hook_sym(libc, "recv",            &hook_recv,            real_recv) ? 1 : 0;
    ok += inline_hook_sym(libc, "recvfrom",        &hook_recvfrom,        real_recvfrom) ? 1 : 0;
    ok += inline_hook_sym(libc, "recvmsg",         &hook_recvmsg,         real_recvmsg) ? 1 : 0;
    ok += inline_hook_sym(libc, "setsockopt",      &hook_setsockopt,      real_setsockopt) ? 1 : 0;
    ok += inline_hook_sym(libc, "ioctl",           &hook_ioctl,           real_ioctl) ? 1 : 0;
    ok += inline_hook_sym(libc, "getifaddrs",      &hook_getifaddrs,      real_getifaddrs) ? 1 : 0;
    ok += inline_hook_sym(libc, "if_nameindex",    &hook_if_nameindex,    real_if_nameindex) ? 1 : 0;
    ok += inline_hook_sym(libc, "if_nametoindex",  &hook_if_nametoindex,  real_if_nametoindex) ? 1 : 0;
    ok += inline_hook_sym(libc, "if_indextoname",  &hook_if_indextoname,  real_if_indextoname) ? 1 : 0;
    ok += inline_hook_sym(libc, "openat",          &hook_openat,          real_openat) ? 1 : 0;
    ok += inline_hook_sym(libc, "__openat_2",      &hook_openat_2,        real_openat_2) ? 1 : 0;
    ok += inline_hook_sym(libc, "openat64",        &hook_openat64,        real_openat64) ? 1 : 0;
    ok += inline_hook_sym(libc, "open",            &hook_open,            real_open) ? 1 : 0;
    ok += inline_hook_sym(libc, "__open_2",        &hook_open_2,          real_open_2) ? 1 : 0;
    ok += inline_hook_sym(libc, "open64",          &hook_open64,          real_open64) ? 1 : 0;
    ok += inline_hook_sym(libc, "fopen",           &hook_fopen,           real_fopen) ? 1 : 0;
    ok += inline_hook_sym(libc, "fopen64",         &hook_fopen64,         real_fopen64) ? 1 : 0;
    ok += inline_hook_sym(libc, "access",          &hook_access,          real_access) ? 1 : 0;
    ok += inline_hook_sym(libc, "faccessat",       &hook_faccessat,       real_faccessat) ? 1 : 0;
    ok += inline_hook_sym(libc, "stat",            &hook_stat,            real_stat) ? 1 : 0;
    ok += inline_hook_sym(libc, "stat64",          &hook_stat64,          real_stat64) ? 1 : 0;
    ok += inline_hook_sym(libc, "lstat",           &hook_lstat,           real_lstat) ? 1 : 0;
    ok += inline_hook_sym(libc, "lstat64",         &hook_lstat64,         real_lstat64) ? 1 : 0;
    ok += inline_hook_sym(libc, "fstatat",         &hook_fstatat,         real_fstatat) ? 1 : 0;
    ok += inline_hook_sym(libc, "fstatat64",       &hook_fstatat64,       real_fstatat64) ? 1 : 0;
    ok += inline_hook_sym(libc, "opendir",         &hook_opendir,         real_opendir) ? 1 : 0;
    ok += inline_hook_sym(libc, "readdir",         &hook_readdir,         real_readdir) ? 1 : 0;
    ok += inline_hook_sym(libc, "readdir64",       &hook_readdir64,       real_readdir64) ? 1 : 0;
    ok += inline_hook_sym(libc, "closedir",        &hook_closedir,        real_closedir) ? 1 : 0;
    return ok;
}
#endif

}  // namespace

bool install_vpn_hooks(zygisk_abi::api_table *api,
                       long api_version,
                       uintptr_t self_base,
                       uintptr_t core_base) {
    if (g_hooks_installed) return true;
    void *libc = nullptr;
    if (!resolve_real_symbols(libc)) {
        LOGW("Failed to resolve core libc symbols; skipping native VPN hooks");
        return false;
    }

    g_self_base = self_base;
    g_core_base = core_base;

    int inline_count = 0;
#ifdef HAVE_SHADOWHOOK
    inline_count = install_shadowhook_libc(libc);
#endif

    // Also install Zygisk PLT hooks as fallback (for x86_64 or any symbol
    // ShadowHook did not inline-hook). When ShadowHook succeeded, skip PLT hooks
    // on dlopen/libc symbols already inline-hooked to avoid redundant overhead.
    bool zygisk_committed = false;
    if (inline_count == 0) {
        size_t spec_count = 0;
        const PltHookSpec *specs = get_hook_table(spec_count);

        if (api && api->pltHookCommit) {
            if (api_version >= 4 && api->pltHookRegisterV4) {
                struct RegCtx {
                    zygisk_abi::api_table *api;
                    const PltHookSpec *specs;
                    size_t spec_count;
                    std::unordered_set<uint64_t> seen_dev_ino;
                } ctx{api, specs, spec_count, {}};

                ::dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
                    auto *c = static_cast<RegCtx *>(data);
                    const uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
                    if (should_skip_zygisk_elf(info->dlpi_name, base)) return 0;

                    struct stat st{};
                    if (::stat(info->dlpi_name, &st) != 0) return 0;
                    const uint64_t key = (static_cast<uint64_t>(st.st_dev) << 32) ^
                                         static_cast<uint64_t>(st.st_ino);
                    if (!c->seen_dev_ino.insert(key).second) return 0;

                    for (size_t i = 0; i < c->spec_count; ++i) {
                        void *unused_old = nullptr;
                        c->api->pltHookRegisterV4(st.st_dev, st.st_ino,
                                                  c->specs[i].symbol,
                                                  c->specs[i].replacement,
                                                  &unused_old);
                    }
                    return 0;
                }, &ctx);

                zygisk_committed = api->pltHookCommit();
            } else if (api_version < 4 && api->pltHookRegisterV3) {
                for (size_t i = 0; i < spec_count; ++i) {
                    void *unused_old = nullptr;
                    api->pltHookRegisterV3(".*\\.so$", specs[i].symbol,
                                           specs[i].replacement, &unused_old);
                }
                if (api->pltHookExcludeV3) {
                    api->pltHookExcludeV3(".*/libc\\.so$", "");
                    api->pltHookExcludeV3(".*/libdl\\.so$", "");
                    api->pltHookExcludeV3(".*/libcopg_core.*\\.so$", "");
                }
                zygisk_committed = api->pltHookCommit();
            }
        }

        if (zygisk_committed) {
            snapshot_loaded_elfs(self_base, core_base);
        } else {
            patch_newly_loaded_elfs(self_base, core_base, specs, spec_count);
        }
    }

    g_hooks_installed = true;
    LOGI("Installed upgraded VPN/tun0 hooks (inline=%d, zygisk_plt=%d)",
         inline_count, zygisk_committed ? 1 : 0);
    return true;
}

}  // namespace vpnhide
