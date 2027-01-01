#include "vpn_filter.hpp"

#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace vpnhide {

namespace {

std::mutex g_ifindex_mu;
std::unordered_set<int> g_hidden_ifindices;

bool has_prefix(const char *s, const char *p) {
    return std::strncmp(s, p, std::strlen(p)) == 0;
}

bool match_prefix_digit_or_end(const char *name, const char *prefix) {
    const size_t plen = std::strlen(prefix);
    if (std::strncmp(name, prefix, plen) != 0) return false;
    const unsigned char next = static_cast<unsigned char>(name[plen]);
    return next == '\0' || std::isdigit(next) || next == '-' || next == '_';
}

bool extract_iface_after_prefix(const char *path, const char *prefix,
                                char *out, size_t out_size) {
    const size_t plen = std::strlen(prefix);
    if (std::strncmp(path, prefix, plen) != 0) return false;
    const char *rest = path + plen;
    while (*rest == '/') ++rest;
    if (*rest == '\0') return false;
    size_t i = 0;
    while (rest[i] != '\0' && rest[i] != '/' && i + 1 < out_size) {
        out[i] = rest[i];
        ++i;
    }
    out[i] = '\0';
    return i > 0;
}

bool is_ifindex_vpn(int ifindex, IfIndexResolver resolver) {
    if (ifindex <= 0) return false;
    if (resolver) {
        char buf[IFNAMSIZ + 1]{};
        const char *name = resolver(static_cast<unsigned int>(ifindex), buf);
        if (name && name[0] != '\0') {
            const bool vpn = is_vpn_interface(name);
            mark_vpn_ifindex(ifindex, vpn);
            return vpn;
        }
    }
    return is_cached_vpn_ifindex(ifindex);
}

bool read_file_fd(int fd, std::string &out, size_t max_bytes = 2 * 1024 * 1024) {
    out.clear();
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        if (out.size() + static_cast<size_t>(n) > max_bytes) break;
        out.append(buf, static_cast<size_t>(n));
    }
    return !out.empty();
}

bool read_file_path(const char *path, std::string &out) {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = read_file_fd(fd, out);
    ::close(fd);
    return ok;
}

bool check_plain_list(const std::string &content, const char *pkg) {
    const size_t pkg_len = std::strlen(pkg);
    size_t pos = 0;
    while (pos < content.size()) {
        size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) nl = content.size();
        size_t start = pos;
        size_t end = nl;
        while (start < end && std::isspace(static_cast<unsigned char>(content[start]))) ++start;
        while (end > start && std::isspace(static_cast<unsigned char>(content[end - 1]))) --end;
        if (end - start == pkg_len && std::memcmp(content.data() + start, pkg, pkg_len) == 0) {
            return true;
        }
        pos = nl + 1;
    }
    return false;
}

// Parses COPG.json string entries of the form "com.example.app:tag1:tag2".
// Returns true if `pkg` appears with `:vpnn` or `:vpn` (NOT `:vpns` alone).
bool check_copg_json(const std::string &json, const char *pkg) {
    const std::string needle = std::string("\"") + pkg + ":";
    size_t pos = 0;
    while ((pos = json.find(needle, pos)) != std::string::npos) {
        size_t tag_start = pos + needle.size();
        size_t quote_end = json.find('"', tag_start);
        if (quote_end == std::string::npos) break;

        size_t tpos = tag_start;
        while (tpos <= quote_end) {
            size_t colon = json.find(':', tpos);
            if (colon == std::string::npos || colon > quote_end) colon = quote_end;
            const size_t tlen = colon - tpos;
            if ((tlen == 4 && json.compare(tpos, 4, "vpnn") == 0) ||
                (tlen == 3 && json.compare(tpos, 3, "vpn") == 0)) {
                return true;
            }
            if (colon >= quote_end) break;
            tpos = colon + 1;
        }
        pos = quote_end + 1;
    }
    return false;
}

}  // namespace

bool is_vpn_interface(const char *name) {
    if (!name || name[0] == '\0') return false;

    // Exact match for COPG upstream's renamed stub ("dumm"), never "dummy0".
    if (std::strcmp(name, "dumm") == 0) return true;

    if (match_prefix_digit_or_end(name, "tun")) return true;
    if (match_prefix_digit_or_end(name, "tap")) return true;
    if (match_prefix_digit_or_end(name, "ppp")) return true;
    if (match_prefix_digit_or_end(name, "wg")) return true;
    if (match_prefix_digit_or_end(name, "utun")) return true;
    if (match_prefix_digit_or_end(name, "ipsec")) return true;
    if (match_prefix_digit_or_end(name, "pptp")) return true;
    if (match_prefix_digit_or_end(name, "l2tp")) return true;
    if (has_prefix(name, "tailscale")) return true;
    if (has_prefix(name, "nordlynx")) return true;
    if (has_prefix(name, "proton")) return true;
    if (has_prefix(name, "mullvad")) return true;
    if (has_prefix(name, "wireguard")) return true;
    if (has_prefix(name, "openvpn")) return true;
    if (has_prefix(name, "clash")) return true;
    if (has_prefix(name, "singbox") || has_prefix(name, "sing-box")) return true;
    if (has_prefix(name, "v2ray")) return true;
    if (has_prefix(name, "xray")) return true;

    return false;
}

bool is_vpn_interface_n(const char *name, size_t max_len) {
    if (!name || max_len == 0) return false;
    char buf[IFNAMSIZ + 8];
    const size_t limit = max_len < (sizeof(buf) - 1) ? max_len : (sizeof(buf) - 1);
    size_t n = 0;
    while (n < limit && name[n] != '\0') {
        buf[n] = name[n];
        ++n;
    }
    buf[n] = '\0';
    return is_vpn_interface(buf);
}

void mark_vpn_ifindex(int ifindex, bool is_vpn) {
    if (ifindex <= 0) return;
    std::lock_guard<std::mutex> lock(g_ifindex_mu);
    if (is_vpn) {
        g_hidden_ifindices.insert(ifindex);
    } else {
        g_hidden_ifindices.erase(ifindex);
    }
}

bool is_cached_vpn_ifindex(int ifindex) {
    if (ifindex <= 0) return false;
    std::lock_guard<std::mutex> lock(g_ifindex_mu);
    return g_hidden_ifindices.find(ifindex) != g_hidden_ifindices.end();
}

bool is_blocked_vpn_path(const char *path) {
    if (!path || path[0] != '/') return false;
    char iface[IFNAMSIZ + 8]{};
    static constexpr const char *kPrefixes[] = {
        "/sys/class/net/",
        "/sys/devices/virtual/net/",
        "/proc/sys/net/ipv4/conf/",
        "/proc/sys/net/ipv6/conf/",
        "/proc/sys/net/ipv4/neigh/",
        "/proc/sys/net/ipv6/neigh/",
    };
    for (const char *pfx : kPrefixes) {
        if (extract_iface_after_prefix(path, pfx, iface, sizeof(iface))) {
            return is_vpn_interface(iface);
        }
    }
    return false;
}

bool is_net_dir_path(const char *path) {
    if (!path || path[0] != '/') return false;
    size_t len = std::strlen(path);
    while (len > 1 && path[len - 1] == '/') --len;
    auto eq = [&](const char *target) {
        return std::strlen(target) == len && std::memcmp(path, target, len) == 0;
    };
    return eq("/sys/class/net") ||
           eq("/sys/devices/virtual/net") ||
           eq("/proc/sys/net/ipv4/conf") ||
           eq("/proc/sys/net/ipv6/conf") ||
           eq("/proc/sys/net/ipv4/neigh") ||
           eq("/proc/sys/net/ipv6/neigh");
}

ProcNetKind classify_proc_net_file(const char *path) {
    if (!path || !has_prefix(path, "/proc/")) return ProcNetKind::NONE;
    const char *p = path + 6;  // after "/proc/"
    const char *net_rel = nullptr;

    if (has_prefix(p, "net/")) {
        net_rel = p + 4;
    } else if (has_prefix(p, "self/net/")) {
        net_rel = p + 9;
    } else if (has_prefix(p, "thread-self/net/")) {
        net_rel = p + 16;
    } else if (std::isdigit(static_cast<unsigned char>(*p))) {
        while (std::isdigit(static_cast<unsigned char>(*p))) ++p;
        if (has_prefix(p, "/net/")) {
            net_rel = p + 5;
        }
    }

    if (!net_rel || *net_rel == '\0') return ProcNetKind::NONE;
    if (std::strcmp(net_rel, "route") == 0) return ProcNetKind::ROUTE;
    if (std::strcmp(net_rel, "ipv6_route") == 0) return ProcNetKind::IPV6_ROUTE;
    if (std::strcmp(net_rel, "dev") == 0) return ProcNetKind::DEV;
    if (std::strcmp(net_rel, "if_inet6") == 0) return ProcNetKind::IF_INET6;
    if (std::strcmp(net_rel, "arp") == 0) return ProcNetKind::ARP;
    if (std::strcmp(net_rel, "igmp") == 0 || std::strcmp(net_rel, "igmp6") == 0) {
        return ProcNetKind::IGMP;
    }
    return ProcNetKind::NONE;
}

static bool line_has_vpn_iface(ProcNetKind kind, const std::string &line) {
    if (line.empty()) return false;
    switch (kind) {
        case ProcNetKind::ROUTE: {
            size_t i = 0;
            while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
            size_t start = i;
            while (i < line.size() && !std::isspace(static_cast<unsigned char>(line[i]))) ++i;
            if (i <= start) return false;
            return is_vpn_interface_n(line.data() + start, i - start);
        }
        case ProcNetKind::DEV: {
            size_t colon = line.find(':');
            if (colon == std::string::npos) return false;
            size_t start = 0;
            while (start < colon && std::isspace(static_cast<unsigned char>(line[start]))) ++start;
            size_t end = colon;
            while (end > start && std::isspace(static_cast<unsigned char>(line[end - 1]))) --end;
            if (end <= start) return false;
            return is_vpn_interface_n(line.data() + start, end - start);
        }
        case ProcNetKind::IPV6_ROUTE:
        case ProcNetKind::IF_INET6:
        case ProcNetKind::ARP: {
            size_t end = line.size();
            while (end > 0 && std::isspace(static_cast<unsigned char>(line[end - 1]))) --end;
            size_t start = end;
            while (start > 0 && !std::isspace(static_cast<unsigned char>(line[start - 1]))) --start;
            if (end <= start) return false;
            return is_vpn_interface_n(line.data() + start, end - start);
        }
        case ProcNetKind::IGMP: {
            size_t i = 0;
            while (i < line.size()) {
                while (i < line.size() && (std::isspace(static_cast<unsigned char>(line[i])) || line[i] == ':')) ++i;
                size_t start = i;
                while (i < line.size() && !std::isspace(static_cast<unsigned char>(line[i])) && line[i] != ':') ++i;
                if (i > start && is_vpn_interface_n(line.data() + start, i - start)) {
                    return true;
                }
            }
            return false;
        }
        case ProcNetKind::NONE:
            return false;
    }
    return false;
}

std::string filter_proc_net_content(ProcNetKind kind, const std::string &raw) {
    if (kind == ProcNetKind::NONE || raw.empty()) return raw;
    std::string out;
    out.reserve(raw.size());
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        const bool has_nl = (nl != std::string::npos);
        const size_t line_end = has_nl ? nl : raw.size();
        std::string line = raw.substr(pos, line_end - pos);
        if (!line_has_vpn_iface(kind, line)) {
            out.append(line);
            if (has_nl) out.push_back('\n');
        }
        pos = has_nl ? (nl + 1) : raw.size();
    }
    return out;
}

static bool should_drop_nlmsg(struct nlmsghdr *nlh, IfIndexResolver resolver) {
    if (!nlh) return false;
    const uint16_t type = nlh->nlmsg_type;

    if (type == RTM_NEWLINK || type == RTM_DELLINK) {
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) return false;
        auto *ifi = static_cast<struct ifinfomsg *>(NLMSG_DATA(nlh));
        int rta_len = static_cast<int>(IFLA_PAYLOAD(nlh));
        bool matched_by_name = false;
        bool is_vpn = false;
        for (struct rtattr *rta = IFLA_RTA(ifi);
             RTA_OK(rta, rta_len);
             rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == IFLA_IFNAME) {
                const char *ifname = static_cast<const char *>(RTA_DATA(rta));
                const size_t payload = RTA_PAYLOAD(rta);
                is_vpn = is_vpn_interface_n(ifname, payload);
                matched_by_name = true;
                mark_vpn_ifindex(ifi->ifi_index, is_vpn);
                break;
            }
        }
        if (matched_by_name) return is_vpn;
        return is_ifindex_vpn(ifi->ifi_index, resolver);
    }

    if (type == RTM_NEWADDR || type == RTM_DELADDR) {
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return false;
        auto *ifa = static_cast<struct ifaddrmsg *>(NLMSG_DATA(nlh));
        if (is_ifindex_vpn(static_cast<int>(ifa->ifa_index), resolver)) return true;
        int rta_len = static_cast<int>(IFA_PAYLOAD(nlh));
        for (struct rtattr *rta = IFA_RTA(ifa);
             RTA_OK(rta, rta_len);
             rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == IFA_LABEL) {
                if (is_vpn_interface_n(static_cast<const char *>(RTA_DATA(rta)),
                                       RTA_PAYLOAD(rta))) {
                    mark_vpn_ifindex(static_cast<int>(ifa->ifa_index), true);
                    return true;
                }
            }
        }
        return false;
    }

    if (type == RTM_NEWROUTE || type == RTM_DELROUTE) {
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return false;
        auto *rtm = static_cast<struct rtmsg *>(NLMSG_DATA(nlh));
        int rta_len = static_cast<int>(RTM_PAYLOAD(nlh));
        for (struct rtattr *rta = RTM_RTA(rtm);
             RTA_OK(rta, rta_len);
             rta = RTA_NEXT(rta, rta_len)) {
            if ((rta->rta_type == RTA_OIF || rta->rta_type == RTA_IIF) &&
                RTA_PAYLOAD(rta) >= sizeof(int)) {
                int idx = 0;
                std::memcpy(&idx, RTA_DATA(rta), sizeof(int));
                if (is_ifindex_vpn(idx, resolver)) return true;
            } else if (rta->rta_type == RTA_MULTIPATH) {
                int nh_len = static_cast<int>(RTA_PAYLOAD(rta));
                for (auto *nh = static_cast<struct rtnexthop *>(RTA_DATA(rta));
                     RTNH_OK(nh, nh_len) && nh->rtnh_len >= sizeof(struct rtnexthop);
                     nh = RTNH_NEXT(nh)) {
                    if (is_ifindex_vpn(nh->rtnh_ifindex, resolver)) return true;
                    nh_len -= static_cast<int>(RTNH_ALIGN(nh->rtnh_len));
                }
            }
        }
        return false;
    }

    if (type == RTM_NEWNEIGH || type == RTM_DELNEIGH) {
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg))) return false;
        auto *ndm = static_cast<struct ndmsg *>(NLMSG_DATA(nlh));
        return is_ifindex_vpn(ndm->ndm_ifindex, resolver);
    }

    return false;
}

size_t filter_netlink_route_buffer(uint8_t *buf, size_t len,
                                   IfIndexResolver resolver,
                                   bool *saw_multi_without_done) {
    if (saw_multi_without_done) *saw_multi_without_done = false;
    if (!buf || len < sizeof(struct nlmsghdr)) return len;

    size_t write_off = 0;
    size_t read_off = 0;
    bool saw_multi = false;
    bool saw_done = false;

    while (read_off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh{};
        std::memcpy(&nlh, buf + read_off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) ||
            read_off + nlh.nlmsg_len > len) {
            // Preserve malformed trailing bytes untouched.
            const size_t tail = len - read_off;
            if (write_off != read_off) {
                std::memmove(buf + write_off, buf + read_off, tail);
            }
            write_off += tail;
            break;
        }

        const size_t aligned_len = NLMSG_ALIGN(nlh.nlmsg_len);
        const size_t step = (read_off + aligned_len <= len) ? aligned_len : nlh.nlmsg_len;

        if (nlh.nlmsg_flags & NLM_F_MULTI) saw_multi = true;
        if (nlh.nlmsg_type == NLMSG_DONE) saw_done = true;

        auto *msg_ptr = reinterpret_cast<struct nlmsghdr *>(buf + read_off);
        if (!should_drop_nlmsg(msg_ptr, resolver)) {
            if (write_off != read_off) {
                std::memmove(buf + write_off, buf + read_off, step);
            }
            write_off += step;
        }
        read_off += step;
    }

    if (saw_multi_without_done) {
        *saw_multi_without_done = (write_off == 0 && saw_multi && !saw_done);
    }
    return write_off;
}

bool is_package_vpnn_enabled(const char *pkg_name, int module_dir_fd) {
    if (!pkg_name || pkg_name[0] == '\0') return false;

    // 1. Fast path: flat target list written by WebUI (/data/system/copg_vpnn.txt)
    std::string content;
    if (read_file_path("/data/system/copg_vpnn.txt", content)) {
        if (check_plain_list(content, pkg_name)) return true;
    }

    // 2. Canonical source: COPG.json (supports existing configs without re-saving)
    if (module_dir_fd >= 0) {
        int fd = ::openat(module_dir_fd, "COPG.json", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            bool ok = read_file_fd(fd, content);
            ::close(fd);
            if (ok && check_copg_json(content, pkg_name)) return true;
        }
    }

    if (read_file_path("/data/adb/modules/COPG/COPG.json", content)) {
        if (check_copg_json(content, pkg_name)) return true;
    }

    return false;
}

}  // namespace vpnhide
