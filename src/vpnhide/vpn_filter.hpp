#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace vpnhide {

enum class ProcNetKind {
    NONE = 0,
    ROUTE,       // /proc/net/route      (col 0 = Iface)
    IPV6_ROUTE,  // /proc/net/ipv6_route (last col = Iface)
    DEV,         // /proc/net/dev        (token before ':' = Iface)
    IF_INET6,    // /proc/net/if_inet6   (last col = Iface)
    ARP,         // /proc/net/arp        (last col = Device)
    IGMP,        // /proc/net/igmp{,6}   (any token = Iface)
};

// Returns true if `name` is a VPN tunnel interface (tun0, ppp0, wg0, tailscale0,
// ipsec0, utun0, pptp0, l2tp0, tap0, nordlynx, proton*, or COPG's "dumm" stub).
bool is_vpn_interface(const char *name);
bool is_vpn_interface_n(const char *name, size_t max_len);

// Dynamic hidden-ifindex cache (populated via if_indextoname & RTM_NEWLINK).
void mark_vpn_ifindex(int ifindex, bool is_vpn);
bool is_cached_vpn_ifindex(int ifindex);

// Path classifiers for sysfs / procfs interception.
bool is_blocked_vpn_path(const char *path);
bool is_net_dir_path(const char *path);
ProcNetKind classify_proc_net_file(const char *path);

// Filters VPN interface lines out of a /proc/net/* buffer.
std::string filter_proc_net_content(ProcNetKind kind, const std::string &raw);

// Filters NETLINK_ROUTE messages in-place inside `buf` of length `len`.
// Sets `saw_multi` to true if any dropped message had NLM_F_MULTI (and no NLMSG_DONE
// was retained), indicating the caller should read the next dump packet.
// `ifindex_resolver` maps an integer ifindex -> interface name (or nullptr).
using IfIndexResolver = const char *(*)(unsigned int ifindex, char *buf);
size_t filter_netlink_route_buffer(uint8_t *buf, size_t len,
                                   IfIndexResolver resolver,
                                   bool *saw_multi_without_done);

// Checks whether `pkg_name` has deep VPN hiding (:vpnn or :vpn) enabled in
// /data/system/copg_vpnn.txt or /data/adb/modules/COPG/COPG.json.
bool is_package_vpnn_enabled(const char *pkg_name, int module_dir_fd = -1);

}  // namespace vpnhide
