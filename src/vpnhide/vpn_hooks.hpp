#pragma once

#include "zygisk_abi.hpp"
#include <cstdint>

namespace vpnhide {

// Installs all native VPN/tun0 hiding hooks inside the current app process
// using Zygisk's pltHookRegister/pltHookCommit + runtime dlopen hook for
// dynamically loaded native libraries.
bool install_vpn_hooks(zygisk_abi::api_table *api,
                       long api_version,
                       uintptr_t self_base,
                       uintptr_t core_base);

}  // namespace vpnhide
