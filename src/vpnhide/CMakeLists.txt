cmake_minimum_required(VERSION 3.22.1)
project(copg_vpnhide LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT DEFINED CORE_SO_NAME)
  set(CORE_SO_NAME "libcopg_core_${ANDROID_ABI}.so")
endif()

add_library(copg_vpnhide SHARED
  zygisk_wrapper.cpp
  vpn_hooks.cpp
  vpn_filter.cpp
  elf_plt_hook.cpp
)

target_compile_definitions(copg_vpnhide PRIVATE
  CORE_SO_NAME="${CORE_SO_NAME}"
)

target_compile_options(copg_vpnhide PRIVATE
  -O2
  -fvisibility=hidden
  -fvisibility-inlines-hidden
  -ffunction-sections
  -fdata-sections
  -Wall
  -Wextra
  -Wno-unused-parameter
)

target_link_options(copg_vpnhide PRIVATE
  -Wl,--gc-sections
  -Wl,--exclude-libs,ALL
  -Wl,-z,max-page-size=16384
)

if(DEFINED SHADOWHOOK_DIR AND EXISTS "${SHADOWHOOK_DIR}/CMakeLists.txt")
  add_subdirectory("${SHADOWHOOK_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/shadowhook_build")
  target_compile_definitions(copg_vpnhide PRIVATE HAVE_SHADOWHOOK=1)
  target_include_directories(copg_vpnhide PRIVATE "${SHADOWHOOK_DIR}/include")
  target_link_libraries(copg_vpnhide PRIVATE shadowhook)
endif()

target_link_libraries(copg_vpnhide PRIVATE
  log
  dl
)
