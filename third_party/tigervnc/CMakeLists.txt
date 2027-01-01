# Builds the parts of TigerVNC that D-VNC uses, for Windows with GCC.
# Cut down from TigerVNC's own CMakeLists.txt for D-VNC, 2027.
cmake_minimum_required(VERSION 3.10.0)
set(CMAKE_MODULE_PATH ${CMAKE_SOURCE_DIR}/cmake/Modules)
project(tigervnc)
set(VERSION 1.16.80)

if(NOT WIN32 OR MSVC)
  message(FATAL_ERROR "The D-VNC engine is built for Windows with MSYS2's GCC")
endif()
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
string(TIMESTAMP BUILD_TIMESTAMP "%Y-%m-%d" UTC)

# The asserts stay on in release builds
add_definitions(-UNDEBUG)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  add_definitions(-D_DEBUG)
endif()
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -std=gnu99 -Wall -Wextra -Wformat=2 -Wvla")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=gnu++11 -Wall -Wextra -Wformat=2 -Wvla")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wzero-as-null-pointer-constant -Wsuggest-override -Wshadow")
add_compile_definitions(_FORTIFY_SOURCE=2)
# Windows 7 and newer
add_definitions(-D_WIN32_WINNT=0x0601)
# Keep this computer's folders out of the asserts and the finished DLL
get_filename_component(ROOT ${CMAKE_SOURCE_DIR}/../.. ABSOLUTE)
add_compile_options(-ffile-prefix-map=${ROOT}/=)

find_package(ZLIB REQUIRED)
find_package(Pixman REQUIRED)
find_package(JPEG REQUIRED)
find_package(GnuTLS REQUIRED)
find_package(Nettle REQUIRED)
set(HAVE_GNUTLS 1)
set(HAVE_NETTLE 1)
# Both come with Windows
set(HAVE_H264 1)
set(HAVE_AUDIO 1)

configure_file(config.h.in config.h)
add_definitions(-DHAVE_CONFIG_H)
include_directories(${CMAKE_BINARY_DIR})

add_subdirectory(common)
add_subdirectory(${CMAKE_SOURCE_DIR}/../../engine engine)
