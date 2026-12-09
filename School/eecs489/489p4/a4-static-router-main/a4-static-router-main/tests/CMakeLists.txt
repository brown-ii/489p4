# Standalone edge-case tests for RouterLib. Builds only the router library
# (no protobuf / Boost / POX needed) plus a mock packet sender.
#
#   cmake -S tests -B build-tests -DSAN=address,undefined   # or -DSAN=thread, or omit
#   cmake --build build-tests -j
#   ./build-tests/router_tests        # add -v for debug logging
cmake_minimum_required(VERSION 3.15)
project(RouterTests CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)
find_package(spdlog QUIET)
if(NOT spdlog_FOUND)
    FetchContent_Declare(spdlog GIT_REPOSITORY https://github.com/gabime/spdlog.git GIT_TAG v1.14.1)
    FetchContent_MakeAvailable(spdlog)
endif()

set(RL ${CMAKE_CURRENT_SOURCE_DIR}/../cpp/src/RouterLib)
file(GLOB DETAIL_SRCS ${RL}/detail/*.cpp)
add_library(StaticRouterLib STATIC ${DETAIL_SRCS} ${RL}/RoutingTableFactory.cpp ${RL}/StaticRouterFactory.cpp)
target_include_directories(StaticRouterLib PUBLIC ${RL})
target_link_libraries(StaticRouterLib PUBLIC spdlog::spdlog)
# The project's top-level CMake defines this on little-endian hosts; mirror it.
target_compile_definitions(StaticRouterLib PUBLIC __BYTE_ORDER=1)
target_compile_options(StaticRouterLib PRIVATE -Wall -Wextra)

set(SAN "" CACHE STRING "Sanitizers to enable, e.g. address,undefined or thread")
if(SAN)
    add_compile_options(-fsanitize=${SAN} -g -fno-omit-frame-pointer)
    add_link_options(-fsanitize=${SAN})
endif()

add_executable(router_tests router_tests.cpp)
target_link_libraries(router_tests StaticRouterLib)
target_compile_options(router_tests PRIVATE -Wall -Wextra)
