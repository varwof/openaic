#!/bin/sh
set -eu
STAGE="${1:?stage prefix required}"
rm -rf /tmp/openaic-sdk-cmake
mkdir -p /tmp/openaic-sdk-cmake
cat > /tmp/openaic-sdk-cmake/CMakeLists.txt <<'CM'
cmake_minimum_required(VERSION 3.16)
project(c C)
find_package(openaic CONFIG REQUIRED PATHS "${OPENAIC_CMAKE_DIR}" NO_DEFAULT_PATH)
add_executable(c /tmp/openaic-sdk-consumer.c)
target_link_libraries(c PRIVATE openaic::openaic openaic::openaic-clc openaic::openaic-cjson openaic::ssl openaic::crypto)
CM
cmake -S /tmp/openaic-sdk-cmake -B /tmp/openaic-sdk-cmake/build -DOPENAIC_CMAKE_DIR="$STAGE/lib64/cmake/openaic" >/tmp/openaic-sdk-cmake.log 2>&1
cmake --build /tmp/openaic-sdk-cmake/build >>/tmp/openaic-sdk-cmake.log 2>&1
/tmp/openaic-sdk-cmake/build/c >/tmp/openaic-sdk-consumer-cmake.out
grep -q "CLC-1.20" /tmp/openaic-sdk-consumer-cmake.out
echo ">> SDK CMake consumer smoke OK"
