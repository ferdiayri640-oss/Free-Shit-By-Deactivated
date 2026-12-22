#!/bin/sh
# Rebuild the bridged luau runtime (needs git, cmake, g++).
set -e
git clone --depth 1 https://github.com/luau-lang/luau.git luau-src
cd luau-src && git apply ../relua_bridge_Repl.patch
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DLUAU_BUILD_TESTS=OFF -DCMAKE_EXE_LINKER_FLAGS=-static
cmake --build build --target Luau.Repl.CLI -j
strip build/luau && cp build/luau ../luau && echo "built ./luau"
