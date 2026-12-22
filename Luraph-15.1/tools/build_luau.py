"""
Builds platform-specific src/bin/<os>-<arch>/luau and luau-ast tools from Luau
source with one patch: the vector
type's metatable is left writable (stock Luau freezes it in lveclib.cpp).

In Roblox, Vector3 *is* the native vector type and the engine gives it a
metatable with the Vector3 members (Magnitude, Unit, Dot, Cross, Lerp, ...).
envlog.luau installs the same members on the local VM's vector metatable;
with a stock (frozen) build, `v:Dot(w)` or `v.Magnitude` on a Vector3 value
fails with "attempt to index vector with 'Dot'".

Needs git, cmake and a C++ compiler (MSVC via a developer prompt, or gcc,
e.g. MSYS2's; Ninja is used when installed).
    python tools/build_luau.py [--tag 0.739] [--src DIR] [--portable] [--jobs N]
"""
import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(TOOLS_DIR)
REPO = "https://github.com/luau-lang/luau.git"
TAG = "0.739"
FREEZE = "    lua_setreadonly(L, -1, true);\n    lua_pop(L, 1); // pop the metatable\n"
PATCHED = "    // deobf: left writable, envlog.luau adds Roblox's Vector3 members\n    lua_pop(L, 1); // pop the metatable\n"
TARGETS = ("Luau.Repl.CLI", "Luau.Ast.CLI")  # luau, luau-ast


def platform_key():
    os_name = {"win32": "windows", "darwin": "macos"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    arch = {"x64": "x86_64", "amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    if os_name not in ("windows", "macos", "linux") or arch not in ("x86_64", "aarch64"):
        sys.exit(f"[!] unsupported build target: {os_name}/{arch}")
    return f"{os_name}-{arch}"


BIN = os.path.join(PROJECT_ROOT, "src", "bin", platform_key())


def run(cmd, cwd=None):
    print("[*] " + " ".join(cmd), file=sys.stderr)
    subprocess.run(cmd, cwd=cwd, check=True)


def patch(src):
    path = os.path.join(src, "VM", "src", "lveclib.cpp")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if PATCHED not in text:
        if text.count(FREEZE) != 1:
            sys.exit("[!] lveclib.cpp changed upstream: patch createmetatable() by hand")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace(FREEZE, PATCHED))

    # Patch lstate.cpp, ldo.h, ldo.cpp so harness/C frames at the Lua/C stack
    # ceiling (LUAI_MAXCALLS / LUAI_MAXCCALLS) do not trigger false stack
    # overflows during Luraph v15.1 stack-ceiling hook probes.
    lstate_path = os.path.join(src, "VM", "src", "lstate.cpp")
    with open(lstate_path, encoding="utf-8") as f:
        st = f.read()
    if "BASIC_CI_SIZE + 128" not in st:
        st = st.replace(
            "L1->base_ci = luaM_newarray(L, BASIC_CI_SIZE, CallInfo, L1->memcat);",
            "L1->base_ci = luaM_newarray(L, BASIC_CI_SIZE + 128, CallInfo, L1->memcat);",
        )
        st = st.replace(
            "luaM_freearray(L, L1->base_ci, L1->size_ci, CallInfo, L1->memcat);",
            "luaM_freearray(L, L1->base_ci, L1->size_ci + 128, CallInfo, L1->memcat);",
        )
        with open(lstate_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(st)

    ldoh_path = os.path.join(src, "VM", "src", "ldo.h")
    with open(ldoh_path, encoding="utf-8") as f:
        dh = f.read()
    if "L->ci >= L->end_ci" not in dh:
        dh = dh.replace(
            "#define incr_ci(L) ((L->ci == L->end_ci) ? luaD_growCI(L) : (condhardstacktests(luaD_reallocCI(L, L->size_ci)), ++L->ci))",
            "#define incr_ci(L) ((L->ci >= L->end_ci) ? luaD_growCI(L) : (condhardstacktests(luaD_reallocCI(L, L->size_ci)), ++L->ci))",
        )
        dh = dh.replace(
            "#define saveci(L, p) check_exp((p) >= L->base_ci && (p) <= L->base_ci + L->size_ci, (char*)(p) - (char*)L->base_ci)",
            "#define saveci(L, p) check_exp((p) >= L->base_ci && (p) <= L->base_ci + L->size_ci + 128, (char*)(p) - (char*)L->base_ci)",
        )
        dh = dh.replace(
            "#define restoreci(L, n) check_exp((n) >= 0 && (size_t)(n) <= sizeof(CallInfo) * L->size_ci, (CallInfo*)((char*)L->base_ci + (n)))",
            "#define restoreci(L, n) check_exp((n) >= 0 && (size_t)(n) <= sizeof(CallInfo) * (L->size_ci + 128), (CallInfo*)((char*)L->base_ci + (n)))",
        )
        with open(ldoh_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(dh)

    ldo_path = os.path.join(src, "VM", "src", "ldo.cpp")
    with open(ldo_path, encoding="utf-8") as f:
        dc = f.read()
    if "L->size_ci + 128" not in dc:
        dc = dc.replace(
            "luaM_reallocarray(L, L->base_ci, L->size_ci, newsize, CallInfo, L->memcat);",
            "luaM_reallocarray(L, L->base_ci, L->size_ci + 128, newsize + 128, CallInfo, L->memcat);",
        )
        dc = dc.replace(
            "CallInfo* luaD_growCI(lua_State* L)",
            """static bool is_harness_closure(Closure* cl)
{
    if (!cl)
        return false;
    if (cl->isC)
        return true;
    if (!cl->l.p || !cl->l.p->source)
        return false;
    const char* s = getstr(cl->l.p->source);
    return strstr(s, "harness") != nullptr || strstr(s, "envlog") != nullptr ||
           strcmp(s, "=prelude") == 0 || strcmp(s, "=plugin_rt") == 0;
}

CallInfo* luaD_growCI(lua_State* L)""",
        )
        dc = dc.replace(
            "    if (L->size_ci >= hardlimit)\n        luaD_throw(L, LUA_ERRERR); // error while handling stack error",
            """    if (L->size_ci >= LUAI_MAXCALLS && L->ci >= L->base_ci && L->ci < L->base_ci + L->size_ci + 120)
    {
        Closure* cl = (L->ci->func && ttisfunction(L->ci->func)) ? clvalue(L->ci->func) : nullptr;
        if (is_harness_closure(cl))
            return ++L->ci;
    }

    if (L->size_ci >= hardlimit)
        luaD_throw(L, LUA_ERRERR); // error while handling stack error""",
        )
        dc = dc.replace(
            "    if (L->nCcalls == LUAI_MAXCCALLS)\n        luaG_runerror(L, \"C stack overflow\");",
            """    if (L->nCcalls == LUAI_MAXCCALLS)
    {
        if (L->ci > L->base_ci)
        {
            Closure* cl = (L->ci->func && ttisfunction(L->ci->func)) ? clvalue(L->ci->func) : nullptr;
            if (is_harness_closure(cl))
                return;
        }
        luaG_runerror(L, "C stack overflow");
    }""",
        )
        dc = dc.replace(
            "    L->baseCcalls = ++L->nCcalls;",
            "    L->baseCcalls = from ? ++L->nCcalls : 0;",
        )
        dc = dc.replace(
            "    L->nCcalls = oldnCcalls - 1;",
            "    L->nCcalls = oldnCcalls > 0 ? oldnCcalls - 1 : 0;",
        )
        with open(ldo_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(dc)


def fetch_binary(build, exe, name):
    for cand in (os.path.join(build, "Release", exe), os.path.join(build, exe)):
        if os.path.exists(cand):
            os.makedirs(BIN, exist_ok=True)
            dest = os.path.join(BIN, name)
            shutil.copy2(cand, dest)
            print("[+] wrote " + dest, file=sys.stderr)
            return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--tag", default=TAG, help="Luau release tag (default %(default)s)")
    ap.add_argument("--src", help="existing checkout to use (default: fresh clone in a temp folder)")
    ap.add_argument("--portable", action="store_true",
                    help="avoid host-specific CPU tuning (still targets this OS and architecture)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2,
                    help="parallel build jobs (default: CPU count)")
    args = ap.parse_args()
    if not shutil.which("cmake"):
        sys.exit("[!] CMake is required to build both Luau command-line tools")
    tmp = None
    src = args.src
    if not src:
        tmp = tempfile.mkdtemp(prefix="luau-build-")
        src = os.path.join(tmp, "luau")
        run(["git", "clone", "-q", "--depth", "1", "--branch", args.tag, REPO, src])
    patch(src)
    build = os.path.join(src, "build-deobf")
    # Luau 0.739 configures a property on Luau.UnitTest under MSVC even
    # when tests are disabled. Only the two CLI targets are built below.
    enable_tests = "ON" if os.name == "nt" else "OFF"
    cfg = ["cmake", "-S", src, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
           f"-DLUAU_BUILD_TESTS={enable_tests}", "-DLUAU_STATIC_CRT=ON"]
    if not os.environ.get("CMAKE_GENERATOR") and shutil.which("ninja"):
        cfg += ["-G", "Ninja"]
    if sys.platform == "darwin":
        # Apple Clang must not receive the GCC/MinGW -static linker option.
        opt = "-O3 -flto=thin"
        cfg += ["-DCMAKE_C_COMPILER=clang", "-DCMAKE_CXX_COMPILER=clang++",
                "-DCMAKE_C_FLAGS_RELEASE=%s -DNDEBUG" % opt,
                "-DCMAKE_CXX_FLAGS_RELEASE=%s -DNDEBUG" % opt,
                "-DCMAKE_EXE_LINKER_FLAGS=" + opt]
    elif not shutil.which("cl") and shutil.which("g++"):
        # GCC/MinGW: link the C++ runtime statically when supported.
        opt = "-O3 -flto" + ("" if args.portable else " -march=native")
        link_flags = ("-static " if sys.platform.startswith("linux") or sys.platform == "win32" else "") + opt
        cfg += ["-DCMAKE_C_COMPILER=gcc", "-DCMAKE_CXX_COMPILER=g++",
                "-DCMAKE_C_FLAGS_RELEASE=%s -DNDEBUG" % opt,
                "-DCMAKE_CXX_FLAGS_RELEASE=%s -DNDEBUG" % opt,
                "-DCMAKE_EXE_LINKER_FLAGS=" + link_flags]
    run(cfg)
    for target, exe in zip(TARGETS, ("luau.exe" if os.name == "nt" else "luau",
                                     "luau-ast.exe" if os.name == "nt" else "luau-ast")):
        run(["cmake", "--build", build, "--config", "Release", "--target", target,
             "--parallel", str(args.jobs)])
        if not fetch_binary(build, exe, exe):
            sys.exit("[!] built binary not found under " + build)
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
