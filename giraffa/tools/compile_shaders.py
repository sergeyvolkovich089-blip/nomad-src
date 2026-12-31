#!/usr/bin/env python3
"""Compile GLSL shaders to SPIR-V C/C++ uint32_t .inc headers.

Uses libshaderc_shared.so.1 via ctypes (falling back to glslc / glslangValidator)
and validates every generated SPIR-V module via libSPIRV-Tools-shared.so when present.
"""

from __future__ import annotations

import ctypes
import pathlib
import shutil
import struct
import subprocess
import sys
from typing import Optional

# shaderc_shader_kind enum values from <shaderc/shaderc.h>
SHADERC_VERTEX_SHADER = 0
SHADERC_FRAGMENT_SHADER = 1
SHADERC_COMPUTE_SHADER = 2

# shaderc_compilation_status_success = 0
SHADERC_STATUS_SUCCESS = 0

# shaderc_optimization_level_performance = 2
SHADERC_OPT_PERFORMANCE = 2

# shaderc_target_env_vulkan = 0, shaderc_env_version_vulkan_1_0 = 1 << 22
SHADERC_TARGET_ENV_VULKAN = 0
SHADERC_ENV_VULKAN_1_0 = 1 << 22


def infer_stage(path: pathlib.Path) -> int:
    ext = path.suffix.lower()
    if ext == ".vert":
        return SHADERC_VERTEX_SHADER
    if ext == ".frag":
        return SHADERC_FRAGMENT_SHADER
    if ext == ".comp":
        return SHADERC_COMPUTE_SHADER
    raise ValueError(f"Unsupported shader extension: {path}")


class ShadercCompiler:
    def __init__(self) -> None:
        self.lib = None
        for name in (
            "/usr/lib64/libshaderc_shared.so.1",
            "/usr/lib/libshaderc_shared.so.1",
            "libshaderc_shared.so.1",
            "libshaderc_shared.so",
        ):
            try:
                self.lib = ctypes.CDLL(name)
                break
            except OSError:
                continue
        if self.lib is None:
            return

        c = self.lib
        c.shaderc_compiler_initialize.restype = ctypes.c_void_p
        c.shaderc_compiler_release.argtypes = [ctypes.c_void_p]
        c.shaderc_compile_options_initialize.restype = ctypes.c_void_p
        c.shaderc_compile_options_release.argtypes = [ctypes.c_void_p]
        c.shaderc_compile_options_set_optimization_level.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        c.shaderc_compile_options_set_target_env.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_uint32,
        ]
        c.shaderc_compile_into_spv.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
        ]
        c.shaderc_compile_into_spv.restype = ctypes.c_void_p
        c.shaderc_result_release.argtypes = [ctypes.c_void_p]
        c.shaderc_result_get_compilation_status.argtypes = [ctypes.c_void_p]
        c.shaderc_result_get_compilation_status.restype = ctypes.c_int
        c.shaderc_result_get_error_message.argtypes = [ctypes.c_void_p]
        c.shaderc_result_get_error_message.restype = ctypes.c_char_p
        c.shaderc_result_get_length.argtypes = [ctypes.c_void_p]
        c.shaderc_result_get_length.restype = ctypes.c_size_t
        c.shaderc_result_get_bytes.argtypes = [ctypes.c_void_p]
        c.shaderc_result_get_bytes.restype = ctypes.c_void_p

    @property
    def available(self) -> bool:
        return self.lib is not None

    def compile(self, source_path: pathlib.Path) -> bytes:
        assert self.lib is not None
        src = source_path.read_bytes()
        kind = infer_stage(source_path)

        compiler = self.lib.shaderc_compiler_initialize()
        options = self.lib.shaderc_compile_options_initialize()
        try:
            self.lib.shaderc_compile_options_set_optimization_level(
                options, SHADERC_OPT_PERFORMANCE
            )
            self.lib.shaderc_compile_options_set_target_env(
                options, SHADERC_TARGET_ENV_VULKAN, SHADERC_ENV_VULKAN_1_0
            )
            result = self.lib.shaderc_compile_into_spv(
                compiler,
                src,
                len(src),
                kind,
                str(source_path).encode("utf-8"),
                b"main",
                options,
            )
            try:
                status = self.lib.shaderc_result_get_compilation_status(result)
                if status != SHADERC_STATUS_SUCCESS:
                    err = self.lib.shaderc_result_get_error_message(result)
                    msg = err.decode("utf-8", errors="replace") if err else f"status={status}"
                    raise RuntimeError(f"Shader compilation failed ({source_path}):\n{msg}")
                length = self.lib.shaderc_result_get_length(result)
                ptr = self.lib.shaderc_result_get_bytes(result)
                return ctypes.string_at(ptr, length)
            finally:
                self.lib.shaderc_result_release(result)
        finally:
            self.lib.shaderc_compile_options_release(options)
            self.lib.shaderc_compiler_release(compiler)


class SpirvValidator:
    def __init__(self) -> None:
        self.lib = None
        for name in (
            "/usr/lib64/libSPIRV-Tools-shared.so",
            "/usr/lib/libSPIRV-Tools-shared.so",
            "libSPIRV-Tools-shared.so",
        ):
            try:
                self.lib = ctypes.CDLL(name)
                break
            except OSError:
                continue
        if self.lib is None:
            return
        # SPV_ENV_VULKAN_1_0 = 2 in spirv-tools/libspirv.h
        self.lib.spvContextCreate.argtypes = [ctypes.c_int]
        self.lib.spvContextCreate.restype = ctypes.c_void_p
        self.lib.spvContextDestroy.argtypes = [ctypes.c_void_p]
        self.lib.spvValidateBinary.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.lib.spvValidateBinary.restype = ctypes.c_int
        self.lib.spvDiagnosticDestroy.argtypes = [ctypes.c_void_p]

    def validate(self, spv_bytes: bytes, label: str) -> None:
        if self.lib is None:
            return
        if len(spv_bytes) % 4 != 0 or len(spv_bytes) < 20:
            raise RuntimeError(f"Invalid SPIR-V size for {label}: {len(spv_bytes)}")
        magic = struct.unpack_from("<I", spv_bytes, 0)[0]
        if magic != 0x07230203:
            raise RuntimeError(f"Bad SPIR-V magic for {label}: 0x{magic:08x}")
        words_count = len(spv_bytes) // 4
        arr = (ctypes.c_uint32 * words_count).from_buffer_copy(spv_bytes)
        ctx = self.lib.spvContextCreate(2)  # SPV_ENV_VULKAN_1_0
        diag = ctypes.c_void_p(None)
        try:
            rc = self.lib.spvValidateBinary(ctx, arr, words_count, ctypes.byref(diag))
            if rc != 0:
                raise RuntimeError(f"SPIR-V validation failed for {label} (rc={rc})")
        finally:
            if diag.value:
                self.lib.spvDiagnosticDestroy(diag)
            self.lib.spvContextDestroy(ctx)


def compile_with_cli(source_path: pathlib.Path) -> Optional[bytes]:
    glslc = shutil.which("glslc")
    if glslc:
        out = subprocess.check_output([glslc, "-O", "-o", "-", str(source_path)])
        return out
    glslang = shutil.which("glslangValidator")
    if glslang:
        tmp = source_path.with_suffix(source_path.suffix + ".spv.tmp")
        try:
            subprocess.check_call([glslang, "-V", "-o", str(tmp), str(source_path)])
            return tmp.read_bytes()
        finally:
            if tmp.exists():
                tmp.unlink()
    return None


def write_inc(spv_bytes: bytes, out_path: pathlib.Path, source_rel: str) -> None:
    if len(spv_bytes) % 4 != 0:
        raise RuntimeError(f"SPIR-V length not multiple of 4: {len(spv_bytes)}")
    words = struct.unpack(f"<{len(spv_bytes) // 4}I", spv_bytes)
    lines = [
        f"// Auto-generated from {source_rel} via tools/compile_shaders.py — do not edit manually.",
    ]
    for i in range(0, len(words), 8):
        chunk = ", ".join(f"0x{w:08x}" for w in words[i : i + 8])
        lines.append(f"  {chunk},")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    targets = [pathlib.Path(a) for a in argv[1:]] if len(argv) > 1 else [
        repo_root / "extern/nanovg_vulkan/src/shader/fill.frag",
        repo_root / "extern/nanovg_vulkan/src/shader/fill_edge_aa.frag",
        repo_root / "display/backend/shaders/fullscreen.vert",
        repo_root / "display/backend/shaders/kawase_down.frag",
        repo_root / "display/backend/shaders/kawase_up.frag",
        repo_root / "display/backend/shaders/backdrop_composite.frag",
        repo_root / "display/backend/shaders/layer_composite.frag",
        repo_root / "display/backend/shaders/post_process.frag",
    ]

    shaderc = ShadercCompiler()
    validator = SpirvValidator()

    for path in targets:
        if not path.exists():
            print(f"[SKIP] missing {path}")
            continue
        if shaderc.available:
            spv = shaderc.compile(path)
        else:
            spv = compile_with_cli(path)
            if spv is None:
                raise RuntimeError("No shaderc library, glslc, or glslangValidator available")
        validator.validate(spv, str(path))
        inc_path = pathlib.Path(str(path) + ".inc")
        try:
            rel = str(path.resolve().relative_to(repo_root))
        except ValueError:
            rel = path.name
        write_inc(spv, inc_path, rel)
        print(f"[OK] {rel} -> {inc_path.name} ({len(spv)} bytes, validated)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
