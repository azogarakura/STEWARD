# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller onedir specification for the per-user STEWARD build."""

import importlib.util
import os
from pathlib import Path

from steward_packaging import ALLOWED_DATA_ROOTS, is_forbidden_output_path

PROJECT_ROOT = Path(SPECPATH).resolve().parent


def package_root(package):
    spec = importlib.util.find_spec(package)
    if spec is None or not spec.submodule_search_locations:
        raise RuntimeError(f"required runtime package is not installed: {package}")
    return Path(next(iter(spec.submodule_search_locations))).resolve()


# Literal data allowlist. Do not replace these with a package-tree glob.
DATA_FILES = {
    "customtkinter": (
        "assets/themes/blue.json",
        "assets/themes/dark-blue.json",
        "assets/themes/green.json",
        "assets/fonts/CustomTkinter_shapes_font.otf",
        "assets/fonts/Roboto/Roboto-Medium.ttf",
        "assets/fonts/Roboto/Roboto-Regular.ttf",
        "assets/icons/CustomTkinter_icon_Windows.ico",
    ),
    "chromadb": (
        "utils/embedding_functions/schemas/README.md",
    ),
    "onnxruntime": (
        "capi/onnxruntime.dll",
        "capi/onnxruntime_providers_shared.dll",
        "capi/onnxruntime_pybind11_state.pyd",
    ),
}

datas = []
for package, relative_files in DATA_FILES.items():
    root = package_root(package)
    for relative in relative_files:
        source = root / relative
        if not source.is_file():
            raise RuntimeError(f"required package data file is missing: {source}")
        package_relative = f"{package}/{relative}"
        if not any(
            package_relative == allowed
            or package_relative.startswith(allowed + "/")
            for allowed in ALLOWED_DATA_ROOTS
        ):
            raise RuntimeError(f"package data is not allowlisted: {package_relative}")
        if is_forbidden_output_path(package_relative):
            raise RuntimeError(f"package data is forbidden: {package_relative}")
        datas.append((str(source), relative))

# No repository-root data is added. Runtime state, source, tests, indexes,
# journals, logs, keys, and databases are never copied into the build.
a = Analysis(
    [str(PROJECT_ROOT / "main.py")],
    pathex=[str(PROJECT_ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "chromadb",
        "chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2",
        "onnxruntime",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="STEWARD",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="STEWARD",
)
