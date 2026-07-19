"""Regression tests: obsolete auth modules are gone and nothing references them."""

import importlib
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parent.parent / "src"

REMOVED_MODULES = [
    "src.modules.auth.dto.login_dto",
    "src.modules.auth.dto.register_dto",
    "src.modules.auth.types.auth_types",
    "src.modules.auth.services.auth_service",
]

REMOVED_SYMBOLS = [
    "AuthService",
    "AuthUser",
    "LoginRequest",
    "LoginResponse",
    "RegisterRequest",
    "RegisterResponse",
    "login_dto",
    "register_dto",
]


@pytest.mark.parametrize("module_name", REMOVED_MODULES)
def test_removed_modules_unimportable(module_name: str) -> None:
    importlib.invalidate_caches()
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(module_name)


def test_no_dangling_references() -> None:
    offenders: list[str] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        content = path.read_text(encoding="utf-8")
        for symbol in REMOVED_SYMBOLS:
            if symbol in content:
                offenders.append(f"{path.relative_to(SRC_ROOT)}: {symbol}")
    assert offenders == [], f"Dangling references to removed auth code: {offenders}"
