"""default_data_dir: the runtime data directory is ~/.config/atomic-mail-manager on every OS unless AMM_DATA_DIR is set."""

from __future__ import annotations

from pathlib import Path

from app.config import AppPaths, default_data_dir


def test_default_data_dir_is_dot_config_in_home_on_every_os(monkeypatch):
    monkeypatch.delenv("AMM_DATA_DIR", raising=False)
    home = Path.home()
    assert default_data_dir() == home / ".config" / "atomic-mail-manager"


def test_amm_data_dir_overrides_default(monkeypatch, tmp_path):
    custom = tmp_path / "custom-data"
    monkeypatch.setenv("AMM_DATA_DIR", str(custom))
    assert default_data_dir() == custom.resolve()


def test_app_paths_derive_states_and_legacy_from_data_dir(tmp_path):
    paths = AppPaths(data_dir=tmp_path)
    assert paths.states == tmp_path / "browser_states"
    assert paths.profiles == tmp_path / "browser_profiles"
    paths.ensure()
    assert paths.states.is_dir()
    assert not paths.profiles.exists()  # legacy profiles are never created by new versions
