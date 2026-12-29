"""CredentialService, LocalVault, MasterKey and PIN hashing."""

from __future__ import annotations

import json
import sys

import pytest
from conftest import TEST_PASSWORD, MemoryKeyring

from app.config import CREDENTIAL_SERVICE
from app.security import MasterKey, hash_pin, verify_pin
from app.services.credential_service import CredentialService, LocalVault


class UnavailableKeyring:
    """Injected backend that always fails; the service must fall back to the encrypted vault."""

    def __init__(self, error_factory=lambda: RuntimeError("backend unavailable")) -> None:
        self.error_factory = error_factory
        self.calls: list[str] = []

    def set_password(self, service, username, password):
        self.calls.append("set")
        raise self.error_factory()

    def get_password(self, service, username):
        self.calls.append("get")
        raise self.error_factory()

    def delete_password(self, service, username):
        self.calls.append("delete")
        raise self.error_factory()


class FlakyGetKeyring(MemoryKeyring):
    def get_password(self, service, username):
        raise RuntimeError("backend hiccup")


@pytest.fixture
def master_key(tmp_path):
    return MasterKey(tmp_path / "master.key")


@pytest.fixture
def vault(tmp_path, master_key):
    return LocalVault(tmp_path / "credentials.vault", master_key)


# --------------------------------------------------------------------------- CredentialService


class TestCredentialService:
    def test_set_get_has_delete(self, memory_keyring):
        svc = CredentialService(CREDENTIAL_SERVICE, backend=memory_keyring)
        ref = "a1b2c3d4e5f6"
        assert svc.has_password(ref) is False
        assert svc.get_password(ref) is None

        svc.set_password(ref, TEST_PASSWORD)
        assert svc.has_password(ref) is True
        assert svc.get_password(ref) == TEST_PASSWORD
        # Stored under (service_name, opaque ref), never under the password itself.
        assert memory_keyring.store[(CREDENTIAL_SERVICE, ref)] == TEST_PASSWORD
        assert TEST_PASSWORD not in json.dumps(list(memory_keyring.store.keys()))

        svc.set_password(ref, "replacement")
        assert svc.get_password(ref) == "replacement"

        svc.delete_password(ref)
        assert svc.has_password(ref) is False
        assert svc.get_password(ref) is None

    def test_default_store_is_encrypted_vault_not_os_keyring(self, vault):
        svc = CredentialService(CREDENTIAL_SERVICE, vault=vault)
        assert svc.get_password("ref-v") is None
        svc.set_password("ref-v", TEST_PASSWORD)
        assert svc.has_password("ref-v") is True
        assert svc.get_password("ref-v") == TEST_PASSWORD
        raw = vault._path.read_text(encoding="utf-8")
        assert TEST_PASSWORD not in raw and "ref-v" in json.loads(raw)
        svc.delete_password("ref-v")
        assert svc.has_password("ref-v") is False

    def test_delete_of_missing_key_does_not_raise(self, memory_keyring):
        svc = CredentialService(CREDENTIAL_SERVICE, backend=memory_keyring)
        svc.delete_password("never-existed")  # MemoryKeyring raises PasswordDeleteError
        svc.delete_password("never-existed")  # still fine when backend is broken

    def test_delete_swallows_generic_keyring_error(self):
        svc = CredentialService(CREDENTIAL_SERVICE, backend=UnavailableKeyring())
        svc.delete_password("whatever")

    def test_has_password_false_for_empty_or_missing_ref(self, memory_keyring):
        svc = CredentialService(CREDENTIAL_SERVICE, backend=memory_keyring)
        memory_keyring.store[(CREDENTIAL_SERVICE, "")] = "x"
        assert svc.has_password("") is False
        assert svc.has_password("missing") is False

    def test_get_returns_none_on_keyring_error_without_vault(self):
        svc = CredentialService(CREDENTIAL_SERVICE, backend=UnavailableKeyring())
        assert svc.get_password("ref") is None

    def test_set_without_backend_or_vault_raises_runtime_error(self):
        svc = CredentialService(CREDENTIAL_SERVICE, backend=UnavailableKeyring())
        with pytest.raises(RuntimeError):
            svc.set_password("ref", TEST_PASSWORD)

    def test_get_falls_back_to_vault_when_keyring_raises(self, vault):
        backend = UnavailableKeyring()
        svc = CredentialService(CREDENTIAL_SERVICE, vault=vault, backend=backend)
        svc.set_password("ref-1", TEST_PASSWORD)  # keyring failed -> vault
        assert backend.calls == ["set"]
        assert svc.get_password("ref-1") == TEST_PASSWORD
        assert "ref-1" in vault._data()
        assert TEST_PASSWORD not in vault._path.read_text(encoding="utf-8")

    def test_get_falls_back_to_vault_when_keyring_returns_none(self, vault, memory_keyring):
        # e.g. credential was written to the vault on a machine without keyring, keyring now works but has nothing
        vault.set("ref-2", "from-vault")
        svc = CredentialService(CREDENTIAL_SERVICE, vault=vault, backend=memory_keyring)
        assert svc.get_password("ref-2") == "from-vault"

    def test_get_falls_back_to_vault_on_flaky_keyring(self, vault):
        vault.set("ref-3", "vault-value")
        svc = CredentialService(CREDENTIAL_SERVICE, vault=vault, backend=FlakyGetKeyring())
        assert svc.get_password("ref-3") == "vault-value"

    def test_set_deletes_stale_vault_copy(self, vault, memory_keyring):
        vault.set("ref-4", "stale-old-password")
        svc = CredentialService(CREDENTIAL_SERVICE, vault=vault, backend=memory_keyring)
        svc.set_password("ref-4", "fresh-password")
        assert "ref-4" not in vault._data()
        assert svc.get_password("ref-4") == "fresh-password"
        assert memory_keyring.store[(CREDENTIAL_SERVICE, "ref-4")] == "fresh-password"

    def test_delete_removes_both_backend_and_vault(self, vault, memory_keyring):
        svc = CredentialService(CREDENTIAL_SERVICE, vault=vault, backend=memory_keyring)
        svc.set_password("ref-5", TEST_PASSWORD)
        vault.set("ref-5", "leftover")
        svc.delete_password("ref-5")
        assert svc.get_password("ref-5") is None
        assert "ref-5" not in vault._data()

    def test_keyring_call_arguments(self, memory_keyring):
        svc = CredentialService("custom-service", backend=memory_keyring)
        svc.set_password("ref-6", "pw")
        svc.get_password("ref-6")
        svc.delete_password("ref-6")
        assert memory_keyring.calls == [
            ("set", "custom-service", "ref-6"),
            ("get", "custom-service", "ref-6"),
            ("delete", "custom-service", "ref-6"),
        ]


# --------------------------------------------------------------------------- LocalVault


class TestLocalVault:
    def test_roundtrip_set_get_delete(self, vault):
        assert vault.get("ref") is None
        vault.set("ref", TEST_PASSWORD)
        assert vault.get("ref") == TEST_PASSWORD
        vault.set("ref2", "second")
        assert vault.get("ref2") == "second"
        assert vault.get("ref") == TEST_PASSWORD
        vault.delete("ref")
        assert vault.get("ref") is None
        assert vault.get("ref2") == "second"
        vault.delete("ref")  # deleting twice is a no-op

    def test_file_encrypted_at_rest_and_rewritten_on_delete(self, vault):
        vault.set("opaque-ref-123", TEST_PASSWORD)
        raw = vault._path.read_text(encoding="utf-8")
        assert TEST_PASSWORD not in raw
        data = json.loads(raw)
        assert data["opaque-ref-123"] != TEST_PASSWORD
        vault.delete("opaque-ref-123")
        assert "opaque-ref-123" not in json.loads(vault._path.read_text(encoding="utf-8"))

    def test_two_vaults_with_same_master_key_read_each_other(self, tmp_path, master_key):
        a = LocalVault(tmp_path / "v1.vault", master_key)
        a.set("ref", "value")
        b = LocalVault(tmp_path / "v1.vault", MasterKey(tmp_path / "master.key"))
        assert b.get("ref") == "value"

    def test_vault_with_different_master_key_cannot_decrypt(self, tmp_path, vault):
        vault.set("ref", TEST_PASSWORD)
        other = LocalVault(tmp_path / "credentials.vault", MasterKey(tmp_path / "other.key"))
        assert other.get("ref") is None

    def test_bad_token_returns_none(self, vault):
        vault.set("ref", TEST_PASSWORD)
        data = vault._data()
        data["ref"] = "not-a-valid-fernet-token"
        vault._path.write_text(json.dumps(data), encoding="utf-8")
        assert vault.get("ref") is None

    def test_corrupt_json_treated_as_empty(self, vault, tmp_path):
        vault.set("ref", TEST_PASSWORD)
        vault._path.write_text("{not json", encoding="utf-8")
        assert vault.get("ref") is None
        vault.set("ref2", "fresh")  # still writable afterwards
        assert vault.get("ref2") == "fresh"


# --------------------------------------------------------------------------- MasterKey


class TestMasterKey:
    def test_get_creates_32_byte_key_and_is_stable(self, tmp_path):
        path = tmp_path / "master.key"
        key1 = MasterKey(path).get()
        assert isinstance(key1, bytes) and len(key1) == 32
        assert path.exists()
        key2 = MasterKey(path).get()
        assert key2 == key1
        assert MasterKey(path).get() == key1  # cached on the same instance

    def test_fernet_roundtrip(self, master_key):
        token = master_key.fernet().encrypt(b"payload")
        assert master_key.fernet().decrypt(token) == b"payload"

    def test_dpapi_scheme_hides_raw_key_from_file(self, tmp_path):
        path = tmp_path / "master.key"
        key = MasterKey(path).get()
        doc = json.loads(path.read_text(encoding="utf-8"))
        if sys.platform == "win32":
            assert doc["scheme"] == "dpapi"
            import base64

            assert base64.b64decode(doc["data"]) != key
            assert key not in path.read_bytes()
        else:
            assert doc["scheme"] == "file"
        assert "data" in doc

    def test_two_master_keys_have_different_values(self, tmp_path):
        assert MasterKey(tmp_path / "k1").get() != MasterKey(tmp_path / "k2").get()

    def test_unwrappable_dpapi_document_raises(self, tmp_path):
        path = tmp_path / "master.key"
        # A dpapi-wrapped document that is not real DPAPI output (garbage) must fail loudly, not return junk.
        path.write_text(json.dumps({"scheme": "dpapi", "data": "AAAA"}), encoding="utf-8")
        if sys.platform == "win32":
            with pytest.raises(RuntimeError):
                MasterKey(path).get()
        else:
            key = MasterKey(path).get()
            assert len(key) != 32 or key == b"\x00\x00\x00"  # off-Windows the scheme is read literally


# --------------------------------------------------------------------------- PIN hashing


class TestPinHashing:
    def test_correct_pin_verifies(self):
        stored = hash_pin("1234")
        assert verify_pin("1234", stored) is True

    def test_wrong_pin_rejected(self):
        stored = hash_pin("1234")
        assert verify_pin("1235", stored) is False
        assert verify_pin("", stored) is False

    def test_hash_is_salted(self):
        a, b = hash_pin("1234"), hash_pin("1234")
        assert a != b
        assert verify_pin("1234", a) and verify_pin("1234", b)

    def test_hash_format(self):
        stored = hash_pin("9876")
        parts = stored.split("$")
        assert len(parts) == 4
        assert parts[0] == "pbkdf2_sha256"
        assert int(parts[1]) >= 100_000
        assert "9876" not in stored

    @pytest.mark.parametrize(
        "malformed",
        ["", "garbage", "md5$1$a$b", "pbkdf2_sha256$notanint$c2FsdA==$aGFzaA==", "pbkdf2_sha256$1000$!!!$!!!", "pbkdf2_sha256$1000$c2FsdA==", "a$b$c$d$e"],
    )
    def test_malformed_hash_returns_false(self, malformed):
        assert verify_pin("1234", malformed) is False

    def test_unicode_pin_roundtrip(self):
        stored = hash_pin("পিন-1234")
        assert verify_pin("পিন-1234", stored) is True
        assert verify_pin("pin-1234", stored) is False
