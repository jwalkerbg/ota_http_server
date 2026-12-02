import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import jwt

from ota_http_server.core.config import Config, parse_args
from ota_http_server.core.data_models import Firmware, Project, Target, User, Device
from ota_http_server.device.device_service import DeviceService
from ota_http_server.firmware.filename_validation import validate_firmware_filename
from ota_http_server.firmware.firmware_service import FirmwareService
from ota_http_server.user.user_service import UserService


def _device_token(download_vs: str = "1.2.3") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "aud": "audience",
            "exp": now + 60,
            "iat": now,
            "iss": "issuer",
            "project": "proj",
            "download_vs": download_vs,
            "roles": ["device", "fw_download"],
            "sub": "device-1",
        },
        "secret",
        algorithm="HS256",
    )


@pytest.mark.parametrize("version", ["1.2.3", "1.2.3rc1", "1.2.3+build.1"])
def test_add_firmware_accepts_plain_filename(tmp_path, monkeypatch, version):
    monkeypatch.chdir(tmp_path)
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    source_file = tmp_path / "fresh.bin"
    source_file.write_bytes(b"new-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_pid": 12,
            "firmware_version": version,
            "firmware_file": source_file.name,
            "firmware_release_notes": "notes",
            "firmware_release_channel": "stable",
            "app_paths": SimpleNamespace(ensure_project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].project_get_by_id.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].target_get_by_name.return_value = Target(
        id=1,
        name="Not defined",
    )
    cfg.config["db_service"].firmware_get_record.return_value = []

    service = FirmwareService(cfg)
    service._add_firmware()

    assert (project_dir / "fresh.bin").read_bytes() == b"new-content"
    cfg.config["db_service"].firmware_add.assert_called_once()
    stored_firmware = cfg.config["db_service"].firmware_add.call_args.args[0]
    assert stored_firmware.filename == "fresh.bin"
    assert stored_firmware.version == version


def test_add_firmware_rejects_invalid_version_before_writing():
    db = MagicMock()
    cfg = SimpleNamespace(config={
        "parameters": {
            "firmware_pid": 12,
            "firmware_version": "release-build",
            "firmware_file": "firmware.bin",
            "firmware_release_notes": "",
            "firmware_release_channel": "stable",
        },
        "db_service": db,
    })

    with pytest.raises(ValueError, match="Invalid firmware version"):
        FirmwareService(cfg)._add_firmware()
    db.firmware_add.assert_not_called()
    db.target_get_by_name.assert_not_called()


def test_add_firmware_rejects_path_traversal_filename(tmp_path, monkeypatch):
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    monkeypatch.chdir(work_dir)

    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    source_file = tmp_path / "fresh.bin"
    source_file.write_bytes(b"new-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_pid": 12,
            "firmware_version": "1.2.3",
            "firmware_file": str(Path("..") / source_file.name),
            "firmware_release_notes": "notes",
            "firmware_release_channel": "stable",
            "app_paths": SimpleNamespace(ensure_project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].project_get_by_id.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].target_get_by_name.return_value = Target(
        id=1,
        name="Not defined",
    )
    cfg.config["db_service"].firmware_get_record.return_value = []

    service = FirmwareService(cfg)

    with pytest.raises(ValueError, match="plain filename"):
        service._add_firmware()

    cfg.config["db_service"].firmware_add.assert_not_called()


@pytest.mark.parametrize("filename", ["../outside.bin", "..\\outside.bin", ".", "..", "nested/file.bin"])
def test_validate_firmware_filename_rejects_path_elements(filename):
    with pytest.raises(ValueError, match="plain filename"):
        validate_firmware_filename(filename)


def test_firmware_route_rejects_unsafe_stored_filename(tmp_path, monkeypatch):
    pytest.importorskip("flask")

    from ota_http_server.core import server as server_module
    from ota_http_server.core.server import create_app

    project_dir = tmp_path / "proj"
    project_dir.mkdir()

    db_service = MagicMock()
    db_service.project_get_by_name.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    db_service.device_get_by_name.return_value = Device(
        id=1,
        uuid="device-1",
        project_id=12,
        target_id=1,
        model="test",
        serial_number="sn",
        current_version="1.0.0",
        last_seen=None,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    db_service.firmware_get_by_project_version_target.return_value = Firmware(
        id=7,
        project_id=12,
        target_id=1,
        version="1.2.3",
        filename="../outside.bin",
        file_size=11,
        checksum="some-sha",
        release_notes="",
        channel="stable",
        is_active=True,
        created_at=None,
        updated_at=None,
    )

    monkeypatch.setattr(server_module, "DatabaseService", lambda cfg: db_service)

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "www_dir": str(tmp_path),
            "firmware_dir": "firmware",
            "url_firmware": "firmware",
            "jwt_alg": "HS256",
            "jwt_expiry": 60,
            "jwt_max_expiry": 120,
            "jwt_secret": "secret",
            "jwt_issuer": "issuer",
            "jwt_audience": "audience",
            "admin_secret": "admin-secret",
            "app_paths": SimpleNamespace(project_dir=lambda project_name: project_dir, logs_dir=tmp_path),
        }
    }

    app = create_app(cfg)
    response = app.test_client().get(f"/firmware?token={_device_token()}")

    assert response.status_code == 404


@pytest.mark.parametrize("invalid_scope", [None, "matching", "channel", "target", "inactive"])
def test_latest_firmware_route_uses_token_project_and_device_target(tmp_path, monkeypatch, invalid_scope):
    pytest.importorskip("flask")

    from ota_http_server.core import server as server_module
    from ota_http_server.core.server import create_app

    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    (project_dir / "firmware-1.10.0.bin").write_bytes(b"latest-firmware")

    db_service = MagicMock()
    db_service.project_get_by_name.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    db_service.device_get_by_name.return_value = Device(
        id=1,
        uuid="device-1",
        project_id=12,
        target_id=1,
        model="test",
        serial_number="sn",
        current_version="1.0.0",
        last_seen=None,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    db_service.firmware_get_record.return_value = [
        Firmware(
            id=1,
            project_id=12,
            target_id=1,
            version="1.9.0",
            filename="firmware-1.9.0.bin",
            file_size=1,
            checksum="old",
            release_notes="",
            channel="stable",
            is_active=True,
            created_at=None,
            updated_at=None,
        ),
        Firmware(
            id=2,
            project_id=12,
            target_id=1,
            version="1.10.0",
            filename="firmware-1.10.0.bin",
            file_size=15,
            checksum="latest",
            release_notes="",
            channel="stable",
            is_active=True,
            created_at=None,
            updated_at=None,
        ),
        Firmware(
            id=3,
            project_id=12,
            target_id=2,
            version="9.0.0",
            filename="wrong-target.bin",
            file_size=1,
            checksum="wrong-target",
            release_notes="",
            channel="stable",
            is_active=True,
            created_at=None,
            updated_at=None,
        ),
        Firmware(
            id=4,
            project_id=12,
            target_id=1,
            version="2.0.0",
            filename="inactive.bin",
            file_size=1,
            checksum="inactive",
            release_notes="",
            channel="stable",
            is_active=False,
            created_at=None,
            updated_at=None,
        ),
    ]
    if invalid_scope is not None:
        db_service.firmware_get_record.return_value.append(Firmware(
            id=5, project_id=12, target_id=2 if invalid_scope == "target" else 1,
            version="release-build", filename="invalid.bin", file_size=1, checksum="invalid",
            release_notes="", channel="beta" if invalid_scope == "channel" else "stable",
            is_active=invalid_scope != "inactive", created_at=None, updated_at=None,
        ))
    monkeypatch.setattr(server_module, "DatabaseService", lambda cfg: db_service)
    error_log = MagicMock()
    monkeypatch.setattr(server_module.logger, "error", error_log)

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "www_dir": str(tmp_path),
            "firmware_dir": "firmware",
            "url_firmware": "firmware",
            "jwt_alg": "HS256",
            "jwt_expiry": 60,
            "jwt_max_expiry": 120,
            "jwt_secret": "secret",
            "jwt_issuer": "issuer",
            "jwt_audience": "audience",
            "admin_secret": "admin-secret",
            "app_paths": SimpleNamespace(project_dir=lambda project_name: project_dir, logs_dir=tmp_path),
        }
    }

    response = create_app(cfg).test_client().get(
        f"/firmware?token={_device_token(download_vs='latest')}"
    )

    if invalid_scope == "matching":
        assert response.status_code == 500
        assert b"Invalid firmware version in matching metadata" in response.data
        error_log.assert_called_once()
        assert error_log.call_args.args[1:] == ("release-build", 5, 12, 1, "stable")
    else:
        assert response.status_code == 200
        assert response.data == b"latest-firmware"
        error_log.assert_not_called()
    db_service.device_get_by_name.assert_called_once_with("device-1")


def test_latest_firmware_route_rejects_unsafe_stored_filename(tmp_path, monkeypatch):
    pytest.importorskip("flask")

    from ota_http_server.core import server as server_module
    from ota_http_server.core.server import create_app

    project_dir = tmp_path / "proj"
    project_dir.mkdir()

    db_service = MagicMock()
    db_service.project_get_by_name.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    db_service.device_get_by_name.return_value = Device(
        id=1,
        uuid="device-1",
        project_id=12,
        target_id=1,
        model="test",
        serial_number="sn",
        current_version="1.0.0",
        last_seen=None,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    db_service.firmware_get_record.return_value = [
        Firmware(
            id=7,
            project_id=12,
            target_id=1,
            version="1.2.3",
            filename="..\\outside.bin",
            file_size=11,
            checksum="some-sha",
            release_notes="",
            channel="stable",
            is_active=True,
            created_at=None,
            updated_at=None,
        )
    ]

    monkeypatch.setattr(server_module, "DatabaseService", lambda cfg: db_service)

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "www_dir": str(tmp_path),
            "firmware_dir": "firmware",
            "url_firmware": "firmware",
            "jwt_alg": "HS256",
            "jwt_expiry": 60,
            "jwt_max_expiry": 120,
            "jwt_secret": "secret",
            "jwt_issuer": "issuer",
            "jwt_audience": "audience",
            "admin_secret": "admin-secret",
            "app_paths": SimpleNamespace(project_dir=lambda project_name: project_dir, logs_dir=tmp_path),
        }
    }

    app = create_app(cfg)
    response = app.test_client().get(
        f"/firmware?token={_device_token(download_vs='latest')}"
    )

    assert response.status_code == 404


def test_parse_args_replace_command(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "firmware",
            "replace",
            "--pid",
            "12",
            "--version",
            "1.2.3",
            "--file",
            "/tmp/new.bin",
        ],
    )

    parsed = parse_args()

    assert parsed.firmware_command == "replace"
    assert parsed.firmware_pid == 12
    assert parsed.firmware_version == "1.2.3"
    assert parsed.firmware_file == "/tmp/new.bin"


def test_parse_args_replace_command_by_id(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "firmware",
            "replace",
            "--id",
            "7",
            "--file",
            "/tmp/new.bin",
        ],
    )

    parsed = parse_args()

    assert parsed.firmware_command == "replace"
    assert parsed.firmware_id == 7
    assert parsed.firmware_file == "/tmp/new.bin"


def test_parse_args_delete_command(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "firmware",
            "delete",
            "--pid",
            "12",
            "--version",
            "1.2.3",
        ],
    )

    parsed = parse_args()

    assert parsed.firmware_command == "delete"
    assert parsed.firmware_pid == 12
    assert parsed.firmware_version == "1.2.3"
    assert parsed.firmware_id is None


def test_parse_args_delete_command_with_id_precedence(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "firmware",
            "delete",
            "--id",
            "7",
            "--pid",
            "12",
            "--version",
            "1.2.3",
        ],
    )

    parsed = parse_args()

    assert parsed.firmware_command == "delete"
    assert parsed.firmware_id == 7
    assert parsed.firmware_pid == 12
    assert parsed.firmware_version == "1.2.3"


def test_replace_firmware_updates_existing_record(tmp_path):
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    old_file = project_dir / "old.bin"
    old_file.write_bytes(b"old-content")

    source_file = tmp_path / "fresh.bin"
    source_file.write_bytes(b"new-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_pid": 12,
            "firmware_version": "1.2.3",
            "firmware_file": str(source_file),
            "app_paths": SimpleNamespace(ensure_project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].project_get_by_id.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].firmware_get_by_project_version.return_value = Firmware(
        id=7,
        project_id=12,
        target_id=1,
        version="1.2.3",
        filename="old.bin",
        file_size=11,
        checksum="old-checksum",
        release_notes="",
        channel="stable",
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].firmware_replace.return_value = Firmware(
        id=7,
        project_id=12,
        target_id=1,
        version="1.2.3",
        filename="fresh.bin",
        file_size=11,
        checksum="some-sha",
        release_notes="",
        channel="stable",
        is_active=True,
        created_at=None,
        updated_at=None,
    )

    service = FirmwareService(cfg)
    service._replace_firmware()

    assert not old_file.exists()
    assert (project_dir / "fresh.bin").read_bytes() == b"new-content"
    cfg.config["db_service"].firmware_replace.assert_called_once()
    args = cfg.config["db_service"].firmware_replace.call_args.kwargs
    assert args["firmware_id"] == 7
    assert args["filename"] == "fresh.bin"


def test_replace_firmware_updates_existing_record_by_id(tmp_path):
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    old_file = project_dir / "old.bin"
    old_file.write_bytes(b"old-content")

    source_file = tmp_path / "fresh.bin"
    source_file.write_bytes(b"new-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_id": 7,
            "firmware_file": str(source_file),
            "app_paths": SimpleNamespace(ensure_project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].firmware_get_by_id.return_value = Firmware(
        id=7,
        project_id=12,
        target_id=1,
        version="1.2.3",
        filename="old.bin",
        file_size=11,
        checksum="old-checksum",
        release_notes="",
        channel="stable",
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].project_get_by_id.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].firmware_replace.return_value = Firmware(
        id=7,
        project_id=12,
        target_id=1,
        version="1.2.3",
        filename="fresh.bin",
        file_size=11,
        checksum="some-sha",
        release_notes="",
        channel="stable",
        is_active=True,
        created_at=None,
        updated_at=None,
    )

    service = FirmwareService(cfg)
    service._replace_firmware()

    assert not old_file.exists()
    assert (project_dir / "fresh.bin").read_bytes() == b"new-content"
    cfg.config["db_service"].firmware_get_by_id.assert_called_once_with(7)
    cfg.config["db_service"].firmware_replace.assert_called_once()


def test_replace_firmware_skips_if_no_existing_version(tmp_path):
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    source_file = tmp_path / "fresh.bin"
    source_file.write_bytes(b"new-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_pid": 12,
            "firmware_version": "1.2.3",
            "firmware_file": str(source_file),
            "app_paths": SimpleNamespace(ensure_project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].project_get_by_id.return_value = Project(
        id=12,
        name="proj",
        display_name="Proj",
        description="",
        created_by=1,
        is_active=True,
        created_at=None,
        updated_at=None,
    )
    cfg.config["db_service"].firmware_get_by_project_version.return_value = None

    service = FirmwareService(cfg)
    service._replace_firmware()

    assert not any(project_dir.iterdir())
    cfg.config["db_service"].firmware_replace.assert_not_called()


def test_delete_firmware_deletes_file_and_database_record(tmp_path):
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    stored_file = project_dir / "old.bin"
    stored_file.write_bytes(b"old-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_pid": 12,
            "firmware_version": "1.2.3",
            "app_paths": SimpleNamespace(project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].firmware_delete_by_project_version.return_value = SimpleNamespace(
        id=7,
        project_name="proj",
        filename="old.bin",
    )

    service = FirmwareService(cfg)
    service._delete_firmware()

    assert not stored_file.exists()
    cfg.config["db_service"].firmware_delete_by_project_version.assert_called_once_with(project_id=12, version="1.2.3")
    cfg.config["db_service"].firmware_get_by_project_version.assert_not_called()
    cfg.config["db_service"].firmware_delete_by_id.assert_not_called()


def test_delete_firmware_prefers_id_over_pid_and_version(tmp_path):
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    stored_file = project_dir / "old.bin"
    stored_file.write_bytes(b"old-content")

    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_id": 7,
            "firmware_pid": 12,
            "firmware_version": "1.2.3",
            "app_paths": SimpleNamespace(project_dir=lambda project_name: project_dir),
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].firmware_delete_by_id.return_value = SimpleNamespace(
        id=7,
        project_name="proj",
        filename="old.bin",
    )

    service = FirmwareService(cfg)
    service._delete_firmware()

    assert not stored_file.exists()
    cfg.config["db_service"].firmware_delete_by_id.assert_called_once_with(7)
    cfg.config["db_service"].firmware_get_by_id.assert_not_called()
    cfg.config["db_service"].firmware_get_by_project_version.assert_not_called()
    cfg.config["db_service"].firmware_delete_by_project_version.assert_not_called()


def test_parse_args_user_list_status_filters(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "user",
            "list",
            "--record",
            "--enabled",
        ],
    )

    parsed = parse_args()
    assert parsed.user_command == "list"
    assert parsed.user_record is True
    assert parsed.user_status == "enabled"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "user",
            "list",
            "--disabled",
        ],
    )

    parsed = parse_args()
    assert parsed.user_record is None
    assert parsed.user_status == "disabled"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "user",
            "list",
            "--enabled",
            "--disabled",
        ],
    )

    with pytest.raises(SystemExit):
        parse_args()


def test_user_service_filters_list_by_status():
    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {"user_status": "enabled", "user_record": True},
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].user_get_record.return_value = [
        User(1, "alpha", "hash1", "a@example.com", "admin", True, None, None),
        User(2, "beta", "hash2", "b@example.com", "viewer", False, None, None),
    ]

    UserService(cfg)._list_users()

    cfg.config["db_service"].user_get_record.assert_called_once_with(is_active=True, name=None, country=None)


def test_user_cli_name_and_country_filters(monkeypatch):
    monkeypatch.setattr(
        sys, "argv",
        ["ota_http_server", "--dbtype", "sqlite", "user", "list",
         "--enabled", "--full-name", "Petrov", "--country", "BGR"],
    )
    parsed = parse_args()
    assert (parsed.user_full_name, parsed.user_country, parsed.user_status) == ("Petrov", "BGR", "enabled")
    merged = Config().merge_cli_options(parsed)
    assert (merged["parameters"]["user_full_name"], merged["parameters"]["user_country"]) == ("Petrov", "BGR")
    cfg = SimpleNamespace(config={
        "parameters": {"user_status": "enabled", "user_full_name": "Petrov", "user_country": "BGR"},
        "db_service": MagicMock(),
    })
    UserService(cfg)._list_users()
    cfg.config["db_service"].user_get_list.assert_called_once_with(is_active=True, name="Petrov", country="BGR")


def test_user_cli_add_name_and_country(monkeypatch):
    monkeypatch.setattr(
        sys, "argv",
        ["ota_http_server", "--dbtype", "sqlite", "user", "add",
         "--name", "ivan", "--password", "secret", "--email", "ivan@example.com",
         "--role", "viewer", "--full-name", "Ivan Petrov", "--country", "BGR"],
    )
    merged = Config().merge_cli_options(parse_args())
    assert (merged["parameters"]["username"], merged["parameters"]["user_full_name"],
            merged["parameters"]["user_country"]) == ("ivan", "Ivan Petrov", "BGR")


def test_parse_args_device_list_filters(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "device",
            "list",
            "--record",
            "--enabled",
            "--pid",
            "14",
        ],
    )

    parsed = parse_args()
    assert parsed.device_command == "list"
    assert parsed.device_record is True
    assert parsed.device_status == "enabled"
    assert parsed.device_pid == 14

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "device",
            "list",
            "--disabled",
        ],
    )
    parsed = parse_args()
    assert parsed.device_record is None
    assert parsed.device_status == "disabled"
    assert parsed.device_pid is None

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "device",
            "list",
            "--enabled",
            "--disabled",
        ],
    )
    with pytest.raises(SystemExit):
        parse_args()


def test_device_service_filters_record_list_by_status_and_project_id():
    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "device_record": True,
            "device_status": "disabled",
            "device_pid": 12,
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].device_get_record.return_value = []

    DeviceService(cfg)._list_devices()

    cfg.config["db_service"].device_get_record.assert_called_once_with(
        is_active=False,
        project_id=12,
    )
    cfg.config["db_service"].device_get_list.assert_not_called()
