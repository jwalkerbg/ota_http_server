import sys
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from ota_http_server.core.config import Config, parse_args
from ota_http_server.core.data_models import Device, DeviceListItem, Target
from ota_http_server.core.formatters import DeviceFormatter, DeviceListItemFormatter
from ota_http_server.device.device_service import DeviceService
from ota_http_server.firmware.firmware_service import FirmwareService
from ota_http_server.target.target_service import TargetService
from ota_http_server.database.db_sqlite_service import DatabaseSqliteService
from ota_http_server.database.db_mysql_service import DatabaseMySQLService
from ota_http_server.database.db_postgres_service import DatabasePostgreSQLService


@pytest.mark.parametrize("service_type", [DatabaseSqliteService, DatabaseMySQLService, DatabasePostgreSQLService])
@pytest.mark.parametrize("invalid", [
    "not-a-uuid", "00000000-0000-1000-8000-000000000001",
    "00000000-0000-4000-0000-000000000001",
])
def test_database_backends_reject_invalid_device_uuid_before_connecting(service_type, invalid):
    service = service_type.__new__(service_type)
    service._connect = MagicMock()
    device = Device(
        id=None, uuid=invalid, project_id=1, target_id=1, model="M", serial_number="S",
        current_version="1.0", last_seen=None, is_active=True, created_at=None, updated_at=None,
    )
    with pytest.raises(ValueError, match="UUIDv4"):
        service.device_add(device)
    service._connect.assert_not_called()


def test_parse_args_target_add_command(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "target",
            "add",
            "--name",
            "ESP32",
        ],
    )

    parsed = parse_args()

    assert parsed.command == "target"
    assert parsed.target_command == "add"
    assert parsed.target_name == "ESP32"


def test_parse_args_device_change_target_command(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "device",
            "change-target",
            "--uuid",
            "11111111-2222-3333-4444-555555666666",
            "--target-id",
            "4",
        ],
    )

    parsed = parse_args()

    assert parsed.command == "device"
    assert parsed.device_command == "change-target"
    assert parsed.device_uuid == "11111111-2222-3333-4444-555555666666"
    assert parsed.target_id == 4


def test_parse_args_device_issue_credential(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "issue-credential", "--uuid", "existing"])
    parsed = parse_args()
    assert parsed.device_command == "issue-credential"
    assert parsed.device_uuid == "existing"


@pytest.mark.parametrize("selector", [["--pid", "12"], ["--name", "project"]])
def test_rollout_status_project_selector(monkeypatch, selector):
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "rollout-status", *selector])
    cfg = Config()
    cfg.config = deepcopy(cfg.config)
    cfg.merge_cli_options(parse_args())
    db = MagicMock()
    db.project_get_by_id.return_value = SimpleNamespace(id=12, name="project")
    db.project_get_by_name.return_value = SimpleNamespace(id=12, name="project")
    db.device_get_record.return_value = []
    db.firmware_get_record.return_value = []
    db.target_get_list.return_value = []
    cfg.config["db_service"] = db
    cfg.config["admin_activity_logger"] = MagicMock()

    DeviceService(cfg).command_handler()

    if selector[0] == "--pid":
        db.project_get_by_id.assert_called_once_with(12)
    else:
        db.project_get_by_name.assert_called_once_with("project")
    db.device_get_record.assert_called_once_with(project_id=12)
    db.firmware_get_record.assert_called_once_with(is_active=True, project_id=12)
    audit = cfg.config["admin_activity_logger"].log_activity.call_args.kwargs
    assert audit["action"] == "list"
    assert audit["target"]["project_name"] == ("project" if selector[0] == "--name" else None)


@pytest.mark.parametrize("selector", [[], ["--pid", "1", "--name", "project"]])
def test_rollout_status_rejects_missing_or_multiple_selectors(monkeypatch, selector):
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "rollout-status", *selector])
    with pytest.raises(SystemExit):
        parse_args()


def test_rollout_status_missing_project(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "rollout-status", "--pid", "42"])
    cfg = Config()
    cfg.config = deepcopy(cfg.config)
    cfg.merge_cli_options(parse_args())
    db = MagicMock()
    db.project_get_by_id.return_value = None
    cfg.config["db_service"] = db
    cfg.config["admin_activity_logger"] = MagicMock()
    with pytest.raises(ValueError, match="Project not found"):
        DeviceService(cfg).command_handler()
    db.device_get_record.assert_not_called()


def test_rollout_status_reports_independent_conditions(monkeypatch, caplog):
    from ota_http_server.device import device_service

    now = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr(device_service, "datetime", FixedDatetime)
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "rollout-status", "--name", "p"])
    cfg = Config()
    cfg.config = deepcopy(cfg.config)
    cfg.merge_cli_options(parse_args())
    db = MagicMock()
    db.project_get_by_name.return_value = SimpleNamespace(id=1, name="p")
    db.target_get_list.return_value = [SimpleNamespace(id=1, name="ESP"), SimpleNamespace(id=2, name="other")]
    db.firmware_get_record.return_value = [
        SimpleNamespace(id=1, target_id=1, channel="stable", version="01.00"),
        SimpleNamespace(id=2, target_id=1, channel="stable", version="02.00"),
        SimpleNamespace(id=3, target_id=1, channel="beta", version="4.0"),
        SimpleNamespace(id=4, target_id=2, channel="stable", version="8.0"),
    ]
    devices = [
        SimpleNamespace(id=i, uuid=uuid, target_id=target, channel=channel, is_active=active)
        for i, uuid, target, channel, active in [
            (1, "behind", 1, "stable", False), (2, "current", 1, "stable", True),
            (3, "ahead", 1, "beta", True), (4, "invalid", 1, "stable", True),
            (5, "never", 1, "stable", True), (6, "unmatched", 2, "beta", True),
        ]
    ]
    db.device_get_record.return_value = devices

    def event(version, received, result=None, health="healthy"):
        return {"current_version": version, "received_at": received.isoformat(), "result": result, "health": health}

    events = {
        1: [event("1.0", now - timedelta(days=14, seconds=1), health="degraded"),
            event("1.0", now - timedelta(days=15), "failed")],
        2: [event("2.0", (now - timedelta(days=14)).replace(tzinfo=None))],
        3: [event("5.0", now)],
        4: [event("not-a-version", now)],
        5: [],
        6: [event("8.0", now)],
    }
    db.device_checkins.side_effect = lambda device_id: events[device_id]
    cfg.config["db_service"] = db
    cfg.config["admin_activity_logger"] = MagicMock()
    with caplog.at_level("INFO"):
        DeviceService(cfg).command_handler()

    rows = {line.split("|")[0].strip(): [part.strip() for part in line.split("|")]
            for line in caplog.text.splitlines() if "|" in line}
    assert rows["behind"][3:] == ["1.0", "02.00", "behind", "2026-01-01 11:59:59", "yes", "degraded", "failed", "disabled"]
    assert rows["current"][4:6] == ["02.00", "current"]
    assert rows["current"][7] == "no"
    assert rows["ahead"][4:6] == ["4.0", "ahead"]
    assert rows["invalid"][5] == "unknown"
    assert rows["never"][3:8] == ["-", "02.00", "unknown", "-", "unknown"]
    assert rows["unmatched"][4:6] == ["-", "unknown"]
    assert "Total: 6; current: 1; behind: 1; ahead: 1; unknown: 3; stale: 1; failed: 1" in caplog.text


@pytest.mark.parametrize(
    "selector,channel,device_id",
    [(["--id", "42"], "beta", 42), (["--uuid", "existing"], "dev", 42)],
)
def test_set_device_channel_from_cli(monkeypatch, selector, channel, device_id):
    monkeypatch.setattr(
        sys, "argv", ["ota_http_server", "device", "set-channel", *selector, "--channel", channel]
    )
    cfg = Config()
    cfg.config = deepcopy(cfg.config)
    cfg.merge_cli_options(parse_args())
    db = MagicMock()
    db.device_get_by_name.return_value = SimpleNamespace(id=device_id)
    activity_logger = MagicMock()
    cfg.config["db_service"] = db
    cfg.config["admin_activity_logger"] = activity_logger

    DeviceService(cfg).command_handler()

    db.device_update_by_id.assert_called_once_with(device_id, channel=channel)
    if selector[0] == "--uuid":
        db.device_get_by_name.assert_called_once_with("existing")
    activity_logger.log_activity.assert_called_once()
    assert activity_logger.log_activity.call_args.kwargs["action"] == "change"


@pytest.mark.parametrize(
    "args",
    [
        ["--channel", "beta"],
        ["--id", "1", "--uuid", "existing", "--channel", "beta"],
        ["--id", "1"],
        ["--id", "1", "--channel", "nightly"],
    ],
)
def test_set_device_channel_rejects_invalid_arguments(monkeypatch, args):
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "set-channel", *args])
    with pytest.raises(SystemExit):
        parse_args()


@pytest.mark.parametrize("full_record", [False, True])
def test_device_list_displays_channel(full_record):
    if full_record:
        device = Device(
            id=1, uuid="u", project_id=1, target_id=1, model="M", serial_number="S",
            current_version="1.0", last_seen=None, is_active=True, created_at=None,
            updated_at=None, channel="beta",
        )
        table = DeviceFormatter.format_list([device])
    else:
        device = DeviceListItem(
            id=1, uuid="u", project_name="p", target_name="t", model="M",
            serial_number="S", current_version="1.0", channel="beta",
            last_seen=None, is_active=True,
        )
        table = DeviceListItemFormatter.format_list([device])

    assert "Channel" in table
    assert "beta" in table


def test_parse_args_firmware_change_target_command(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ota_http_server",
            "--dbtype",
            "sqlite",
            "firmware",
            "change-target",
            "--pid",
            "12",
            "--version",
            "1.2.3",
            "--target-name",
            "ESP32",
        ],
    )

    parsed = parse_args()

    assert parsed.command == "firmware"
    assert parsed.firmware_command == "change-target"
    assert parsed.firmware_pid == 12
    assert parsed.firmware_version == "1.2.3"
    assert parsed.target_name == "ESP32"


def test_device_add_uses_default_target_when_not_specified(capsys):
    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "device_uuid": "11111111-2222-3333-4444-555555666666",
            "device_pid": 12,
            "device_model": "ESP32",
            "device_serial_number": "ABC123",
            "device_current_version": "1.2.3",
            "target_id": None,
            "target_name": None,
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].target_get_by_name.return_value = Target(id=1, name="Not defined")

    service = DeviceService(cfg)
    service._add_device()

    cfg.config["db_service"].device_add.assert_called_once()
    stored_device = cfg.config["db_service"].device_add.call_args.args[0]
    assert stored_device.target_id == 1
    secret = capsys.readouterr().out.strip().split(": ", 1)[1]
    from ota_http_server.device.credentials import credential_hash
    assert stored_device.credential_hash == credential_hash(secret)


def test_issue_device_credential_by_uuid(capsys):
    from ota_http_server.device.credentials import credential_hash

    db = MagicMock()
    db.device_get_by_name.return_value = SimpleNamespace(id=42)
    db.device_set_credential.return_value = True
    cfg = SimpleNamespace(config={
        "parameters": {"device_id": None, "device_uuid": "existing"},
        "db_service": db,
    })
    DeviceService(cfg)._issue_credential()
    secret = capsys.readouterr().out.strip().split(": ", 1)[1]
    db.device_set_credential.assert_called_once_with(42, credential_hash(secret))


def test_device_change_target_uses_target_name_lookup():
    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "device_id": None,
            "device_uuid": "11111111-2222-3333-4444-555555666666",
            "target_id": None,
            "target_name": "ESP32",
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].target_get_by_name.return_value = Target(id=4, name="ESP32")

    service = DeviceService(cfg)
    service._change_target()

    cfg.config["db_service"].device_change_target_by_name.assert_called_once_with(
        "11111111-2222-3333-4444-555555666666",
        4,
    )


def test_firmware_change_target_uses_target_name_lookup():
    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "firmware_id": None,
            "firmware_pid": 12,
            "firmware_version": "1.2.3",
            "target_id": None,
            "target_name": "ESP32",
        },
        "db_service": MagicMock(),
    }
    cfg.config["db_service"].target_get_by_name.return_value = Target(id=4, name="ESP32")

    service = FirmwareService(cfg)
    service._change_target()

    cfg.config["db_service"].firmware_change_target_by_project_version.assert_called_once_with(
        12,
        "1.2.3",
        4,
    )


def test_target_service_adds_target():
    cfg = SimpleNamespace()
    cfg.config = {
        "parameters": {
            "target_name": "ESP32",
        },
        "db_service": MagicMock(),
    }

    service = TargetService(cfg)
    service._add_target()

    cfg.config["db_service"].target_add.assert_called_once()
    stored_target = cfg.config["db_service"].target_add.call_args.args[0]
    assert stored_target.name == "ESP32"
