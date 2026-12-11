import sys
import uuid
from copy import deepcopy
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from ota_http_server.core.config import Config, parse_args
from ota_http_server.device.credentials import credential_hash
from ota_http_server.device.device_service import DeviceService


@pytest.mark.parametrize("selector", ["id", "uuid"])
def test_cli_set_channel_persists_to_device(monkeypatch, db, device, selector):
    value = str(device.id) if selector == "id" else device.uuid
    monkeypatch.setattr(
        sys, "argv",
        ["ota_http_server", "device", "set-channel", f"--{selector}", value, "--channel", "beta"],
    )
    cfg = Config()
    cfg.config = deepcopy(cfg.config)
    cfg.merge_cli_options(parse_args())
    cfg.config["db_service"] = db

    DeviceService(cfg).command_handler()

    assert db.device_get_by_id(device.id).channel == "beta"
    assert db.device_get_list()[0].channel == "beta"
    assert db.device_get_record()[0].channel == "beta"


@pytest.fixture()
def provisioned(authenticated_client, project):
    response = authenticated_client.post(
        "/api/v1/devices", json={"uuid": "00000000-0000-4000-8000-000000000002", "project_id": project.id}
    )
    assert response.status_code == 201
    return response.get_json()


def report(**changes):
    return {
        "event_id": str(uuid.uuid4()),
        "current_version": "2.1.0",
        "health": "healthy",
        **changes,
    }


def send(client, credential, data):
    return client.post(
        "/api/v1/ota/check-in",
        headers={"Authorization": f"Bearer {credential}"},
        json=data,
    )


@pytest.mark.parametrize("update", [
    None,
    {"target_version": "2.1.0", "result": "installed"},
    {"target_version": "3.0.0", "result": "failed"},
])
def test_checkin_records_state_and_idempotent_retry(client, db, provisioned, update):
    credential = provisioned["credential"]
    data = report()
    if update:
        data["update"] = update
    response = send(client, credential, data)
    assert response.status_code == 200
    assert response.get_json()["status"] == "accepted"
    device = db.device_get_by_id(provisioned["id"])
    assert device.current_version == "2.1.0"
    assert device.last_seen is not None
    retry = send(client, credential, data)
    assert retry.get_json()["status"] == "duplicate"
    assert db.device_get_by_id(provisioned["id"]).last_seen == device.last_seen
    conflict = send(client, credential, {**data, "health": "degraded"})
    assert conflict.status_code == 409
    with db._database._connect() as conn:
        row = conn.execute(
            "SELECT health, target_version, result FROM device_checkins WHERE device_id = ?",
            (device.id,),
        ).fetchone()
        assert tuple(row) == ("healthy", update["target_version"] if update else None, update["result"] if update else None)


def test_credentials_not_exposed_and_rotation(client, authenticated_client, db, provisioned):
    device_id = provisioned["id"]
    secret = provisioned["credential"]
    with db._database._connect() as conn:
        stored = conn.execute("SELECT credential_hash FROM devices WHERE id = ?", (device_id,)).fetchone()[0]
    assert stored == credential_hash(secret)
    assert stored != secret
    assert "credential" not in authenticated_client.get(f"/api/v1/devices/{device_id}").get_json()
    assert send(client, "wrong", report()).status_code == 401
    rotation = authenticated_client.post(f"/api/v1/devices/{device_id}/credential")
    assert rotation.status_code == 200
    replacement = rotation.get_json()["credential"]
    assert replacement != secret
    assert send(client, secret, report()).status_code == 401
    assert send(client, replacement, report()).status_code == 200
    db.device_disable_by_id(device_id)
    assert send(client, replacement, report()).status_code == 401


def test_retry_of_older_event_does_not_overwrite_newer_state(client, db, provisioned):
    credential = provisioned["credential"]
    older = report(current_version="1.0")
    newer = report(current_version="2.0")
    assert send(client, credential, older).status_code == 200
    assert send(client, credential, newer).status_code == 200
    assert send(client, credential, older).get_json()["status"] == "duplicate"
    assert db.device_get_by_id(provisioned["id"]).current_version == "2.0"


def test_history_is_available_to_authorized_user(authenticated_client, client, provisioned):
    data = report(update={"target_version": "3.0.0", "result": "failed"})
    assert send(client, provisioned["credential"], data).status_code == 200
    response = authenticated_client.get(f"/api/v1/devices/{provisioned['id']}/check-ins")
    assert response.status_code == 200
    events = response.get_json()["check_ins"]
    assert len(events) == 1
    assert events[0]["event_id"] == data["event_id"]
    assert events[0]["result"] == "failed"


def test_rollout_status_uses_reported_state_and_active_firmware(
    monkeypatch, caplog, client, db, project, provisioned, make_firmware
):
    make_firmware(project, version="2.0.0")
    make_firmware(project, version="3.0.0", is_active=False)
    credential = provisioned["credential"]
    assert send(client, credential, report(
        current_version="1.0.0", update={"target_version": "2.0.0", "result": "failed"}
    )).status_code == 200
    assert send(client, credential, report(current_version="1.0.0", health="degraded")).status_code == 200
    with db._database._connect() as conn:
        events = conn.execute(
            "SELECT event_id, received_at FROM device_checkins WHERE device_id = ?", (provisioned["id"],)
        ).fetchall()
        for event_id, received_at in events:
            conn.execute(
                "UPDATE device_checkins SET received_at = ? WHERE device_id = ? AND event_id = ?",
                ((datetime.fromisoformat(received_at) - timedelta(days=15)).isoformat(), provisioned["id"], event_id),
            )
        conn.commit()
    db.device_update_by_id(provisioned["id"], current_version="9.0.0")
    db.device_disable_by_id(provisioned["id"])
    monkeypatch.setattr(sys, "argv", ["ota_http_server", "device", "rollout-status", "--pid", str(project.id)])
    cfg = Config()
    cfg.config = deepcopy(cfg.config)
    cfg.merge_cli_options(parse_args())
    cfg.config["db_service"] = db

    with caplog.at_level("INFO"):
        DeviceService(cfg).command_handler()

    row = next(line for line in caplog.text.splitlines() if provisioned["uuid"] in line)
    cells = [part.strip() for part in row.split("|")]
    assert cells[3:6] == ["1.0.0", "2.0.0", "behind"]
    assert cells[7] == "yes"
    assert cells[8:] == ["degraded", "failed", "disabled"]

    by_id = client.get("/api/v1/devices/rollout-status", query_string={"project_id": project.id})
    by_name = client.get("/api/v1/devices/rollout-status", query_string={"project_name": project.name})
    assert by_id.status_code == by_name.status_code == 200
    data = by_id.get_json()
    assert data == by_name.get_json()
    assert data["project"] == {"id": project.id, "name": project.name}
    assert data["summary"] == {
        "total": 1, "current": 0, "behind": 1, "ahead": 0,
        "unknown": 0, "stale": 1, "failed": 1,
    }
    row = data["devices"][0]
    assert row == {
        "id": provisioned["id"], "uuid": provisioned["uuid"],
        "target_id": provisioned["target_id"], "target": "Not defined",
        "channel": "stable", "current_version": "1.0.0", "desired_version": "2.0.0",
        "version_status": "behind", "last_seen": row["last_seen"], "stale": True,
        "health": "degraded", "update_result": "failed", "is_active": False,
    }
    assert datetime.fromisoformat(row["last_seen"]).utcoffset().total_seconds() == 0


def test_credential_issuance_requires_admin(client, make_user, provisioned):
    operator = make_user(username="checkin-operator", role="operator")
    token = client.application.extensions["user_auth_service"].create_access_token(operator)
    response = client.post(
        f"/api/v1/devices/{provisioned['id']}/credential",
        headers={"Authorization": f"Bearer {token.token}"},
    )
    assert response.status_code == 403


@pytest.mark.parametrize("changes", [
    {"event_id": "not-a-uuid"},
    {"health": "unknown"},
    {"current_version": ""},
    {"update": {"target_version": "2.0.0", "result": "installed"}},
    {"update": {"target_version": "2.1.0", "result": "unknown"}},
    {"device_id": "another-device"},
])
def test_invalid_reports_are_rejected(client, provisioned, changes):
    assert send(client, provisioned["credential"], report(**changes)).status_code == 400


def test_missing_device_credential(client):
    assert client.post("/api/v1/ota/check-in", json=report()).status_code == 401


def test_existing_device_can_be_provisioned(authenticated_client, client, device):
    response = authenticated_client.post(f"/api/v1/devices/{device.id}/credential")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert send(client, response.get_json()["credential"], report()).status_code == 200


def test_cli_created_device_can_check_in(capsys, client, db, project):
    cfg = SimpleNamespace(config={
        "device_command": "add",
        "parameters": {
            "device_uuid": "00000000-0000-4000-8000-000000000003", "device_pid": project.id,
            "device_model": None, "device_serial_number": None,
            "device_current_version": None, "target_id": None, "target_name": None,
        },
        "db_service": db,
    })
    DeviceService(cfg).command_handler()
    credential = capsys.readouterr().out.strip().split(": ", 1)[1]
    assert send(client, credential, report()).status_code == 200
    assert db.device_get_by_name("00000000-0000-4000-8000-000000000003").current_version == "2.1.0"


def test_cli_rejects_invalid_device_uuid_without_issuing_credential(capsys, db, project):
    cfg = SimpleNamespace(config={
        "device_command": "add",
        "parameters": {
            "device_uuid": "invalid", "device_pid": project.id,
            "device_model": None, "device_serial_number": None,
            "device_current_version": None, "target_id": None, "target_name": None,
        },
        "db_service": db,
    })
    with pytest.raises(ValueError, match="UUIDv4"):
        DeviceService(cfg).command_handler()
    assert capsys.readouterr().out == ""
    assert db.device_get_record(project_id=project.id) == []
