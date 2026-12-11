"""Tests for the /api/v1/devices routes."""

import pytest

from ota_http_server.core.data_models import Target


@pytest.fixture(autouse=True)
def authenticate_devices_client(authenticated_client):
    """Authenticate every device API request in this module."""


def test_list_devices_empty(authenticated_client):
    response = authenticated_client.get("/api/v1/devices")

    assert response.status_code == 200
    assert response.get_json() == {"devices": []}


def test_rollout_status_empty_project_and_never_seen(authenticated_client, project, make_device):
    endpoint = "/api/v1/devices/rollout-status"
    response = authenticated_client.get(endpoint, query_string={"project_name": project.name})
    assert response.status_code == 200
    assert response.get_json()["devices"] == []
    assert response.get_json()["summary"]["total"] == 0

    device = make_device(project_id=project.id)
    response = authenticated_client.get(endpoint, query_string={"project_id": project.id})
    row = response.get_json()["devices"][0]
    assert row["uuid"] == device.uuid
    assert row["version_status"] == "unknown"
    assert row["current_version"] is row["desired_version"] is row["last_seen"] is row["stale"] is None
    assert row["health"] is row["update_result"] is None


@pytest.mark.parametrize("query,status", [
    ({}, 400), ({"project_id": "abc"}, 400), ({"project_name": ""}, 400),
    ({"project_id": "1", "project_name": "p"}, 400),
    ({"project_id": "999999"}, 404), ({"project_name": "missing"}, 404),
])
def test_rollout_status_invalid_project_selector(authenticated_client, query, status):
    response = authenticated_client.get("/api/v1/devices/rollout-status", query_string=query)
    assert response.status_code == status


def test_create_device(client, project, db):
    response = client.post(
        "/api/v1/devices",
        json={
            "uuid": "00000000-0000-4000-8000-000000000010",
            "project_id": project.id,
            "model": "ESP32S3",
            "serial_number": "SN-100",
        },
    )

    assert response.status_code == 201
    payload = response.get_json()
    assert payload["uuid"] == "00000000-0000-4000-8000-000000000010"
    assert payload["project_id"] == project.id
    assert payload["model"] == "ESP32S3"
    assert payload["current_version"] == "0.0.0"
    assert payload["is_active"] is True

    default_target = db.target_get_by_name("Not defined")
    assert payload["target_id"] == default_target.id


def test_create_device_duplicate_uuid_conflict(client, device, project):
    response = client.post(
        "/api/v1/devices",
        json={"uuid": device.uuid, "project_id": project.id},
    )

    assert response.status_code == 409


@pytest.mark.parametrize("uuid", [
    "not-a-uuid",
    "00000000-0000-1000-8000-000000000001",
    "00000000-0000-4000-0000-000000000001",
    "00000000-0000-0000-0000-000000000000",
])
def test_create_device_rejects_invalid_uuid(client, project, db, uuid):
    response = client.post("/api/v1/devices", json={"uuid": uuid, "project_id": project.id})

    assert response.status_code == 400
    assert "UUIDv4" in response.get_json()["error"]["message"]
    assert db.device_get_record(project_id=project.id) == []


def test_create_device_preserves_valid_noncanonical_uuid(client, project):
    uuid = "000000000000400080000000000000AB"
    response = client.post("/api/v1/devices", json={"uuid": uuid, "project_id": project.id})
    assert response.status_code == 201
    assert response.get_json()["uuid"] == uuid


def test_existing_non_uuid_device_remains_accessible(client, db, device):
    with db._database._connect() as conn:
        conn.execute("UPDATE devices SET uuid = ? WHERE id = ?", ("legacy-device", device.id))
        conn.commit()
    response = client.get(f"/api/v1/devices/{device.id}")
    assert response.status_code == 200
    assert response.get_json()["uuid"] == "legacy-device"


def test_create_device_unknown_project(client):
    response = client.post(
        "/api/v1/devices",
        json={"uuid": "00000000-0000-4000-8000-000000000009", "project_id": 999},
    )

    assert response.status_code == 400


def test_create_device_unknown_target(client, project):
    response = client.post(
        "/api/v1/devices",
        json={"uuid": "00000000-0000-4000-8000-000000000009", "project_id": project.id, "target_id": 999},
    )

    assert response.status_code == 400


def test_get_device(client, device):
    response = client.get(f"/api/v1/devices/{device.id}")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["id"] == device.id
    assert payload["uuid"] == device.uuid
    assert payload["serial_number"] == "SN-1"


def test_get_device_not_found(client):
    response = client.get("/api/v1/devices/999")

    assert response.status_code == 404


def test_patch_device(client, device):
    response = client.patch(
        f"/api/v1/devices/{device.id}",
        json={"model": "ESP32C6", "current_version": "2.0.0"},
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["model"] == "ESP32C6"
    assert payload["current_version"] == "2.0.0"
    assert payload["uuid"] == device.uuid


def test_patch_device_no_fields(client, device):
    response = client.patch(f"/api/v1/devices/{device.id}", json={})

    assert response.status_code == 400


def test_patch_device_not_found(client):
    response = client.patch("/api/v1/devices/999", json={"model": "x"})

    assert response.status_code == 404


def test_patch_device_serial_number_conflict(client, make_device, project):
    make_device(uuid="00000000-0000-4000-8000-000000000011", project_id=project.id, serial_number="SN-TAKEN")
    other = make_device(uuid="00000000-0000-4000-8000-000000000012", project_id=project.id, serial_number="SN-FREE")

    response = client.patch(
        f"/api/v1/devices/{other.id}",
        json={"serial_number": "SN-TAKEN"},
    )

    assert response.status_code == 409


def test_patch_device_unknown_target(client, device):
    response = client.patch(f"/api/v1/devices/{device.id}", json={"target_id": 999})

    assert response.status_code == 400


def test_delete_device(client, device, db):
    response = client.delete(f"/api/v1/devices/{device.id}")

    assert response.status_code == 200
    assert response.get_json() == {"id": device.id, "message": "Device deleted"}
    assert db.device_get_by_id(device.id) is None


def test_delete_device_not_found(client):
    assert client.delete("/api/v1/devices/999").status_code == 404


def test_activate_device(client, device, db):
    db.device_disable_by_id(device.id)

    response = client.post(f"/api/v1/devices/{device.id}/activate")

    assert response.status_code == 200
    assert response.get_json()["is_active"] is True
    assert db.device_get_by_id(device.id).is_active is True


def test_deactivate_device_not_found(client):
    response = client.post("/api/v1/devices/999/deactivate")

    assert response.status_code == 404


def test_list_devices_filters(authenticated_client, make_user, make_project, make_device):
    owner = make_user(username="owner")
    first = make_project(name="first", created_by=owner.id)
    second = make_project(name="second", created_by=owner.id)
    d1 = make_device(uuid="00000000-0000-4000-8000-000000000013", project_id=first.id)
    d2 = make_device(uuid="00000000-0000-4000-8000-000000000014", project_id=first.id, is_active=False)
    make_device(uuid="00000000-0000-4000-8000-000000000015", project_id=second.id)

    response = authenticated_client.get(f"/api/v1/devices?project_id={first.id}")
    assert {d["uuid"] for d in response.get_json()["devices"]} == {d1.uuid, d2.uuid}

    response = authenticated_client.get("/api/v1/devices?state=disabled")
    assert {d["uuid"] for d in response.get_json()["devices"]} == {d2.uuid}

    response = authenticated_client.get(f"/api/v1/devices?project_id={first.id}&state=enabled")
    assert {d["uuid"] for d in response.get_json()["devices"]} == {d1.uuid}

    response = authenticated_client.get("/api/v1/devices")
    assert len(response.get_json()["devices"]) == 3

    # list items expose the project and target names
    item = response.get_json()["devices"][0]
    assert "project" in item
    assert "target" in item


def test_list_devices_invalid_project_id(authenticated_client):
    response = authenticated_client.get("/api/v1/devices?project_id=abc")

    assert response.status_code == 400


def test_list_devices_filters_by_project_name_target_and_current_version(
    authenticated_client, db, make_user, make_project, make_device
):
    owner = make_user(username="filter-owner")
    project = make_project(name="filtered-project", created_by=owner.id)
    other_project = make_project(name="other-project", created_by=owner.id)
    target = db.target_add(Target(id=None, name="filtered-target"))
    matching = make_device(
        uuid="00000000-0000-4000-8000-000000000016",
        project_id=project.id,
        target_id=target.id,
        current_version="2.0.0",
    )
    make_device(
        uuid="00000000-0000-4000-8000-000000000017",
        project_id=project.id,
        current_version="2.0.0",
    )
    make_device(
        uuid="00000000-0000-4000-8000-000000000018",
        project_id=other_project.id,
        target_id=target.id,
        current_version="2.0.0",
    )
    make_device(
        uuid="00000000-0000-4000-8000-000000000019",
        project_id=project.id,
        target_id=target.id,
        current_version="1.0.0",
    )

    response = authenticated_client.get(
        "/api/v1/devices",
        query_string={
            "project_name": project.name,
            "target_name": target.name,
            "current_version": "2.0.0",
        },
    )

    assert response.status_code == 200
    assert [device["uuid"] for device in response.get_json()["devices"]] == [matching.uuid]


def test_list_devices_filters_by_target_id(authenticated_client, db, make_project, make_device, user):
    project = make_project(created_by=user.id)
    target = db.target_add(Target(id=None, name="target-by-id"))
    matching = make_device(uuid="00000000-0000-4000-8000-000000000020", project_id=project.id, target_id=target.id)
    make_device(uuid="00000000-0000-4000-8000-000000000021", project_id=project.id)

    response = authenticated_client.get(
        "/api/v1/devices",
        query_string={"target_id": target.id},
    )

    assert response.status_code == 200
    assert [device["uuid"] for device in response.get_json()["devices"]] == [matching.uuid]


def test_list_devices_rejects_conflicting_project_filters(authenticated_client, project):
    response = authenticated_client.get(
        "/api/v1/devices",
        query_string={"project_id": project.id, "project_name": project.name},
    )

    assert response.status_code == 400
    assert "cannot be combined" in response.get_json()["error"]["message"]


def test_list_devices_rejects_conflicting_target_filters(authenticated_client, db):
    target = db.target_get_by_name("Not defined")
    response = authenticated_client.get(
        "/api/v1/devices",
        query_string={"target_id": target.id, "target_name": target.name},
    )

    assert response.status_code == 400
    assert "cannot be combined" in response.get_json()["error"]["message"]


def test_list_devices_rejects_unknown_project_or_target_name(authenticated_client):
    project_response = authenticated_client.get("/api/v1/devices?project_name=missing")
    target_response = authenticated_client.get("/api/v1/devices?target_name=missing")

    assert project_response.status_code == 400
    assert target_response.status_code == 400
