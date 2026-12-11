"""Device management routes for the v1 REST API."""

from __future__ import annotations

from dataclasses import asdict

from flask import Blueprint, jsonify, request

from ota_http_server.core.config import FIRMWARE_CHANNELS
from ota_http_server.core.data_models import Device
from ota_http_server.device.credentials import new_credential
from ota_http_server.device.rollout_status import get_rollout_status
from ota_http_server.device.uuid_validation import InvalidDeviceUUID
from ota_http_server.target.target_service import DEFAULT_TARGET_NAME

from .authorization import (
    DEVICES_CREATE,
    DEVICES_DELETE,
    DEVICES_ISSUE_CREDENTIAL,
    DEVICES_READ,
    DEVICES_UPDATE,
    require_permission,
)
from .common import (
    DEVICE_ALREADY_DISABLED,
    DEVICE_ALREADY_ENABLED,
    DEVICE_ALREADY_EXISTS,
    DEVICE_NOT_FOUND,
    TARGET_NOT_FOUND,
    device_list_item_to_dict,
    device_to_dict,
    error_response,
    get_db,
    json_body,
    optional_int,
    optional_str,
    parse_int_query_param,
    parse_state_filter,
    reject_unknown_fields,
    required_int,
    required_str,
)

api_v1_devices = Blueprint("api_v1_devices", __name__, url_prefix="/api/v1/devices")


def _resolve_target_id(target_id: int | None) -> int:
    """Resolve an explicit target id or fall back to the default target."""
    db = get_db()
    if target_id is not None:
        target = db.target_get_by_id(target_id)
        if target is None:
            raise ValueError(f"Target with ID {target_id} does not exist")
        return target.id

    target = db.target_get_by_name(DEFAULT_TARGET_NAME)
    if target is None:
        raise ValueError(f"Target with name '{DEFAULT_TARGET_NAME}' does not exist")
    return target.id


@api_v1_devices.route("", methods=["GET"])
@api_v1_devices.route("/", methods=["GET"])
@require_permission(DEVICES_READ)
def list_devices():
    """List devices, optionally filtered by project, target, version, and state."""
    db = get_db()
    raw_project_id = request.args.get("project_id")
    project_name = request.args.get("project_name")
    if raw_project_id is not None and project_name is not None:
        return error_response(400, "'project_id' and 'project_name' cannot be combined")
    project_id = parse_int_query_param("project_id")

    if project_name is not None:
        project = db.project_get_by_name(project_name)
        if project is None:
            return error_response(400, f"Project with name '{project_name}' does not exist")
        project_id = project.id

    raw_target_id = request.args.get("target_id")
    target_name = request.args.get("target_name")
    if raw_target_id is not None and target_name is not None:
        return error_response(400, "'target_id' and 'target_name' cannot be combined")
    target_id = parse_int_query_param("target_id")

    if target_name is not None:
        target = db.target_get_by_name(target_name)
        if target is None:
            return error_response(400, f"Target with name '{target_name}' does not exist")
        target_id = target.id

    devices = db.device_get_list(
        is_active=parse_state_filter(),
        project_id=project_id,
        target_id=target_id,
        current_version=request.args.get("current_version"),
    )
    return jsonify({"devices": [device_list_item_to_dict(d) for d in devices]}), 200


@api_v1_devices.route("/rollout-status", methods=["GET"])
@require_permission(DEVICES_READ)
def device_rollout_status():
    project_id = parse_int_query_param("project_id")
    project_name = request.args.get("project_name")
    if (project_id is None) == (project_name is None):
        return error_response(400, "Provide exactly one of 'project_id' or 'project_name'")
    if project_name is not None and not project_name.strip():
        return error_response(400, "'project_name' must not be empty")

    db = get_db()
    if project_id is not None:
        project = db.project_get_by_id(project_id)
    else:
        assert project_name is not None
        project = db.project_get_by_name(project_name)
    if project is None:
        return error_response(404, "Project not found")

    report = get_rollout_status(db, project)
    devices = [
        {**asdict(device), "last_seen": device.last_seen.isoformat() if device.last_seen else None}
        for device in report.devices
    ]
    return jsonify({
        "project": {"id": report.project_id, "name": report.project_name},
        "devices": devices,
        "summary": asdict(report.summary),
    }), 200


@api_v1_devices.route("", methods=["POST"])
@api_v1_devices.route("/", methods=["POST"])
@require_permission(DEVICES_CREATE)
def create_device():
    data = json_body()
    reject_unknown_fields(
        data,
        {"uuid", "project_id", "target_id", "model", "serial_number", "current_version", "channel"},
    )

    uuid = required_str(data, "uuid")
    project_id = required_int(data, "project_id")
    model = optional_str(data, "model") or "Unknown"
    serial_number = optional_str(data, "serial_number")
    current_version = optional_str(data, "current_version") or "0.0.0"
    channel = optional_str(data, "channel") or "stable"

    if channel not in FIRMWARE_CHANNELS:
        return error_response(
            400, f"Field 'channel' must be one of: {', '.join(FIRMWARE_CHANNELS)}"
        )

    try:
        target_id = _resolve_target_id(optional_int(data, "target_id"))
    except ValueError as exc:
        return error_response(400, str(exc))

    credential, verifier = new_credential()
    device = Device(
        id=None,
        uuid=uuid,
        project_id=project_id,
        target_id=target_id,
        model=model,
        serial_number=serial_number,
        current_version=current_version,
        last_seen=None,
        is_active=True,
        created_at=None,
        updated_at=None,
        channel=channel,
        credential_hash=verifier,
    )

    try:
        created = get_db().device_add(device)
    except InvalidDeviceUUID as exc:
        return error_response(400, str(exc))
    except DEVICE_ALREADY_EXISTS as exc:
        return error_response(409, str(exc))
    except TARGET_NOT_FOUND as exc:
        # a referenced project or target foreign key does not exist
        return error_response(400, str(exc))

    response = jsonify({**device_to_dict(created), "credential": credential})
    response.headers["Cache-Control"] = "no-store"
    return response, 201


@api_v1_devices.route("/<int:device_id>/credential", methods=["POST"])
@require_permission(DEVICES_ISSUE_CREDENTIAL)
def issue_device_credential(device_id: int):
    credential, verifier = new_credential()
    if not get_db().device_set_credential(device_id, verifier):
        return error_response(404, f"Device id={device_id} not found")
    response = jsonify({"id": device_id, "credential": credential})
    response.headers["Cache-Control"] = "no-store"
    return response, 200


@api_v1_devices.route("/<int:device_id>", methods=["GET"])
@require_permission(DEVICES_READ)
def get_device(device_id: int):
    device = get_db().device_get_by_id(device_id)
    if device is None:
        return error_response(404, f"Device id={device_id} not found")
    return jsonify(device_to_dict(device)), 200


@api_v1_devices.route("/<int:device_id>/check-ins", methods=["GET"])
@require_permission(DEVICES_READ)
def device_checkins(device_id: int):
    db = get_db()
    if db.device_get_by_id(device_id) is None:
        return error_response(404, f"Device id={device_id} not found")
    return jsonify({"check_ins": db.device_checkins(device_id)}), 200


@api_v1_devices.route("/<int:device_id>", methods=["PATCH"])
@require_permission(DEVICES_UPDATE)
def update_device(device_id: int):
    data = json_body()
    reject_unknown_fields(
        data,
        {"project_id", "target_id", "model", "serial_number", "current_version", "channel"},
    )

    channel = optional_str(data, "channel")
    if channel is not None and channel not in FIRMWARE_CHANNELS:
        return error_response(
            400, f"Field 'channel' must be one of: {', '.join(FIRMWARE_CHANNELS)}"
        )

    try:
        updated = get_db().device_update_by_id(
            device_id,
            project_id=optional_int(data, "project_id"),
            target_id=optional_int(data, "target_id"),
            model=optional_str(data, "model"),
            serial_number=optional_str(data, "serial_number"),
            current_version=optional_str(data, "current_version"),
            channel=channel,
        )
    except ValueError as exc:
        return error_response(400, str(exc))
    except DEVICE_NOT_FOUND as exc:
        return error_response(404, str(exc))
    except DEVICE_ALREADY_EXISTS as exc:
        return error_response(409, str(exc))
    except TARGET_NOT_FOUND as exc:
        return error_response(400, str(exc))

    return jsonify(device_to_dict(updated)), 200


def _set_device_active(device_id: int, active: bool) -> tuple[object, int]:
    db = get_db()
    try:
        if active:
            db.device_enable_by_id(device_id)
        else:
            db.device_disable_by_id(device_id)
    except DEVICE_NOT_FOUND as exc:
        return error_response(404, str(exc))
    except DEVICE_ALREADY_ENABLED as exc:
        return error_response(409, str(exc))
    except DEVICE_ALREADY_DISABLED as exc:
        return error_response(409, str(exc))

    state = "activated" if active else "deactivated"
    return jsonify({"id": device_id, "is_active": active, "message": f"Device {state}"}), 200


@api_v1_devices.route("/<int:device_id>", methods=["DELETE"])
@require_permission(DEVICES_DELETE)
def delete_device(device_id: int):
    """DELETE permanently removes the device and its user assignments."""
    try:
        get_db().device_delete_by_id(device_id)
    except DEVICE_NOT_FOUND as exc:
        return error_response(404, str(exc))
    return jsonify({"id": device_id, "message": "Device deleted"}), 200


@api_v1_devices.route("/<int:device_id>/activate", methods=["POST"])
@require_permission(DEVICES_UPDATE)
def activate_device(device_id: int):
    return _set_device_active(device_id, True)


@api_v1_devices.route("/<int:device_id>/deactivate", methods=["POST"])
@require_permission(DEVICES_UPDATE)
def deactivate_device_action(device_id: int):
    return _set_device_active(device_id, False)
