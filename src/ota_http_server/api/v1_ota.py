"""Device-authenticated OTA check-ins."""

import re
from uuid import UUID

from flask import Blueprint, Response, abort, jsonify

from ota_http_server.database.device_checkins import CheckIn
from ota_http_server.device.credentials import credential_hash

from .authentication import extract_bearer_token
from .common import get_db, json_body, reject_unknown_fields, required_str

api_v1_ota = Blueprint("api_v1_ota", __name__, url_prefix="/api/v1/ota")


@api_v1_ota.route("/check-in", methods=["POST"])
def check_in() -> tuple[Response, int]:
    credential = extract_bearer_token()
    if re.fullmatch(r"[A-Za-z0-9_-]{43}", credential) is None:
        abort(401, "Invalid device credential")

    data = json_body()
    reject_unknown_fields(data, {"event_id", "current_version", "health", "update"})
    try:
        event_id = str(UUID(required_str(data, "event_id")))
    except ValueError:
        abort(400, "Field 'event_id' must be a UUID")
    current_version = required_str(data, "current_version")
    if len(current_version) > 255:
        abort(400, "Field 'current_version' must not exceed 255 characters")
    health = required_str(data, "health")
    if health not in {"healthy", "degraded", "unhealthy"}:
        abort(400, "Invalid health")

    target_version = None
    result = None
    if "update" in data:
        update = data["update"]
        if not isinstance(update, dict):
            abort(400, "Field 'update' must be an object")
        reject_unknown_fields(update, {"target_version", "result"})
        target_version = required_str(update, "target_version")
        if len(target_version) > 255:
            abort(400, "Field 'target_version' must not exceed 255 characters")
        result = required_str(update, "result")
        if result not in {"installed", "failed"}:
            abort(400, "Invalid update result")
        if result == "installed" and target_version != current_version:
            abort(400, "Installed target version must match current version")

    report = CheckIn(event_id, current_version, health, target_version, result)
    outcome = get_db().device_check_in(credential_hash(credential), report)
    if outcome == "unauthorized":
        abort(401, "Invalid device credential")
    if outcome == "conflict":
        abort(409, "Event ID already used for a different check-in")
    return jsonify({"status": outcome, "event_id": event_id}), 200
