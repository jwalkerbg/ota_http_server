from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from packaging.version import InvalidVersion, Version

from ota_http_server.core.config import DEVICE_STALE_AFTER_DAYS
from ota_http_server.core.data_models import Project
from ota_http_server.database.database_service import DatabaseService

VersionStatus = Literal["current", "behind", "ahead", "unknown"]


@dataclass
class RolloutDevice:
    id: int
    uuid: str
    target_id: int
    target: str
    channel: str
    current_version: str | None
    desired_version: str | None
    version_status: VersionStatus
    last_seen: datetime | None
    stale: bool | None
    health: str | None
    update_result: str | None
    is_active: bool


@dataclass
class RolloutSummary:
    total: int
    current: int
    behind: int
    ahead: int
    unknown: int
    stale: int
    failed: int


@dataclass
class RolloutReport:
    project_id: int
    project_name: str
    devices: list[RolloutDevice]
    summary: RolloutSummary


def get_rollout_status(db: DatabaseService, project: Project) -> RolloutReport:
    if project.id is None:
        raise ValueError("Project has no database ID")

    devices = db.device_get_record(project_id=project.id)
    firmware = db.firmware_get_record(is_active=True, project_id=project.id)
    targets = {target.id: target.name for target in db.target_get_list()}
    desired: dict[tuple[int, str], tuple[Version, str]] = {}
    for release in firmware:
        try:
            release_version = Version(release.version)
        except InvalidVersion as exc:
            raise ValueError(f"Invalid firmware version {release.version!r} in firmware id={release.id}") from exc
        key = (release.target_id, release.channel)
        if key not in desired or release_version > desired[key][0]:
            desired[key] = (release_version, release.version)

    rows: list[RolloutDevice] = []
    counts: Counter[str] = Counter()
    now = datetime.now(UTC)
    for device in devices:
        if device.id is None:
            raise ValueError(f"Device {device.uuid!r} has no database ID")
        checkins = db.device_checkins(device.id)
        latest = checkins[0] if checkins else None
        update = next((event for event in checkins if event["result"] is not None), None)
        desired_version = desired.get((device.target_id, device.channel))
        reported_version = latest["current_version"] if latest else None
        received_at = latest["received_at"] if latest else None
        health = latest["health"] if latest else None
        update_result = update["result"] if update else None
        status: VersionStatus = "unknown"
        if reported_version is not None and desired_version is not None:
            try:
                current = Version(reported_version)
            except InvalidVersion:
                pass
            else:
                status = "current" if current == desired_version[0] else "behind" if current < desired_version[0] else "ahead"
        seen = datetime.fromisoformat(received_at) if received_at else None
        if seen is not None:
            seen = seen.replace(tzinfo=UTC) if seen.tzinfo is None else seen.astimezone(UTC)
        stale = now - seen > timedelta(days=DEVICE_STALE_AFTER_DAYS) if seen is not None else None
        counts[status] += 1
        counts["stale"] += int(stale is True)
        counts["failed"] += int(update_result == "failed")
        rows.append(RolloutDevice(
            id=device.id, uuid=device.uuid, target_id=device.target_id,
            target=targets.get(device.target_id, f"ID {device.target_id}"), channel=device.channel,
            current_version=reported_version, desired_version=desired_version[1] if desired_version else None,
            version_status=status, last_seen=seen, stale=stale, health=health,
            update_result=update_result, is_active=device.is_active,
        ))

    summary = RolloutSummary(
        total=len(rows), current=counts["current"], behind=counts["behind"],
        ahead=counts["ahead"], unknown=counts["unknown"], stale=counts["stale"],
        failed=counts["failed"],
    )
    return RolloutReport(project_id=project.id, project_name=project.name, devices=rows, summary=summary)
