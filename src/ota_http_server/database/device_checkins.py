"""Transactional device credential and check-in operations shared by backends."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal


@dataclass(frozen=True)
class CheckIn:
    event_id: str
    current_version: str
    health: str
    target_version: str | None
    result: str | None


CheckInResult = Literal["accepted", "duplicate", "conflict", "unauthorized"]


def set_credential(conn: Any, placeholder: str, device_id: int, verifier: str) -> bool:
    cursor = conn.cursor()
    cursor.execute(
        f"UPDATE devices SET credential_hash = {placeholder} WHERE id = {placeholder}",
        (verifier, device_id),
    )
    updated = bool(cursor.rowcount == 1)
    conn.commit()
    return updated


def record_checkin(conn: Any, dialect: str, verifier: str, report: CheckIn) -> CheckInResult:
    marker = "?" if dialect == "sqlite" else "%s"
    cursor = conn.cursor()
    if dialect == "sqlite":
        cursor.execute("BEGIN IMMEDIATE")
    suffix = "" if dialect == "sqlite" else " FOR UPDATE"
    cursor.execute(
        f"SELECT id FROM devices WHERE credential_hash = {marker} AND is_active = {marker}{suffix}",
        (verifier, True),
    )
    device = cursor.fetchone()
    if device is None:
        conn.rollback()
        return "unauthorized"
    device_id = device[0]
    cursor.execute(
        f"SELECT current_version, health, target_version, result FROM device_checkins "
        f"WHERE device_id = {marker} AND event_id = {marker}",
        (device_id, report.event_id),
    )
    existing = cursor.fetchone()
    values = (report.current_version, report.health, report.target_version, report.result)
    if existing is not None:
        conn.rollback()
        return "duplicate" if tuple(existing) == values else "conflict"
    now = datetime.now(UTC)
    timestamp: datetime | str = now.isoformat() if dialect == "sqlite" else now
    if dialect == "mysql":
        timestamp = now.replace(tzinfo=None)
    cursor.execute(
        f"INSERT INTO device_checkins (device_id, event_id, current_version, health, "
        f"target_version, result, received_at) VALUES ({', '.join([marker] * 7)})",
        (device_id, report.event_id, *values, timestamp),
    )
    cursor.execute(
        f"UPDATE devices SET current_version = {marker}, last_seen = {marker}, updated_at = {marker} "
        f"WHERE id = {marker}",
        (report.current_version, timestamp, timestamp, device_id),
    )
    conn.commit()
    return "accepted"


def list_checkins(conn: Any, marker: str, device_id: int) -> list[dict[str, str | None]]:
    cursor = conn.cursor()
    cursor.execute(
        f"SELECT event_id, current_version, health, target_version, result, received_at "
        f"FROM device_checkins WHERE device_id = {marker} ORDER BY received_at DESC, event_id",
        (device_id,),
    )
    records: list[dict[str, str | None]] = []
    for event_id, version, health, target, result, received in cursor.fetchall():
        records.append({
            "event_id": event_id,
            "current_version": version,
            "health": health,
            "target_version": target,
            "result": result,
            "received_at": received.isoformat() if isinstance(received, datetime) else str(received),
        })
    return records
