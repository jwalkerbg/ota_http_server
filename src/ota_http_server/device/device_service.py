# device_service.py

from collections import Counter
from datetime import UTC, datetime, timedelta

from packaging.version import InvalidVersion, Version

from ota_http_server.core.config import Config, DEVICE_STALE_AFTER_DAYS
from ota_http_server.core.data_models import User, Project, Device, Column
from ota_http_server.database.database_service import DatabaseService
from ota_http_server.core.formatters import DeviceFormatter, DeviceListItemFormatter, TableFormatter
from ota_http_server.logger import get_app_logger
from ota_http_server.logger.admin_activity_logger import normalize_admin_activity_action
from ota_http_server.target.target_service import DEFAULT_TARGET_NAME
from ota_http_server.device.credentials import new_credential

logger = get_app_logger(__name__)

class DeviceService:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.admin_activity_logger = self.cfg.config.get("admin_activity_logger")

    # CLI command handler for user operations

    def command_handler(self) -> None:
        command = self.cfg.config.get('device_command')
        logger.verbose("Handling device command: %s", command)

        # these handlers expect their parameters in self.cfg.config
        handlers= {
            "add": self._add_device,
            "issue-credential": self._issue_credential,
            "change-target": self._change_target,
            "set-channel": self._set_channel,
            "enable": self._enable_device,
            "disable": self._disable_device,
            "delete": self._delete_device,
            "get": self._get_device,
            "list": self._list_devices,
            "rollout-status": self._rollout_status,
        }

        handler = handlers.get(command)
        if handler is not None:
            action = normalize_admin_activity_action(command)
            try:
                handler()
                self._log_admin_activity(command=action, outcome="success")
            except Exception as exc:
                self._log_admin_activity(command=action, outcome="failed", error=str(exc))
                raise
        else:
            logger.error("Invalid device command received: %s", command)

    def _log_admin_activity(self, command: str | None, outcome: str, error: str | None = None) -> None:
        if command is None or self.admin_activity_logger is None:
            return
        self.admin_activity_logger.log_activity(
            interface="cli",
            entity="device",
            action=command,
            outcome=outcome,
            target={
                "device_id": self.cfg.config["parameters"].get("device_id"),
                "device_uuid": self.cfg.config["parameters"].get("device_uuid"),
                "project_id": self.cfg.config["parameters"].get("device_pid"),
                "project_name": self.cfg.config["parameters"].get("project_name"),
                "target_id": self.cfg.config["parameters"].get("target_id"),
                "target_name": self.cfg.config["parameters"].get("target_name"),
            },
            error=error,
        )

    def _add_device(self) -> None:
        uuid = self.cfg.config["parameters"]["device_uuid"]
        pid = self.cfg.config["parameters"]["device_pid"]
        model = self.cfg.config["parameters"]["device_model"]
        if model is None:
            model = "Unknown"
        serial_number = self.cfg.config["parameters"]["device_serial_number"]
        current_version = self.cfg.config["parameters"]["device_current_version"]
        if current_version is None:
            current_version = "0.0.0"
        target_id = self._resolve_target_id()

        credential, verifier = new_credential()
        device = Device(
            id=None,
            uuid=uuid,
            project_id=pid,
            target_id=target_id,
            model=model,
            serial_number=serial_number,
            current_version=current_version,
            last_seen=None,
            is_active=True,
            created_at=None,
            updated_at=None,
            credential_hash=verifier,
            )

        db_service: DatabaseService = self.cfg.config["db_service"]
        db_service.device_add(device)
        print(f"Device credential (shown once): {credential}")

    def _issue_credential(self) -> None:
        db_service: DatabaseService = self.cfg.config["db_service"]
        device_id = self.cfg.config["parameters"].get("device_id")
        uuid = self.cfg.config["parameters"].get("device_uuid")
        if device_id is not None:
            device = db_service.device_get_by_id(device_id)
        elif uuid is not None:
            device = db_service.device_get_by_name(uuid)
        else:
            raise ValueError("Device id or uuid must be provided")
        if device is None or device.id is None:
            raise ValueError("Device not found")
        credential, verifier = new_credential()
        if not db_service.device_set_credential(device.id, verifier):
            raise ValueError("Device not found")
        print(f"Device credential (shown once): {credential}")

    def _resolve_target_id(self) -> int:
        db_service: DatabaseService = self.cfg.config["db_service"]
        target_id = self.cfg.config["parameters"].get("target_id")
        target_name = self.cfg.config["parameters"].get("target_name")

        if target_id is not None:
            target = db_service.target_get_by_id(target_id)
            if target is None:
                raise ValueError(f"Target with ID {target_id} does not exist")
            if target.id is None:
                raise ValueError(f"Target with ID {target_id} is missing its database identifier")
            return target.id

        if target_name is not None:
            target = db_service.target_get_by_name(target_name)
            if target is None:
                raise ValueError(f"Target with name '{target_name}' does not exist")
            if target.id is None:
                raise ValueError(f"Target with name '{target_name}' is missing its database identifier")
            return target.id

        target = db_service.target_get_by_name(DEFAULT_TARGET_NAME)
        if target is None:
            raise ValueError(f"Target with name '{DEFAULT_TARGET_NAME}' does not exist")
        if target.id is None:
            raise ValueError(f"Target with name '{DEFAULT_TARGET_NAME}' is missing its database identifier")
        return target.id

    def _change_target(self) -> None:
        id = self.cfg.config["parameters"]["device_id"]
        uuid = self.cfg.config["parameters"]["device_uuid"]
        target_id = self._resolve_target_id()

        db_service: DatabaseService = self.cfg.config["db_service"]

        if id is not None:
            db_service.device_change_target_by_id(id, target_id)
            return
        if uuid is not None:
            db_service.device_change_target_by_name(uuid, target_id)
            return

        raise ValueError("Device id or uuid must be provided")

    def _set_channel(self) -> None:
        id = self.cfg.config["parameters"].get("device_id")
        uuid = self.cfg.config["parameters"].get("device_uuid")
        channel = self.cfg.config["parameters"].get("device_channel")

        if channel is None:
            raise ValueError("Channel must be provided")

        from ota_http_server.core.config import FIRMWARE_CHANNELS
        if channel not in FIRMWARE_CHANNELS:
            raise ValueError(f"Invalid channel '{channel}'. Must be one of: {', '.join(FIRMWARE_CHANNELS)}")

        db_service: DatabaseService = self.cfg.config["db_service"]

        if id is not None:
            db_service.device_update_by_id(id, channel=channel)
            return
        if uuid is not None:
            device = db_service.device_get_by_name(uuid)
            if device is None or device.id is None:
                raise ValueError("Device not found")
            db_service.device_update_by_id(device.id, channel=channel)
            return

        raise ValueError("Device id or uuid must be provided")

    def _enable_device(self) -> None:
        id = self.cfg.config["parameters"]["device_id"]
        uuid = self.cfg.config["parameters"]["device_uuid"]

        db_service: DatabaseService = self.cfg.config["db_service"]

        if id is not None:
            db_service.device_enable_by_id(id)
            return
        if uuid is not None:
            db_service.device_enable_by_name(uuid)
            return

        raise ValueError(
            "Device id or uuid must be provided"
        )

    def _disable_device(self) -> None:
        id = self.cfg.config["parameters"]["device_id"]
        uuid = self.cfg.config["parameters"]["device_uuid"]

        db_service: DatabaseService = self.cfg.config["db_service"]

        if id is not None:
            db_service.device_disable_by_id(id)
            return
        if uuid is not None:
            db_service.device_disable_by_name(uuid)
            return

        raise ValueError(
            "Device id or uuid must be provided"
        )

    def _delete_device(self) -> None:
        id = self.cfg.config["parameters"]["device_id"]
        uuid = self.cfg.config["parameters"]["device_uuid"]

        db_service: DatabaseService = self.cfg.config["db_service"]

        if id is not None and uuid is not None:
            raise ValueError("Give either device id or uuid, not both")
        if id is not None:
            db_service.device_delete_by_id(id)
            return
        if uuid is not None:
            db_service.device_delete_by_name(uuid)
            return

        raise ValueError(
            "Device id or uuid must be provided"
        )

    def _get_device(self) -> None:
        id = self.cfg.config["parameters"]["device_id"]
        uuid = self.cfg.config["parameters"]["device_uuid"]

        db_service: DatabaseService = self.cfg.config["db_service"]

        if id is not None:
            device = db_service.device_get_by_id(id)
            if device:
                logger.info("Device found: %s", device)
            else:
                logger.info("Device with ID %d not found.", id)
            return

        if uuid is not None:
            device = db_service.device_get_by_name(uuid)
            if device:
                logger.info("Device found: %s", device)
            else:
                logger.info("Device with UUID %s not found", uuid)
            return

        raise ValueError(
            "Device id or uuid must be provided"
        )

    def _list_devices(self) -> None:
        db_service: DatabaseService = self.cfg.config["db_service"]
        device_status = self.cfg.config["parameters"].get("device_status")
        is_active = None if device_status is None else device_status == "enabled"
        project_id = self.cfg.config["parameters"].get("device_pid")

        if self.cfg.config["parameters"]["device_record"]:
            devices = db_service.device_get_record(
                is_active=is_active,
                project_id=project_id,
            )
            if devices:
                logger.info("\n%s",DeviceFormatter.format_list(devices))
            else:
                logger.info("No devices found.")
        else:
            devices = db_service.device_get_list(
                is_active=is_active,
                project_id=project_id,
            )
            if devices:
                logger.info("\n%s",DeviceListItemFormatter.format_list(devices))
            else:
                logger.info("No devices found.")

    def _rollout_status(self) -> None:
        db: DatabaseService = self.cfg.config["db_service"]
        params = self.cfg.config["parameters"]
        project_id = params.get("device_pid")
        project_name = params.get("project_name")
        if project_id is not None:
            project = db.project_get_by_id(project_id)
        elif project_name is not None:
            project = db.project_get_by_name(project_name)
        else:
            raise ValueError("Project ID or name must be provided")
        if project is None or project.id is None:
            raise ValueError("Project not found")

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

        columns = [
            Column("Device UUID", 36), Column("Target", 18), Column("Channel", 7),
            Column("Current", 14), Column("Desired", 14), Column("Version", 8),
            Column("Last seen (UTC)", 19), Column("Stale", 7), Column("Health", 9),
            Column("Update", 9), Column("Device", 8),
        ]
        lines = [TableFormatter.header(columns), TableFormatter.separator(columns)]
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
            status = "unknown"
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
            stale = seen is not None and now - seen > timedelta(days=DEVICE_STALE_AFTER_DAYS)
            counts[status] += 1
            counts["stale"] += int(stale)
            counts["failed"] += int(update_result == "failed")
            lines.extend(TableFormatter.format_row([
                device.uuid, targets.get(device.target_id, f"ID {device.target_id}"), device.channel,
                reported_version or "-", desired_version[1] if desired_version is not None else "-",
                status, seen.strftime("%Y-%m-%d %H:%M:%S") if seen else "-",
                "yes" if stale else "no" if seen else "unknown",
                health or "-", update_result or "-",
                "active" if device.is_active else "disabled",
            ], columns))
        logger.info(
            "Rollout status for project %s (id=%s)\n%s\n"
            "Total: %d; current: %d; behind: %d; ahead: %d; unknown: %d; stale: %d; failed: %d",
            project.name, project.id, "\n".join(lines), len(devices), counts["current"],
            counts["behind"], counts["ahead"], counts["unknown"], counts["stale"], counts["failed"],
        )
