# core/db.py

from datetime import datetime

from ota_http_server.core.config import Config
from ota_http_server.database.database_interface import DatabaseInterface
from ota_http_server.database.device_checkins import CheckIn, CheckInResult
from ota_http_server.core.data_models import User, Project, ProjectListItem, Target, Device, DeviceListItem, UserDevice, Firmware, FirmwareListItem, FirmwareDeleteInfo
from ota_http_server.logger import get_app_logger

logger = get_app_logger(__name__)

class DatabaseService:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        if self.cfg.config['database']['dbtype'] == 'sqlite':
            from ota_http_server.database.db_sqlite_service import DatabaseSqliteService
            self._database: DatabaseInterface = DatabaseSqliteService(cfg)
        elif self.cfg.config['database']['dbtype'] == 'mysql':
            from ota_http_server.database.db_mysql_service import DatabaseMySQLService
            self._database: DatabaseInterface = DatabaseMySQLService(cfg)
        elif self.cfg.config['database']['dbtype'] == 'postgresql':
            from ota_http_server.database.db_postgres_service import DatabasePostgreSQLService
            self._database: DatabaseInterface = DatabasePostgreSQLService(cfg)
        else:
            raise ValueError(f"Unsupported database type: {self.cfg.config['database']['dbtype']}")

    def db_command_handler(self) -> None:
        logger.info("Handling database command: %s", self.cfg.config.get('db_command'))
        db_command = self.cfg.config.get('db_command')

        if db_command == 'init-db':
            self.init_db()
        elif db_command == "migrate":
            self.migrate()
        elif db_command == "rollback":
            self.rollback()

    def init_db(self) -> None:
        self._database.init_db()

    def migrate(self) -> None:
        self._database.migrate()

    def rollback(self) -> None:
        self._database.rollback()

    def user_add(self, user: User) -> User:
        return self._database.user_add(user)

    def user_enable_by_id(self, user_id: int) -> None:
        self._database.user_enable_by_id(user_id)

    def user_enable_by_username(self, username: str) -> None:
        self._database.user_enable_by_username(username)

    def user_disable_by_id(self, user_id: int) -> None:
        self._database.user_disable_by_id(user_id)

    def user_disable_by_username(self, username: str) -> None:
        self._database.user_disable_by_username(username)

    def user_delete_by_id(self, user_id: int) -> None:
        self._database.user_delete_by_id(user_id)

    def user_delete_by_username(self, username: str) -> None:
        self._database.user_delete_by_username(username)

    def user_get_by_id(self, user_id: int) -> User | None:
        return self._database.user_get_by_id(user_id)

    def user_get_by_username(self, username: str) -> User | None:
        return self._database.user_get_by_username(username)

    def user_is_active(self, user_id: int) -> bool:
        return self._database.user_is_active(user_id)

    def user_get_list(self, is_active: bool | None = None, name: str | None = None, country: str | None = None) -> list[User]:
        return self._database.user_get_list(is_active=is_active, name=name, country=country)

    def user_get_record(self, is_active: bool | None = None, name: str | None = None, country: str | None = None) -> list[User]:
        return self._database.user_get_record(is_active=is_active, name=name, country=country)

    def user_update_by_id(
        self,
        user_id: int,
        *,
        username: str | None = None,
        email: str | None = None,
        role: str | None = None,
        name: str | None = None,
        country: str | None = None,
    ) -> User:
        return self._database.user_update_by_id(
            user_id,
            username=username,
            email=email,
            role=role,
            name=name,
            country=country,
        )

    def user_set_password_by_id(self, user_id: int, password_hash: str) -> None:
        self._database.user_set_password_by_id(user_id, password_hash)

    def project_add(self, project: Project) -> Project:
        return self._database.project_add(project)

    def project_enable_by_id(self, id: int) -> None:
        return self._database.project_enable_by_id(id)

    def project_enable_by_name(self, name: str) -> None:
        return self._database.project_enable_by_name(name)

    def project_disable_by_id(self, id: int) -> None:
        return self._database.project_disable_by_id(id)

    def project_disable_by_name(self, name: str) -> None:
        return self._database.project_disable_by_name(name)

    def project_delete_by_id(self, id: int) -> None:
        return self._database.project_delete_by_id(id)

    def project_delete_by_name(self, name: str) -> None:
        return self._database.project_delete_by_name(name)

    def project_get_by_id(self, id: int) -> Project | None:
        return self._database.project_get_by_id(id)

    def project_get_by_name(self, name: str) -> Project | None:
        return self._database.project_get_by_name(name)

    def project_is_active(self, project_id: int) -> bool:
        return self._database.project_is_active(project_id)

    def project_get_record(
        self,
        is_active: bool | None = None,
        created_by: int | None = None,
        created_by_username: str | None = None,
    ) -> list[Project]:
        return self._database.project_get_record(
            is_active=is_active,
            created_by=created_by,
            created_by_username=created_by_username,
        )

    def project_get_list(
        self,
        is_active: bool | None = None,
        created_by: int | None = None,
        created_by_username: str | None = None,
    ) -> list[ProjectListItem]:
        return self._database.project_get_list(
            is_active=is_active,
            created_by=created_by,
            created_by_username=created_by_username,
        )

    def project_update_by_id(
        self,
        project_id: int,
        *,
        name: str | None = None,
        display_name: str | None = None,
        description: str | None = None,
    ) -> Project:
        return self._database.project_update_by_id(
            project_id,
            name=name,
            display_name=display_name,
            description=description,
        )

    def target_add(self, target: Target) -> Target:
        return self._database.target_add(target)

    def target_get_by_id(self, id: int) -> Target | None:
        return self._database.target_get_by_id(id)

    def target_get_by_name(self, name: str) -> Target | None:
        return self._database.target_get_by_name(name)

    def target_get_list(self) -> list[Target]:
        return self._database.target_get_list()

    def device_add(self, device: Device) -> Device:
        return self._database.device_add(device=device)

    def device_set_credential(self, device_id: int, verifier: str) -> bool:
        return self._database.device_set_credential(device_id, verifier)

    def device_check_in(self, verifier: str, report: CheckIn) -> CheckInResult:
        return self._database.device_check_in(verifier, report)

    def device_checkins(self, device_id: int) -> list[dict[str, str | None]]:
        return self._database.device_checkins(device_id)

    def device_change_target_by_id(self, id: int, target_id: int) -> None:
        return self._database.device_change_target_by_id(id=id, target_id=target_id)

    def device_change_target_by_name(self, name: str, target_id: int) -> None:
        return self._database.device_change_target_by_name(name=name, target_id=target_id)

    def device_enable_by_id(self, id: int) -> None:
        return self._database.device_enable_by_id(id=id)

    def device_enable_by_name(self, name: str) -> None:
        return self._database.device_enable_by_name(name=name)

    def device_disable_by_id(self, id: int) -> None:
        return self._database.device_disable_by_id(id=id)

    def device_disable_by_name(self, name: str) -> None:
        return self._database.device_disable_by_name(name=name)

    def device_delete_by_id(self, id: int) -> None:
        return self._database.device_delete_by_id(id=id)

    def device_delete_by_name(self, name: str) -> None:
        return self._database.device_delete_by_name(name=name)

    def device_get_by_id(self, id: int) -> Device | None:
        return self._database.device_get_by_id(id=id)

    def device_get_by_name(self, name: str) -> Device | None:
        return self._database.device_get_by_name(name=name)

    def device_is_active(self, device_id: int) -> bool:
        return self._database.device_is_active(device_id)

    def device_get_record(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
    ) -> list[Device]:
        return self._database.device_get_record(
            is_active=is_active,
            project_id=project_id,
        )

    def device_get_list(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
        target_id: int | None = None,
        current_version: str | None = None,
    ) -> list[DeviceListItem]:
        return self._database.device_get_list(
            is_active=is_active,
            project_id=project_id,
            target_id=target_id,
            current_version=current_version,
        )

    def device_update_by_id(
        self,
        device_id: int,
        *,
        project_id: int | None = None,
        target_id: int | None = None,
        model: str | None = None,
        serial_number: str | None = None,
        current_version: str | None = None,
        channel: str | None = None,
    ) -> Device:
        return self._database.device_update_by_id(
            device_id,
            project_id=project_id,
            target_id=target_id,
            model=model,
            serial_number=serial_number,
            current_version=current_version,
            channel=channel,
        )

    def user_device_add(self, user_device: UserDevice) -> UserDevice:
        return self._database.user_device_add(user_device)

    def user_device_get(self, user_id: int, device_id: int) -> UserDevice | None:
        return self._database.user_device_get(user_id, device_id)

    def user_device_is_expired(self, user_id: int, device_id: int) -> bool:
        return self._database.user_device_is_expired(user_id, device_id)

    def user_device_set_expiry(self, user_id: int, device_id: int, expires_at: datetime | None) -> UserDevice:
        return self._database.user_device_set_expiry(user_id, device_id, expires_at)

    def user_device_delete(self, user_id: int, device_id: int) -> None:
        return self._database.user_device_delete(user_id, device_id)

    def firmware_add(self, firmware: Firmware) -> Firmware:
        return self._database.firmware_add(firmware=firmware)

    def firmware_change_target_by_id(self, id: int, target_id: int) -> None:
        return self._database.firmware_change_target_by_id(id=id, target_id=target_id)

    def firmware_change_target_by_project_version(self, project_id: int, version: str, target_id: int) -> None:
        return self._database.firmware_change_target_by_project_version(project_id=project_id, version=version, target_id=target_id)

    def firmware_replace(self, firmware_id: int, filename: str, file_size: int, checksum: str) -> Firmware:
        return self._database.firmware_replace(firmware_id=firmware_id, filename=filename, file_size=file_size, checksum=checksum)

    def firmware_delete_by_id(self, firmware_id: int) -> FirmwareDeleteInfo:
        return self._database.firmware_delete_by_id(firmware_id=firmware_id)

    def firmware_delete_by_project_version(
        self,
        project_id: int,
        version: str,
    ) -> FirmwareDeleteInfo:
        return self._database.firmware_delete_by_project_version(
            project_id=project_id,
            version=version,
        )

    def firmware_enable_by_id(self, id: int) -> None:
        return self._database.firmware_enable_by_id(id=id)

    def firmware_enable_by_project_version(self, project_id: int, version: str) -> None:
        return self._database.firmware_enable_by_project_version(project_id=project_id, version=version)

    def firmware_disable_by_id(self, id: int) -> None:
        return self._database.firmware_disable_by_id(id=id)

    def firmware_disable_by_project_version(self, project_id: int, version: str) -> None:
        return self._database.firmware_disable_by_project_version(project_id=project_id, version=version)

    def firmware_get_by_id(self, id: int) -> Firmware | None:
        return self._database.firmware_get_by_id(id)

    def firmware_get_by_project_version(
            self,
            project_id: int,
            version: str,
        ) -> Firmware | None:
        return self._database.firmware_get_by_project_version(project_id=project_id, version=version)

    def firmware_get_by_project_version_target(
        self,
        project_id: int,
        version: str,
        target_id: int,
    ) -> Firmware | None:
        return self._database.firmware_get_by_project_version_target(
            project_id=project_id,
            version=version,
            target_id=target_id,
        )

    def firmware_is_active(self, firmware_id: int) -> bool:
        return self._database.firmware_is_active(firmware_id)

    def firmware_get_record(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
    ) -> list[Firmware]:
        return self._database.firmware_get_record(is_active=is_active, project_id=project_id)

    def firmware_get_list(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
        target_id: int | None = None,
        channel: str | None = None,
    ) -> list[FirmwareListItem]:
        return self._database.firmware_get_list(
            is_active=is_active,
            project_id=project_id,
            target_id=target_id,
            channel=channel,
        )

    def firmware_update_by_id(
        self,
        firmware_id: int,
        *,
        version: str | None = None,
        release_notes: str | None = None,
        channel: str | None = None,
        target_id: int | None = None,
        filename: str | None = None,
        file_size: int | None = None,
        checksum: str | None = None,
    ) -> Firmware:
        return self._database.firmware_update_by_id(
            firmware_id,
            version=version,
            release_notes=release_notes,
            channel=channel,
            target_id=target_id,
            filename=filename,
            file_size=file_size,
            checksum=checksum,
        )
