# db_sqlite_service.py

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, UTC

from ota_http_server.core.config import Config
from ota_http_server.core.countries import normalize_country
from ota_http_server.core.user_fields import validate_user_name
from ota_http_server.database.migration_sqlite3_runner import MigrationRunner
from ota_http_server.database.device_checkins import CheckIn, CheckInResult, list_checkins, record_checkin, set_credential
from ota_http_server.device.uuid_validation import validate_device_uuid
from ota_http_server.core.data_models import ProjectListItem, User, Project, Target, Device, DeviceListItem, UserDevice, Firmware, FirmwareListItem, FirmwareDeleteInfo
from ota_http_server.core.data_models import AppPaths
from ota_http_server.logger import get_app_logger

logger = get_app_logger(__name__)

class UserHasProjectsError(Exception):
    pass

class UserNotFoundError(Exception):
    pass

class UserAlreadyEnabledError(Exception):
    pass

class UserAlreadyDisabledError(Exception):
    pass

class UserAlreadyExistsError(Exception):
    pass

class ProjectAlreadyExistsError(Exception):
    pass

class ProjectNotFoundError(Exception):
    pass

class ProjectInUseError(Exception):
    pass

class ProjectAlreadyEnabledError(Exception):
    pass

class ProjectAlreadyDisabledError(Exception):
    pass

class TargetAlreadyExistsError(Exception):
    pass

class TargetNotFoundError(Exception):
    pass

class DeviceAlreadyExistsError(Exception):
    pass

class DeviceNotFoundError(Exception):
    pass

class DeviceAlreadyEnabledError(Exception):
    pass

class DeviceAlreadyDisabledError(Exception):
    pass

class FirmwareAlreadyExistsError(Exception):
    pass

class FirmwareNotFoundError(Exception):
    pass

class FirmwareAlreadyEnabledError(Exception):
    pass

class FirmwareAlreadyDisabledError(Exception):
    pass

class UserDeviceAlreadyExistsError(Exception):
    pass

class UserDeviceNotFoundError(Exception):
    pass

class DatabaseError(Exception):
    pass

class DatabaseSqliteService:
    def __init__(self, cfg:Config):
        self.cfg = cfg
        self.migration_runner = MigrationRunner(cfg)
        self.app_paths:AppPaths = self.cfg.config['parameters']['app_paths']

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.app_paths.database_sqlite)
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            if self.cfg.config["parameters"]["trace_sql"]:
                conn.set_trace_callback(lambda sql: logger.debug("SQL: %s", sql))
            conn.row_factory = sqlite3.Row
            with conn:
                yield conn
        finally:
            conn.close()

    def init_db(self):
        self.migration_runner.migrate_up()

    def migrate(self):
        self.migration_runner.migrate_up()

    def rollback(self):
        self.migration_runner.migrate_down()

    def user_add(self, name: str, email: str):
        logger.info('user_add executed')

    def user_add(self, user: User) -> User:
        """
        Add a new user to the database.

        Args:
            user: User dataclass instance. password_hash must already be generated.

        Returns:
            User object with assigned database id.

        Raises:
            UserAlreadyExistsError:
                If username or email already exists.
            DatabaseError:
                For unexpected database errors.
        """

        validate_user_name(user.name)
        user.country = normalize_country(user.country)
        sql = """
            INSERT INTO users (
                username,
                password_hash,
                email,
                role,
                name,
                country,
                is_active,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    sql,
                    (
                        user.username,
                        user.password_hash,
                        user.email,
                        user.role,
                        user.name,
                        user.country,
                        1 if user.is_active else 0,
                        now.isoformat(),
                        now.isoformat(),
                    )
                )

                user.id = cursor.lastrowid
                user.created_at = now
                user.updated_at = now

                conn.commit()

                return user

        except sqlite3.IntegrityError as e:

            message = str(e)
            if "users.username" in message:
                raise UserAlreadyExistsError(
                    f"Username '{user.username}' already exists"
                ) from e
            if "users.email" in message:
                raise UserAlreadyExistsError(
                    f"Email '{user.email}' already exists"
                ) from e
            raise DatabaseError(
                f"Database integrity error while adding user: {message}"
            ) from e

        except sqlite3.Error as e:

            raise DatabaseError(
                f"Database error while adding user '{user.username}'"
            ) from e

    def _user_enable_disable(self, column: str, parameter: int | str, op: bool):

        if column not in ("id", "username"):
            raise ValueError(f"Invalid column '{column}'")

        if op:
            operation = "1"
            state = "0"
        else:
            operation = "0"
            state = "1"

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE users
                    SET
                        is_active = {operation},
                        updated_at = ?
                    WHERE {column} = ?
                    AND is_active = {state}
                    """,
                    (
                        now.isoformat(),
                        parameter,
                    )
                )

                if cursor.rowcount == 1:
                    conn.commit()
                    return

                cursor = conn.execute(
                    f"""
                    SELECT is_active
                    FROM users
                    WHERE {column} = ?
                    """,
                    (parameter,)
                )

                row = cursor.fetchone()

                if row is None:
                    raise UserNotFoundError(f"User {column}={parameter} not found")

            if op:
                raise UserAlreadyEnabledError(f"User {column}={parameter} is already enabled")
            else:
                raise UserAlreadyDisabledError(f"User {column}={parameter} is already disabled")

        except sqlite3.Error as e:
            if op:
                raise DatabaseError(
                    f"Database error enabling user {column}={parameter}"
                ) from e
            else:
                raise DatabaseError(
                    f"Database error disabling user {column}={parameter}"
                ) from e


    def user_enable_by_id(self, user_id: int) -> None:
        return self._user_enable_disable("id", user_id, True)

    def user_enable_by_username(self, username: str) -> None:
        return self._user_enable_disable("username", username, True)

    def user_disable_by_id(self, user_id: int) -> None:
        return self._user_enable_disable("id", user_id, False)

    def user_disable_by_username(self, username: str) -> None:
        return self._user_enable_disable("username", username, False)

    def _user_delete(self, column: str, parameter: int | str) -> None:
        if column not in ("id", "username"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"DELETE FROM users WHERE {column} = ?",
                    (parameter,),
                )
                if cursor.rowcount == 0:
                    raise UserNotFoundError(f"User {column}={parameter} not found")
        except sqlite3.IntegrityError as e:
            raise UserHasProjectsError(
                f"User {column}={parameter} cannot be deleted because projects reference it"
            ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error deleting user {column}={parameter}"
            ) from e

    def user_delete_by_id(self, user_id: int) -> None:
        return self._user_delete("id", user_id)

    def user_delete_by_username(self, username: str) -> None:
        return self._user_delete("username", username)

    def _row_to_user(self, row: sqlite3.Row) -> User:

        return User(
            id=row["id"],
            username=row["username"],
            password_hash=row["password_hash"],
            email=row["email"],
            role=row["role"],
            name=row["name"],
            country=row["country"],
            is_active=bool(row["is_active"]),
            created_at=datetime.fromisoformat(row["created_at"])
                if row["created_at"] else None,
            updated_at=datetime.fromisoformat(row["updated_at"])
                if row["updated_at"] else None,
        )

    def _user_get(self, column: str, parameter: int | str) -> User | None:

        if column not in ("id", "username"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        username,
                        password_hash,
                        email,
                        role,
                        name,
                        country,
                        is_active,
                        created_at,
                        updated_at
                    FROM users
                    WHERE {column} = ?
                    """,
                    (parameter,)
                )

                row = cursor.fetchone()

                if row is None:
                    return None

                return self._row_to_user(row)

        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error retrieving user {column}={parameter}"
            ) from e

    def user_get_by_id(self, user_id: int) -> User | None:
        return self._user_get("id", user_id)

    def user_get_by_username(self, username: str) -> User | None:
        return self._user_get("username", username)

    def user_is_active(self, user_id: int) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT is_active FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                return bool(row["is_active"]) if row is not None else False
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error checking whether user {user_id} is active"
            ) from e

    def user_get_list(self, is_active: bool | None = None, name: str | None = None, country: str | None = None) -> list[User]:

        try:
            with self._connect() as conn:
                query = """
                    SELECT
                        id,
                        username,
                        password_hash,
                        email,
                        role,
                        name,
                        country,
                        is_active,
                        created_at,
                        updated_at
                    FROM users
                """
                conditions: list[str] = []
                params: list[object] = []
                if is_active is not None:
                    conditions.append("is_active = ?")
                    params.append(1 if is_active else 0)
                if name is not None:
                    conditions.append("instr(lower(name), lower(?)) > 0")
                    params.append(name)
                if country is not None:
                    conditions.append("country = ?")
                    params.append(normalize_country(country))
                if conditions:
                    query += " WHERE " + " AND ".join(conditions)
                query += " ORDER BY username"

                cursor = conn.execute(query, params)
                rows = cursor.fetchall()

                return [
                    self._row_to_user(row)
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving users"
            ) from e

    def user_get_record(self, is_active: bool | None = None, name: str | None = None, country: str | None = None) -> list[User]:
        return self.user_get_list(is_active=is_active, name=name, country=country)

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
        """
        Partially update a user. Only non-None arguments are written.

        Raises:
            ValueError: If no field to update is provided.
            UserNotFoundError: If the user does not exist.
            UserAlreadyExistsError: If username or email is already taken.
            DatabaseError: For unexpected database errors.
        """

        updates: dict[str, object] = {}
        if username is not None:
            updates["username"] = username
        if email is not None:
            updates["email"] = email
        if role is not None:
            updates["role"] = role
        if name is not None:
            updates["name"] = validate_user_name(name)
        if country is not None:
            updates["country"] = normalize_country(country)
        if not updates:
            raise ValueError("At least one field must be provided to update a user")

        now = datetime.now(UTC)
        assignments = ", ".join(f"{column} = ?" for column in updates)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE users
                    SET
                        {assignments},
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (*updates.values(), now.isoformat(), user_id),
                )

                if cursor.rowcount == 0:
                    raise UserNotFoundError(f"User id={user_id} not found")

                row = conn.execute(
                    """
                    SELECT
                        id,
                        username,
                        password_hash,
                        email,
                        role,
                        name,
                        country,
                        is_active,
                        created_at,
                        updated_at
                    FROM users
                    WHERE id = ?
                    """,
                    (user_id,),
                ).fetchone()

                conn.commit()

                return self._row_to_user(row)

        except sqlite3.IntegrityError as e:
            message = str(e)
            if "users.username" in message:
                raise UserAlreadyExistsError(
                    f"Username '{username}' already exists"
                ) from e
            if "users.email" in message:
                raise UserAlreadyExistsError(
                    f"Email '{email}' already exists"
                ) from e
            raise DatabaseError(
                f"Database integrity error while updating user id={user_id}: {message}"
            ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error updating user id={user_id}"
            ) from e

    def user_set_password_by_id(self, user_id: int, password_hash: str) -> None:
        """
        Replace a user's password hash.

        Raises:
            UserNotFoundError: If the user does not exist.
            DatabaseError: For unexpected database errors.
        """

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    UPDATE users
                    SET
                        password_hash = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (password_hash, now.isoformat(), user_id),
                )

                if cursor.rowcount == 0:
                    raise UserNotFoundError(f"User id={user_id} not found")

                conn.commit()

        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error setting password for user id={user_id}"
            ) from e

    def _row_to_project(self, row: sqlite3.Row) -> Project:

            return Project(
                id=row["id"],
                name=row["name"],
                display_name=row["display_name"],
                description=row["description"],
                created_by=row["created_by"],
                is_active=bool(row["is_active"]),
                created_at=datetime.fromisoformat(row["created_at"])
                    if row["created_at"] else None,
                updated_at=datetime.fromisoformat(row["updated_at"])
                    if row["updated_at"] else None,
            )

    def project_add(self, project: Project) -> Project:

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    """
                    INSERT INTO projects
                    (
                        name,
                        display_name,
                        description,
                        created_by,
                        is_active,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project.name,
                        project.display_name,
                        project.description,
                        project.created_by,
                        int(project.is_active),
                        now.isoformat(),
                        None,
                    )
                )

                conn.commit()

                project.id = cursor.lastrowid
                project.created_at = now
                project.updated_at = None

                return project

        except sqlite3.IntegrityError as e:
            match e.sqlite_errorname:

                case "SQLITE_CONSTRAINT_UNIQUE":
                    raise ProjectAlreadyExistsError(
                        f"Project '{project.name}' already exists"
                    ) from e
                case "SQLITE_CONSTRAINT_FOREIGNKEY":
                    raise UserNotFoundError(
                        f"Database Integrity violation: Project with id={project.created_by} does not exist"
                    ) from e

                case _:
                    raise DatabaseError(
                        f"Database integrity error creating project '{project.name}': {str(e)}"
                    ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error creating project '{project.name}'"
            ) from e

    def _project_enable_disable(self, column: str, parameter: int | str, op: bool):

        if column not in ("id", "name"):
            raise ValueError(f"Invalid column '{column}'")

        if op:
            operation = "1"
            state = "0"
        else:
            operation = "0"
            state = "1"

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE projects
                    SET
                        is_active = {operation},
                        updated_at = ?
                    WHERE {column} = ?
                    AND is_active = {state}
                    """,
                    (
                        now.isoformat(),
                        parameter,
                    )
                )

                if cursor.rowcount == 1:
                    conn.commit()
                    return

                cursor = conn.execute(
                    f"""
                    SELECT is_active
                    FROM projects
                    WHERE {column} = ?
                    """,
                    (parameter,)
                )

                row = cursor.fetchone()

                if row is None:
                    raise ProjectNotFoundError(f"Project {column}={parameter} not found")

            if op:
                raise ProjectAlreadyEnabledError(f"Project {column}={parameter} is already enabled")
            else:
                raise ProjectAlreadyDisabledError(f"Project {column}={parameter} is already disabled")

        except sqlite3.Error as e:
            if op:
                raise DatabaseError(
                    f"Database error enabling project {column}={parameter}"
                ) from e
            else:
                raise DatabaseError(
                    f"Database error disabling project {column}={parameter}"
                ) from e

    def project_enable_by_id(self, id: int) -> None:
        return self._project_enable_disable("id", id, True)

    def project_enable_by_name(self, name: str) -> None:
        return self._project_enable_disable("name", name, True)

    def project_disable_by_id(self, id: int) -> None:
        return self._project_enable_disable("id", id, False)

    def project_disable_by_name(self, name: str) -> Project |None:
        return self._project_enable_disable("name", name, False)

    def _project_delete(self, column: str, parameter: int | str) -> None:
        if column not in ("id", "name"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"DELETE FROM projects WHERE {column} = ?",
                    (parameter,),
                )
                if cursor.rowcount == 0:
                    raise ProjectNotFoundError(f"Project {column}={parameter} not found")
        except sqlite3.IntegrityError as e:
            raise ProjectInUseError(
                f"Project {column}={parameter} cannot be deleted because devices or firmware reference it"
            ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error deleting project {column}={parameter}"
            ) from e

    def project_delete_by_id(self, id: int) -> None:
        return self._project_delete("id", id)

    def project_delete_by_name(self, name: str) -> None:
        return self._project_delete("name", name)

    def _project_get(self, column: str, parameter: int | str) -> Project | None:

        if column not in ("id", "name"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        name,
                        display_name,
                        description,
                        created_by,
                        is_active,
                        created_at,
                        updated_at
                    FROM projects
                    WHERE {column} = ?
                    """,
                    (parameter,)
                )

                row = cursor.fetchone()

                if row is None:
                    return None

                return self._row_to_project(row)

        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error retrieving project {column}={parameter}"
            ) from e

    def project_get_by_id(self, id: int) -> Project | None:
        return self._project_get("id", id)

    def project_get_by_name(self, name: str) -> Project | None:
        return self._project_get("name", name)

    def project_is_active(self, project_id: int) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT is_active FROM projects WHERE id = ?",
                    (project_id,),
                ).fetchone()
                return bool(row["is_active"]) if row is not None else False
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error checking whether project {project_id} is active"
            ) from e

    def _build_project_filters(
        self,
        is_active: bool | None = None,
        created_by: int | None = None,
        created_by_username: str | None = None,
        *,
        users_joined: bool = False,
    ) -> tuple[str, tuple[object, ...]]:
        filters: list[str] = []
        params: list[object] = []
        if is_active is not None:
            filters.append("projects.is_active = ?")
            params.append(1 if is_active else 0)
        if created_by is not None:
            filters.append("projects.created_by = ?")
            params.append(created_by)
        if created_by_username is not None:
            if users_joined:
                filters.append("users.username = ?")
            else:
                filters.append(
                    "projects.created_by = (SELECT id FROM users WHERE username = ?)"
                )
            params.append(created_by_username)
        where_clause = ""
        if filters:
            where_clause = " WHERE " + " AND ".join(filters)
        return where_clause, tuple(params)

    def project_get_record(
        self,
        is_active: bool | None = None,
        created_by: int | None = None,
        created_by_username: str | None = None,
    ) -> list[Project]:

        try:
            with self._connect() as conn:
                where_clause, params = self._build_project_filters(
                    is_active=is_active,
                    created_by=created_by,
                    created_by_username=created_by_username,
                )

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        name,
                        display_name,
                        description,
                        created_by,
                        is_active,
                        created_at,
                        updated_at
                    FROM projects
                    {where_clause}
                    ORDER BY name
                    """,
                    params,
                )

                rows = cursor.fetchall()

                return [
                    self._row_to_project(row)
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving projects"
            ) from e

    def project_get_list(
        self,
        is_active: bool | None = None,
        created_by: int | None = None,
        created_by_username: str | None = None,
    ) -> list[ProjectListItem]:

        try:
            with self._connect() as conn:
                where_clause, params = self._build_project_filters(
                    is_active=is_active,
                    created_by=created_by,
                    created_by_username=created_by_username,
                    users_joined=True,
                )

                cursor = conn.execute(
                    f"""
                    SELECT
                        projects.id,
                        projects.name,
                        projects.display_name,
                        projects.description,
                        users.username AS created_by_username,
                        projects.is_active
                    FROM projects
                    JOIN users
                        ON users.id = projects.created_by
                    {where_clause}
                    ORDER BY projects.name
                    """,
                    params,
                )

                rows = cursor.fetchall()

                return [
                    ProjectListItem(
                        id=row["id"],
                        name=row["name"],
                        display_name=row["display_name"],
                        description=row["description"],
                        created_by_username=row["created_by_username"],
                        is_active=bool(row["is_active"]),
                    )
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving project list"
            ) from e

    def project_update_by_id(
        self,
        project_id: int,
        *,
        name: str | None = None,
        display_name: str | None = None,
        description: str | None = None,
    ) -> Project:
        """
        Partially update a project. Only non-None arguments are written.

        Raises:
            ValueError: If no field to update is provided.
            ProjectNotFoundError: If the project does not exist.
            ProjectAlreadyExistsError: If the new name is already taken.
            DatabaseError: For unexpected database errors.
        """

        updates: dict[str, object] = {}
        if name is not None:
            updates["name"] = name
        if display_name is not None:
            updates["display_name"] = display_name
        if description is not None:
            updates["description"] = description
        if not updates:
            raise ValueError("At least one field must be provided to update a project")

        now = datetime.now(UTC)
        assignments = ", ".join(f"{column} = ?" for column in updates)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE projects
                    SET
                        {assignments},
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (*updates.values(), now.isoformat(), project_id),
                )

                if cursor.rowcount == 0:
                    raise ProjectNotFoundError(f"Project id={project_id} not found")

                row = conn.execute(
                    """
                    SELECT
                        id,
                        name,
                        display_name,
                        description,
                        created_by,
                        is_active,
                        created_at,
                        updated_at
                    FROM projects
                    WHERE id = ?
                    """,
                    (project_id,),
                ).fetchone()

                conn.commit()

                return self._row_to_project(row)

        except sqlite3.IntegrityError as e:
            if e.sqlite_errorname == "SQLITE_CONSTRAINT_UNIQUE":
                raise ProjectAlreadyExistsError(
                    f"Project '{name}' already exists"
                ) from e
            raise DatabaseError(
                f"Database integrity error updating project id={project_id}: {str(e)}"
            ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error updating project id={project_id}"
            ) from e

    def _row_to_target(self, row: sqlite3.Row) -> Target:
        return Target(
            id=row["id"],
            name=row["name"],
        )

    def target_add(self, target: Target) -> Target:
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO targets (name)
                    VALUES (?)
                    """,
                    (target.name,),
                )
                conn.commit()
                target.id = cursor.lastrowid
                return target
        except sqlite3.IntegrityError as e:
            if e.sqlite_errorname == "SQLITE_CONSTRAINT_UNIQUE":
                raise TargetAlreadyExistsError(
                    f"Target '{target.name}' already exists"
                ) from e
            raise DatabaseError(
                f"Database integrity error creating target '{target.name}': {str(e)}"
            ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error creating target '{target.name}'"
            ) from e

    def _target_get(self, column: str, parameter: int | str) -> Target | None:
        if column not in ("id", "name"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:
                row = conn.execute(
                    f"""
                    SELECT id, name
                    FROM targets
                    WHERE {column} = ?
                    """,
                    (parameter,),
                ).fetchone()
                if row is None:
                    return None
                return self._row_to_target(row)
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error retrieving target {column}={parameter}"
            ) from e

    def target_get_by_id(self, id: int) -> Target | None:
        return self._target_get("id", id)

    def target_get_by_name(self, name: str) -> Target | None:
        return self._target_get("name", name)

    def target_get_list(self) -> list[Target]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id, name
                    FROM targets
                    ORDER BY name, id
                    """
                ).fetchall()
                return [self._row_to_target(row) for row in rows]
        except sqlite3.Error as e:
            raise DatabaseError("Database error retrieving targets") from e

    def _row_to_device(self, row: sqlite3.Row) -> Device:

            return Device(
                id=row["id"],
                uuid=row["uuid"],
                project_id=row["project_id"],
                target_id=row["target_id"],
                model=row["model"],
                serial_number=row["serial_number"],
                current_version=row["current_version"],
                last_seen=datetime.fromisoformat(row["last_seen"])
                    if row["last_seen"] else None,
                is_active=bool(row["is_active"]),
                created_at=datetime.fromisoformat(row["created_at"])
                    if row["created_at"] else None,
                updated_at=datetime.fromisoformat(row["updated_at"])
                    if row["updated_at"] else None,
                channel=row["channel"],
            )

    def device_add(self, device: Device) -> Device:

        validate_device_uuid(device.uuid)
        now = datetime.now(UTC)

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    """
                    INSERT INTO devices
                    (
                        id,
                        uuid,
                        project_id,
                        target_id,
                        model,
                        serial_number,
                        current_version,
                        last_seen,
                        is_active,
                        created_at,
                        updated_at,
                        channel,
                        credential_hash
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device.id,
                        device.uuid,
                        device.project_id,
                        device.target_id,
                        device.model,
                        device.serial_number,
                        device.current_version,
                        None,
                        int(device.is_active),
                        now.isoformat(),
                        None,
                        device.channel,
                        device.credential_hash
                    )
                )

                conn.commit()

                device.id = cursor.lastrowid
                device.created_at = now
                device.updated_at = None

                return device

        except sqlite3.IntegrityError as e:
            match e.sqlite_errorname:

                case "SQLITE_CONSTRAINT_UNIQUE":
                    raise DeviceAlreadyExistsError(
                        f"Device '{device.uuid}' already exists"
                    ) from e
                case "SQLITE_CONSTRAINT_FOREIGNKEY":
                    raise TargetNotFoundError(
                        f"Database integrity violation: Project id={device.project_id} or target id={device.target_id} does not exist"
                    ) from e

                case _:
                    raise DatabaseError(
                        f"Database integrity error creating device '{device.uuid}': {str(e)}"
                    ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error creating device '{device.uuid}'"
            ) from e

    def device_set_credential(self, device_id: int, verifier: str) -> bool:
        with self._connect() as conn:
            return set_credential(conn, "?", device_id, verifier)

    def device_check_in(self, verifier: str, report: CheckIn) -> CheckInResult:
        with self._connect() as conn:
            return record_checkin(conn, "sqlite", verifier, report)

    def device_checkins(self, device_id: int) -> list[dict[str, str | None]]:
        with self._connect() as conn:
            return list_checkins(conn, "?", device_id)

    def _device_enable_disable(self, column: str, parameter: int | str, op: bool):

        if column not in ("id", "uuid"):
            raise ValueError(f"Invalid column '{column}'")

        if op:
            operation = "1"
            state = "0"
        else:
            operation = "0"
            state = "1"

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE devices
                    SET
                        is_active = {operation},
                        updated_at = ?
                    WHERE {column} = ?
                    AND is_active = {state}
                    """,
                    (
                        now.isoformat(),
                        parameter,
                    )
                )

                if cursor.rowcount == 1:
                    conn.commit()
                    return

                cursor = conn.execute(
                    f"""
                    SELECT is_active
                    FROM devices
                    WHERE {column} = ?
                    """,
                    (parameter,)
                )

                row = cursor.fetchone()

                if row is None:
                    raise DeviceNotFoundError(f"Device {column}={parameter} not found")

            if op:
                raise DeviceAlreadyEnabledError(f"Device {column}={parameter} is already enabled")
            else:
                raise DeviceAlreadyDisabledError(f"Device {column}={parameter} is already disabled")

        except sqlite3.Error as e:
            if op:
                raise DatabaseError(
                    f"Database error enabling device {column}={parameter}"
                ) from e
            else:
                raise DatabaseError(
                    f"Database error disabling device {column}={parameter}"
                ) from e

    def device_enable_by_id(self, id: int) -> None:
        return self._device_enable_disable("id", id, True)

    def device_enable_by_name(self, name: str) -> None:
        return self._device_enable_disable("uuid", name, True)

    def device_disable_by_id(self, id: int) -> None:
        return self._device_enable_disable("id", id, False)

    def device_disable_by_name(self, name: str) -> None:
        return self._device_enable_disable("uuid", name, False)

    def _device_delete(self, column: str, parameter: int | str) -> None:
        if column not in ("id", "uuid"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"DELETE FROM devices WHERE {column} = ?",
                    (parameter,),
                )
                if cursor.rowcount == 0:
                    raise DeviceNotFoundError(f"Device {column}={parameter} not found")
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error deleting device {column}={parameter}"
            ) from e

    def device_delete_by_id(self, id: int) -> None:
        return self._device_delete("id", id)

    def device_delete_by_name(self, name: str) -> None:
        return self._device_delete("uuid", name)

    def _device_change_target(self, column: str, parameter: int | str, target_id: int) -> None:
        if column not in ("id", "uuid"):
            raise ValueError(f"Invalid column '{column}'")

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                target_row = conn.execute(
                    "SELECT id FROM targets WHERE id = ?",
                    (target_id,),
                ).fetchone()
                if target_row is None:
                    raise TargetNotFoundError(f"Target id={target_id} not found")

                cursor = conn.execute(
                    f"""
                    UPDATE devices
                    SET
                        target_id = ?,
                        updated_at = ?
                    WHERE {column} = ?
                    """,
                    (
                        target_id,
                        now.isoformat(),
                        parameter,
                    ),
                )

                if cursor.rowcount == 1:
                    conn.commit()
                    return

                raise DeviceNotFoundError(f"Device {column}={parameter} not found")
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error changing target for device {column}={parameter}"
            ) from e

    def device_change_target_by_id(self, id: int, target_id: int) -> None:
        self._device_change_target("id", id, target_id)

    def device_change_target_by_name(self, name: str, target_id: int) -> None:
        self._device_change_target("uuid", name, target_id)

    def _device_get(self, column: str, parameter: int | str) -> Device | None:

        if column not in ("id", "uuid"):
            raise ValueError(f"Invalid column '{column}'")

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        uuid,
                        project_id,
                        target_id,
                        model,
                        serial_number,
                        current_version,
                        last_seen,
                        is_active,
                        created_at,
                        updated_at,
                        channel
                    FROM devices
                    WHERE {column} = ?
                    """,
                    (parameter,)
                )

                row = cursor.fetchone()

                if row is None:
                    return None

                return self._row_to_device(row)

        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error retrieving device {column}={parameter}"
            ) from e

    def device_get_by_id(self, id: int) -> Device | None:
        return self._device_get("id", id)

    def device_get_by_name(self, name: str) -> Device | None:
        return self._device_get("uuid", name)

    def device_is_active(self, device_id: int) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT is_active FROM devices WHERE id = ?",
                    (device_id,),
                ).fetchone()
                return bool(row["is_active"]) if row is not None else False
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error checking whether device {device_id} is active"
            ) from e

    @staticmethod
    def _row_to_user_device(row: sqlite3.Row) -> UserDevice:
        return UserDevice(
            user_id=row["user_id"],
            device_id=row["device_id"],
            created_at=datetime.fromisoformat(row["created_at"]) if row["created_at"] else None,
            expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
        )

    def user_device_add(self, user_device: UserDevice) -> UserDevice:
        now = datetime.now(UTC)
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO users_devices (user_id, device_id, created_at, expires_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        user_device.user_id,
                        user_device.device_id,
                        now.isoformat(),
                        user_device.expires_at.isoformat() if user_device.expires_at else None,
                    ),
                )
                conn.commit()
                user_device.created_at = now
                return user_device
        except sqlite3.IntegrityError as e:
            if "UNIQUE" in str(e) or "PRIMARY KEY" in str(e):
                raise UserDeviceAlreadyExistsError(
                    f"User {user_device.user_id} is already assigned to device {user_device.device_id}"
                ) from e
            raise DatabaseError("Database integrity error creating user-device assignment") from e
        except sqlite3.Error as e:
            raise DatabaseError("Database error creating user-device assignment") from e

    def user_device_get(self, user_id: int, device_id: int) -> UserDevice | None:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT user_id, device_id, created_at, expires_at
                    FROM users_devices
                    WHERE user_id = ? AND device_id = ?
                    """,
                    (user_id, device_id),
                ).fetchone()
                return self._row_to_user_device(row) if row else None
        except sqlite3.Error as e:
            raise DatabaseError("Database error retrieving user-device assignment") from e

    def user_device_is_expired(self, user_id: int, device_id: int) -> bool:
        user_device = self.user_device_get(user_id, device_id)
        if user_device is None:
            raise UserDeviceNotFoundError(
                f"Assignment user={user_id}, device={device_id} was not found"
            )
        if user_device.expires_at is None:
            return False
        expires_at = user_device.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        return expires_at <= datetime.now(UTC)

    def user_device_set_expiry(
        self, user_id: int, device_id: int, expires_at: datetime | None
    ) -> UserDevice:
        if self.user_device_get(user_id, device_id) is None:
            raise UserDeviceNotFoundError(
                f"Assignment user={user_id}, device={device_id} was not found"
            )
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE users_devices
                    SET expires_at = ?
                    WHERE user_id = ? AND device_id = ?
                    """,
                    (
                        expires_at.isoformat() if expires_at else None,
                        user_id,
                        device_id,
                    ),
                )
                conn.commit()
            user_device = self.user_device_get(user_id, device_id)
            if user_device is None:
                raise DatabaseError("User-device assignment disappeared after update")
            return user_device
        except UserDeviceNotFoundError:
            raise
        except sqlite3.Error as e:
            raise DatabaseError("Database error updating user-device expiry") from e

    def user_device_delete(self, user_id: int, device_id: int) -> None:
        if self.user_device_get(user_id, device_id) is None:
            raise UserDeviceNotFoundError(
                f"Assignment user={user_id}, device={device_id} was not found"
            )
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    DELETE FROM users_devices
                    WHERE user_id = ? AND device_id = ?
                    """,
                    (user_id, device_id),
                )
                conn.commit()
        except sqlite3.Error as e:
            raise DatabaseError("Database error deleting user-device assignment") from e

    def _build_device_filters(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
        target_id: int | None = None,
        current_version: str | None = None,
    ) -> tuple[str, tuple[object, ...]]:
        filters: list[str] = []
        params: list[object] = []
        if is_active is not None:
            filters.append("devices.is_active = ?")
            params.append(1 if is_active else 0)
        if project_id is not None:
            filters.append("devices.project_id = ?")
            params.append(project_id)
        if target_id is not None:
            filters.append("devices.target_id = ?")
            params.append(target_id)
        if current_version is not None:
            filters.append("devices.current_version = ?")
            params.append(current_version)
        where_clause = ""
        if filters:
            where_clause = " WHERE " + " AND ".join(filters)
        return where_clause, tuple(params)

    def device_get_record(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
    ) -> list[Device]:

        try:
            with self._connect() as conn:
                where_clause, params = self._build_device_filters(
                    is_active=is_active,
                    project_id=project_id,
                )

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        uuid,
                        project_id,
                        target_id,
                        model,
                        serial_number,
                        current_version,
                        last_seen,
                        is_active,
                        created_at,
                        updated_at,
                        channel
                    FROM devices
                    {where_clause}
                    ORDER BY project_id, id
                    """,
                    params
                )

                rows = cursor.fetchall()

                return [
                    self._row_to_device(row)
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving devices"
            ) from e

    def device_get_list(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
        target_id: int | None = None,
        current_version: str | None = None,
    ) -> list[DeviceListItem]:

        try:
            with self._connect() as conn:
                where_clause, params = self._build_device_filters(
                    is_active=is_active,
                    project_id=project_id,
                    target_id=target_id,
                    current_version=current_version,
                )

                cursor = conn.execute(
                    f"""
                    SELECT
                        devices.id,
                        devices.uuid AS uuid,
                        projects.name AS project_name,
                        targets.name AS target_name,
                        devices.model,
                        devices.serial_number,
                        devices.current_version,
                        devices.channel,
                        devices.last_seen,
                        devices.is_active
                    FROM devices
                    JOIN projects
                        ON projects.id = devices.project_id
                    JOIN targets
                        ON targets.id = devices.target_id
                    {where_clause}
                    ORDER BY projects.name, devices.id
                    """,
                    params,
                )

                rows = cursor.fetchall()

                return [
                    DeviceListItem(
                        id=row["id"],
                        uuid=row["uuid"],
                        project_name=row["project_name"],
                        target_name=row["target_name"],
                        model=row["model"],
                        serial_number=row["serial_number"],
                        current_version=row["current_version"],
                        channel=row["channel"],
                        last_seen=datetime.fromisoformat(row["last_seen"])
                            if row["last_seen"] else None,
                        is_active=bool(row["is_active"]),
                    )
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving device list"
            ) from e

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
        """
        Partially update a device. Only non-None arguments are written.

        Raises:
            ValueError: If no field to update is provided.
            DeviceNotFoundError: If the device does not exist.
            DeviceAlreadyExistsError: If the new serial number is already taken.
            TargetNotFoundError: If a referenced project or target does not exist.
            DatabaseError: For unexpected database errors.
        """

        updates: dict[str, object] = {}
        if project_id is not None:
            updates["project_id"] = project_id
        if target_id is not None:
            updates["target_id"] = target_id
        if model is not None:
            updates["model"] = model
        if serial_number is not None:
            updates["serial_number"] = serial_number
        if current_version is not None:
            updates["current_version"] = current_version
        if channel is not None:
            updates["channel"] = channel
        if not updates:
            raise ValueError("At least one field must be provided to update a device")

        now = datetime.now(UTC)
        assignments = ", ".join(f"{column} = ?" for column in updates)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE devices
                    SET
                        {assignments},
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (*updates.values(), now.isoformat(), device_id),
                )

                if cursor.rowcount == 0:
                    raise DeviceNotFoundError(f"Device id={device_id} not found")

                row = conn.execute(
                    """
                    SELECT
                        id,
                        uuid,
                        project_id,
                        target_id,
                        model,
                        serial_number,
                        current_version,
                        last_seen,
                        is_active,
                        created_at,
                        updated_at,
                        channel
                    FROM devices
                    WHERE id = ?
                    """,
                    (device_id,),
                ).fetchone()

                conn.commit()

                return self._row_to_device(row)

        except sqlite3.IntegrityError as e:
            match e.sqlite_errorname:
                case "SQLITE_CONSTRAINT_UNIQUE":
                    raise DeviceAlreadyExistsError(
                        f"Device serial number '{serial_number}' already exists"
                    ) from e
                case "SQLITE_CONSTRAINT_FOREIGNKEY":
                    raise TargetNotFoundError(
                        f"Database integrity violation: Project id={project_id} or target id={target_id} does not exist"
                    ) from e
                case _:
                    raise DatabaseError(
                        f"Database integrity error updating device id={device_id}: {str(e)}"
                    ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error updating device id={device_id}"
            ) from e

    def _row_to_firmware(self, row: sqlite3.Row) -> Firmware:

            return Firmware(
                id=row["id"],
                project_id=row["project_id"],
                target_id=row["target_id"],
                version=row["version"],
                filename=row["filename"],
                file_size=row["file_size"],
                checksum=row["checksum"],
                release_notes = row["release_notes"],
                channel = row["channel"],
                is_active=bool(row["is_active"]),
                created_at=datetime.fromisoformat(row["created_at"])
                    if row["created_at"] else None,
                updated_at=datetime.fromisoformat(row["updated_at"])
                    if row["updated_at"] else None,
            )

    def _row_to_firmware_list(self, row: sqlite3.Row)  -> FirmwareListItem:
        return FirmwareListItem(
            id=row["id"],
            project_name=row["project_name"],
            target_name=row["target_name"],
            version=row["version"],
            filename=row["filename"],
            file_size=row["file_size"],
            channel=row["channel"],
            is_active=bool(row["is_active"]),
        )

    def firmware_add(self, firmware: Firmware) -> Firmware:

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    """
                    INSERT INTO firmware
                    (
                        id,
                        project_id,
                        target_id,
                        version,
                        filename,
                        file_size,
                        checksum,
                        release_notes,
                        channel,
                        is_active,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        firmware.id,
                        firmware.project_id,
                        firmware.target_id,
                        firmware.version,
                        firmware.filename,
                        firmware.file_size,
                        firmware.checksum,
                        firmware.release_notes,
                        firmware.channel,
                        int(firmware.is_active),
                        now.isoformat(),
                        None
                    )
                )

                conn.commit()

                firmware.id = cursor.lastrowid
                firmware.created_at = now
                firmware.updated_at = None

                return firmware

        except sqlite3.IntegrityError as e:
            match e.sqlite_errorname:

                case "SQLITE_CONSTRAINT_UNIQUE":
                    raise FirmwareAlreadyExistsError(
                        f"Firmware '{firmware.version}' already exists"
                    ) from e
                case "SQLITE_CONSTRAINT_FOREIGNKEY":
                    raise TargetNotFoundError(
                        f"Database integrity violation: Project id={firmware.project_id} or target id={firmware.target_id} does not exist"
                    ) from e

                case _:
                    raise DatabaseError(
                        f"Database integrity error creating firmware '{firmware.id}': {str(e)}"
                    ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error creating firmware '{firmware.version}'"
            ) from e

    def firmware_replace(self, firmware_id: int, filename: str, file_size: int, checksum: str) -> Firmware:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT
                        id,
                        project_id,
                        target_id,
                        version,
                        filename,
                        file_size,
                        checksum,
                        release_notes,
                        channel,
                        is_active,
                        created_at,
                        updated_at
                    FROM firmware
                    WHERE id = ?
                    """,
                    (firmware_id,),
                ).fetchone()

                if row is None:
                    raise FirmwareNotFoundError(f"Firmware id={firmware_id} not found")

                updated = self._row_to_firmware(row)
                updated.filename = filename
                updated.file_size = file_size
                updated.checksum = checksum
                updated.updated_at = datetime.now(UTC)

                conn.execute(
                    """
                    UPDATE firmware
                    SET
                        filename = ?,
                        file_size = ?,
                        checksum = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        updated.filename,
                        updated.file_size,
                        updated.checksum,
                        updated.updated_at.isoformat(),
                        firmware_id,
                    ),
                )
                conn.commit()
                return updated
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error updating firmware '{firmware_id}'"
            ) from e

    def _row_to_firmware_delete_info(self, row: sqlite3.Row) -> FirmwareDeleteInfo:
        return FirmwareDeleteInfo(
            id=row["id"],
            project_name=row["project_name"],
            filename=row["filename"],
        )

    def firmware_delete_by_id(self, firmware_id: int) -> FirmwareDeleteInfo:
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    DELETE FROM firmware
                    WHERE id = ?
                    RETURNING
                        id,
                        filename,
                        (
                            SELECT name
                            FROM projects
                            WHERE projects.id = firmware.project_id
                        ) AS project_name
                    """,
                    (firmware_id,),
                )
                row = cursor.fetchone()
                if row is None:
                    raise FirmwareNotFoundError(f"Firmware id={firmware_id} not found")
                conn.commit()
                return self._row_to_firmware_delete_info(row)
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error deleting firmware '{firmware_id}'"
            ) from e

    def firmware_delete_by_project_version(
        self,
        project_id: int,
        version: str,
    ) -> FirmwareDeleteInfo:
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    DELETE FROM firmware
                    WHERE project_id = ?
                    AND version = ?
                    RETURNING
                        id,
                        filename,
                        (
                            SELECT name
                            FROM projects
                            WHERE projects.id = firmware.project_id
                        ) AS project_name
                    """,
                    (project_id, version),
                )
                row = cursor.fetchone()
                if row is None:
                    raise FirmwareNotFoundError(
                        f"Firmware project_id={project_id}, version={version} not found"
                    )
                conn.commit()
                return self._row_to_firmware_delete_info(row)
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error deleting firmware project_id={project_id}, version={version}"
            ) from e

    def _firmware_enable_disable(
            self,
            columns: tuple[str, ...],
            parameters: tuple[int | str, ...],
            op: bool
        ):

        allowed_columns = {
            "id",
            "project_id",
            "version",
        }

        if not columns:
            raise ValueError("At least one column is required")

        if len(columns) != len(parameters):
            raise ValueError(
                "Number of columns must match number of parameters"
            )

        lookup = ", ".join(
            f"{column}={parameter}"
            for column, parameter in zip(columns, parameters)
        )

        if op:
            operation = "1"
            state = "0"
        else:
            operation = "0"
            state = "1"

        where_clause = " AND ".join(
            f"{column} = ?" for column in columns
        )

        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE firmware
                    SET
                        is_active = {operation},
                        updated_at = ?
                    WHERE {where_clause}
                    AND is_active = {state}
                    """,
                    (
                        now.isoformat(),
                        *parameters,
                    )
                )

                if cursor.rowcount == 1:
                    conn.commit()
                    return

                cursor = conn.execute(
                    f"""
                    SELECT is_active
                    FROM firmware
                    WHERE {where_clause}
                    """,
                    parameters,
                )

                row = cursor.fetchone()

                if row is None:
                    raise FirmwareNotFoundError(
                        f"Firmware {lookup} not found"
                    )

            if op:
                raise FirmwareAlreadyEnabledError(
                    f"Firmware {lookup} is already enabled"
                )
            else:
                raise FirmwareAlreadyDisabledError(
                    f"Firmware {lookup} is already disabled"
                )

        except sqlite3.Error as e:
            if op:
                raise DatabaseError(
                    f"Database error enabling firmware {lookup}"
                ) from e
            else:
                raise DatabaseError(
                    f"Database error disabling firmware {lookup}"
                ) from e

    def firmware_enable_by_id(self, id: int) -> None:
        self._firmware_enable_disable(("id",), (id,), True)

    def firmware_enable_by_project_version(self, project_id: int, version: str) -> None:
        self._firmware_enable_disable(("project_id", "version"), (project_id, version), True)

    def firmware_disable_by_id(self, id: int) -> None:
        self._firmware_enable_disable(("id",), (id,), False)

    def firmware_disable_by_project_version(self, project_id: int, version: str) -> None:
        self._firmware_enable_disable(("project_id", "version"), (project_id, version), False)

    def _firmware_change_target(
            self,
            columns: tuple[str, ...],
            parameters: tuple[int | str, ...],
            target_id: int,
        ) -> None:

        if not columns:
            raise ValueError("At least one column is required")

        if len(columns) != len(parameters):
            raise ValueError("Number of columns must match number of parameters")

        where_clause = " AND ".join(
            f"{column} = ?" for column in columns
        )
        lookup = ", ".join(
            f"{column}={parameter}"
            for column, parameter in zip(columns, parameters)
        )
        now = datetime.now(UTC)

        try:
            with self._connect() as conn:
                target_row = conn.execute(
                    "SELECT id FROM targets WHERE id = ?",
                    (target_id,),
                ).fetchone()
                if target_row is None:
                    raise TargetNotFoundError(f"Target id={target_id} not found")

                cursor = conn.execute(
                    f"""
                    UPDATE firmware
                    SET
                        target_id = ?,
                        updated_at = ?
                    WHERE {where_clause}
                    """,
                    (
                        target_id,
                        now.isoformat(),
                        *parameters,
                    ),
                )

                if cursor.rowcount == 1:
                    conn.commit()
                    return

                raise FirmwareNotFoundError(f"Firmware {lookup} not found")
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error changing target for firmware {lookup}"
            ) from e

    def firmware_change_target_by_id(self, id: int, target_id: int) -> None:
        self._firmware_change_target(("id",), (id,), target_id)

    def firmware_change_target_by_project_version(self, project_id: int, version: str, target_id: int) -> None:
        self._firmware_change_target(("project_id", "version"), (project_id, version), target_id)

    def _firmware_get(
            self,
            columns: tuple[str, ...],
            parameters: tuple[int | str, ...],
        ) -> Firmware | None:

        allowed_columns = {
            "id",
            "project_id",
            "version",
        }

        if not columns:
            raise ValueError("At least one column is required")

        if len(columns) != len(parameters):
            raise ValueError(
                "Number of columns must match number of parameters"
            )

        where_clause = " AND ".join(
            f"{column} = ?" for column in columns
        )

        try:
            with self._connect() as conn:

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        project_id,
                        target_id,
                        version,
                        filename,
                        file_size,
                        checksum,
                        release_notes,
                        channel,
                        is_active,
                        created_at,
                        updated_at
                    FROM firmware
                    WHERE {where_clause}
                    """,
                    parameters,
                )

                row = cursor.fetchone()

                if row is None:
                    return None

                return self._row_to_firmware(row)

        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error retrieving firmware {columns}={parameters}"
            ) from e

    def firmware_get_by_id(
        self,
        firmware_id: int,
    ) -> Firmware | None:

        return self._firmware_get(
            ("id",),
            (firmware_id,),
        )

    def firmware_get_by_project_version(
        self,
        project_id: int,
        version: str,
    ) -> Firmware | None:

        return self._firmware_get(
            ("project_id", "version"),
            (project_id, version),
        )

    def firmware_get_by_project_version_target(
        self,
        project_id: int,
        version: str,
        target_id: int,
    ) -> Firmware | None:
        return self._firmware_get(
            ("project_id", "version", "target_id"),
            (project_id, version, target_id),
        )

    def firmware_is_active(self, firmware_id: int) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT is_active FROM firmware WHERE id = ?",
                    (firmware_id,),
                ).fetchone()
                return bool(row["is_active"]) if row is not None else False
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error checking whether firmware {firmware_id} is active"
            ) from e

    def _build_firmware_filters(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
        target_id: int | None = None,
        channel: str | None = None,
    ) -> tuple[str, tuple[object, ...]]:
        filters: list[str] = []
        params: list[object] = []
        if is_active is not None:
            filters.append("firmware.is_active = ?")
            params.append(1 if is_active else 0)
        if project_id is not None:
            filters.append("firmware.project_id = ?")
            params.append(project_id)
        if target_id is not None:
            filters.append("firmware.target_id = ?")
            params.append(target_id)
        if channel is not None:
            filters.append("firmware.channel = ?")
            params.append(channel)
        where_clause = ""
        if filters:
            where_clause = " WHERE " + " AND ".join(filters)
        return where_clause, tuple(params)

    def firmware_get_record(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
    ) -> list[Firmware]:

        try:
            with self._connect() as conn:
                where_clause, params = self._build_firmware_filters(
                    is_active=is_active,
                    project_id=project_id,
                )

                cursor = conn.execute(
                    f"""
                    SELECT
                        id,
                        project_id,
                        target_id,
                        version,
                        filename,
                        file_size,
                        checksum,
                        release_notes,
                        channel,
                        is_active,
                        created_at,
                        updated_at
                    FROM firmware
                    {where_clause}
                    ORDER BY project_id, id
                    """,
                    params
                )

                rows = cursor.fetchall()

                return [
                    self._row_to_firmware(row)
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving firmware"
            ) from e

    def firmware_get_list(
        self,
        is_active: bool | None = None,
        project_id: int | None = None,
        target_id: int | None = None,
        channel: str | None = None,
    ) -> list[FirmwareListItem]:

        try:
            with self._connect() as conn:
                where_clause, params = self._build_firmware_filters(
                    is_active=is_active,
                    project_id=project_id,
                    target_id=target_id,
                    channel=channel,
                )

                cursor = conn.execute(
                    f"""
                    SELECT
                        firmware.id,
                        projects.name AS project_name,
                        targets.name AS target_name,
                        firmware.version,
                        firmware.filename,
                        firmware.file_size,
                        firmware.channel,
                        firmware.is_active
                    FROM firmware
                    JOIN projects
                        ON projects.id = firmware.project_id
                    JOIN targets
                        ON targets.id = firmware.target_id
                    {where_clause}
                    ORDER BY projects.name, firmware.version;
                    """,
                    params
                )

                rows = cursor.fetchall()

                return [
                    self._row_to_firmware_list(row)
                    for row in rows
                ]

        except sqlite3.Error as e:
            raise DatabaseError(
                "Database error retrieving firmware"
            ) from e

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
        """
        Partially update firmware metadata. Only non-None arguments are written.

        Raises:
            ValueError: If no field to update is provided or the channel is invalid.
            FirmwareNotFoundError: If the firmware does not exist.
            FirmwareAlreadyExistsError: If the new version conflicts with an existing record.
            TargetNotFoundError: If the referenced target does not exist.
            DatabaseError: For unexpected database errors.
        """

        updates: dict[str, object] = {}
        if version is not None:
            updates["version"] = version
        if release_notes is not None:
            updates["release_notes"] = release_notes
        if channel is not None:
            updates["channel"] = channel
        if target_id is not None:
            updates["target_id"] = target_id
        if filename is not None:
            updates["filename"] = filename
        if file_size is not None:
            updates["file_size"] = file_size
        if checksum is not None:
            updates["checksum"] = checksum
        if not updates:
            raise ValueError("At least one field must be provided to update firmware")

        now = datetime.now(UTC)
        assignments = ", ".join(f"{column} = ?" for column in updates)

        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    f"""
                    UPDATE firmware
                    SET
                        {assignments},
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (*updates.values(), now.isoformat(), firmware_id),
                )

                if cursor.rowcount == 0:
                    raise FirmwareNotFoundError(f"Firmware id={firmware_id} not found")

                row = conn.execute(
                    """
                    SELECT
                        id,
                        project_id,
                        target_id,
                        version,
                        filename,
                        file_size,
                        checksum,
                        release_notes,
                        channel,
                        is_active,
                        created_at,
                        updated_at
                    FROM firmware
                    WHERE id = ?
                    """,
                    (firmware_id,),
                ).fetchone()

                conn.commit()

                return self._row_to_firmware(row)

        except sqlite3.IntegrityError as e:
            match e.sqlite_errorname:
                case "SQLITE_CONSTRAINT_UNIQUE":
                    raise FirmwareAlreadyExistsError(
                        f"Firmware '{version}' already exists"
                    ) from e
                case "SQLITE_CONSTRAINT_FOREIGNKEY":
                    raise TargetNotFoundError(
                        f"Database integrity violation: Target id={target_id} does not exist"
                    ) from e
                case "SQLITE_CONSTRAINT_CHECK":
                    raise ValueError(
                        f"Invalid firmware channel '{channel}'"
                    ) from e
                case _:
                    raise DatabaseError(
                        f"Database integrity error updating firmware id={firmware_id}: {str(e)}"
                    ) from e
        except sqlite3.Error as e:
            raise DatabaseError(
                f"Database error updating firmware id={firmware_id}"
            ) from e
