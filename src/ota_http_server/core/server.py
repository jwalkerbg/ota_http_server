# core/server.py

from pathlib import Path
from flask import Flask, Response, send_file, request, abort, g
from packaging import version

from .data_models import Device, Firmware
from .auth_service import AuthService
from .user_auth_service import UserAuthService
from ota_http_server.database.database_service import DatabaseService
from ota_http_server.firmware.filename_validation import validate_firmware_filename
from ota_http_server.logger import get_app_logger
from ota_http_server.core.config import Config
from ota_http_server.user.user_service import UserService
from ota_http_server.api import register_api_blueprints

logger = get_app_logger(__name__)

# -------------------------------------------------------------------
#                       APP FACTORY
# -------------------------------------------------------------------

def create_app(cfg: Config) -> Flask:

    # Print argument names and values
    logger.info("create_app() called with:")
    for name, value in locals().items():
        logger.info(f" %s = %r", name, value)

    url_firmware=cfg.config['parameters']['url_firmware']
    jwt_algorithm=cfg.config['parameters']['jwt_alg']
    jwt_expiry=int(cfg.config['parameters']['jwt_expiry'])
    jwt_max_expiry=int(cfg.config['parameters']['jwt_max_expiry'])
    jwt_secret=cfg.config['parameters']['jwt_secret']
    jwt_issuer=cfg.config['parameters']['jwt_issuer']
    jwt_audience=cfg.config['parameters']['jwt_audience']
    jwt_user_audience=cfg.config['parameters'].get('jwt_user_audience', 'ota_users_api')
    jwt_user_expiry=int(cfg.config['parameters'].get('jwt_user_expiry', 1800))
    admin_activity_logger = cfg.config.get("admin_activity_logger")
    ota_download_logger = cfg.config.get("ota_download_logger")

    if not jwt_secret:
        raise ValueError("jwt_secret is not set")

    authservice = AuthService(jwt_secret=jwt_secret,
                              jwt_algorithm=jwt_algorithm,
                              jwt_audience=jwt_audience,
                              jwt_issuer=jwt_issuer,
                              jwt_expiry=jwt_expiry,
                              jwt_max_expiry=jwt_max_expiry
                            )
    user_authservice = UserAuthService(
        jwt_secret=jwt_secret,
        jwt_algorithm=jwt_algorithm,
        jwt_issuer=jwt_issuer,
        jwt_audience=jwt_user_audience,
        jwt_expiry=jwt_user_expiry,
    )
    dbservice = cfg.config.get("db_service") or DatabaseService(cfg)
    # keep the configuration in sync so services built from cfg reuse the same instance
    cfg.config["db_service"] = dbservice

    #
    # Flask app factory with JWT authentication for OTA/device and REST API access.
    #
    app = Flask(__name__.split('.', maxsplit=1)[0])
    # Make shared services available to the API blueprints via current_app.
    app.extensions["db_service"] = dbservice
    app.extensions["app_paths"] = cfg.config['parameters']['app_paths']
    app.extensions["user_auth_service"] = user_authservice
    app.extensions["user_service"] = cfg.config.get("user_service") or UserService(cfg)
    app.extensions["admin_activity_logger"] = admin_activity_logger
    app.extensions["auth_service"] = authservice
    register_api_blueprints(app)

    # ---------------------------------------------------------------
    #                       HELPER FUNCTIONS
    # ---------------------------------------------------------------

    def log_ota_download_request(*, project: str | None, version: str | None, endpoint: str, outcome: str, status_code: int | None = None, error: str | None = None) -> None:
        if ota_download_logger is None:
            return

        route_action = {
            "firmware": "download",
        }.get(endpoint, "download")

        target: dict[str, object] = {
            "ip": request.remote_addr,
            "project": project,
            "path": request.path,
        }
        if version is not None:
            target["version"] = version
        if status_code is not None:
            target["status_code"] = status_code

        ota_download_logger.log_download(
            interface="http",
            action=route_action,
            outcome=outcome,
            target=target,
            error=error,
        )

    def get_firmware_file_path(project: str, filename: str) -> Path:
        try:
            validate_firmware_filename(filename)
        except ValueError as exc:
            logger.warning("Rejected unsafe firmware filename '%s' for project '%s': %s", filename, project, exc)
            abort(404, "Firmware file not found")

        app_paths = cfg.config['parameters']['app_paths']
        project_dir = app_paths.project_dir(project).resolve()
        return (project_dir / filename).resolve()

    @app.after_request
    def log_ota_request_response(response: Response) -> Response:
        endpoint = request.endpoint
        if endpoint != "firmware":
            return response

        view_args = request.view_args or {}
        project = getattr(g, "ota_download_project", view_args.get("project"))
        version = getattr(g, "ota_download_version", view_args.get("version"))
        status_code = response.status_code
        outcome = "success" if 200 <= status_code < 400 else "failed"
        log_ota_download_request(
            project=project,
            version=version,
            endpoint=endpoint,
            outcome=outcome,
            status_code=status_code,
        )
        return response

    # ---------------------------------------------------------------
    #                          ROUTES
    # ---------------------------------------------------------------

    def resolve_ota_request() -> tuple[str, str, Device, int]:
        """Resolve the authorized project, version, and device from the OTA JWT."""
        payload = authservice.verify_token(verify_sub=False)
        project = payload.get("project")
        fw_version = payload.get("download_vs")
        device_uuid = payload.get("sub")
        if not isinstance(project, str) or not project:
            abort(403, "Token missing 'project' claim")
        if not isinstance(fw_version, str) or not fw_version:
            abort(403, "Token missing 'download_vs' claim")
        if not isinstance(device_uuid, str) or not device_uuid:
            abort(403, "Token missing 'sub' claim for device identity")

        project_rec = dbservice.project_get_by_name(project)
        if project_rec is None:
            abort(404, "Project not found")
        if not project_rec.is_active:
            abort(403, "Project is disabled")

        # The JWT subject is the device UUID, not the devices table's numeric ID.
        device_rec = dbservice.device_get_by_name(device_uuid)
        if device_rec is None or device_rec.project_id != project_rec.id:
            abort(403, "Device not registered for project")
        if not device_rec.is_active:
            abort(403, "Device not allowed to download firmware")

        g.ota_download_project = project
        g.ota_download_version = fw_version
        return project, fw_version, device_rec, project_rec.id

    def get_firmware_metadata(project_id: int, fw_version: str, device: Device) -> Firmware | None:
        """Get firmware by project, version, and target.

        Target is always obtained from device.target_id.
        This function never falls back to project+version only lookup.
        """
        return dbservice.firmware_get_by_project_version_target(
            project_id=project_id,
            version=fw_version,
            target_id=device.target_id,
        )

    def parse_firmware_version(firmware: Firmware) -> version.Version:
        try:
            return version.parse(firmware.version)
        except version.InvalidVersion:
            logger.error(
                "Invalid firmware version %r for firmware id=%s, project_id=%s, target_id=%s, channel=%s",
                firmware.version, firmware.id, firmware.project_id, firmware.target_id, firmware.channel,
            )
            abort(500, "Invalid firmware version in matching metadata")

    @app.route(f'/{url_firmware}')
    @app.route(f'/{url_firmware}/')
    def firmware() -> Response:
        project, fw_version, device_rec, project_id = resolve_ota_request()
        if fw_version == "latest":
            firmware_records = [
                fw for fw in dbservice.firmware_get_record()
                if fw.project_id == project_id
                and fw.target_id == device_rec.target_id
                and fw.channel == device_rec.channel
                and fw.is_active
            ]
            if not firmware_records:
                abort(404, "No firmware metadata found for project, target and device channel")
            firmware_rec = max(firmware_records, key=parse_firmware_version)
        else:
            firmware_rec = get_firmware_metadata(
                project_id=project_id,
                fw_version=fw_version,
                device=device_rec,
            )
            if firmware_rec is None:
                abort(404, "Firmware metadata not found")
            if not firmware_rec.is_active:
                abort(403, "Firmware is disabled")

        file_path = get_firmware_file_path(project, firmware_rec.filename)

        logger.info("Serving firmware from: %s", file_path)
        if not file_path.is_file():
            abort(404, "Firmware file not found")
        return send_file(file_path, conditional=True)

    return app
