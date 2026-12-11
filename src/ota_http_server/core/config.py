# core/config.py

import os
import sys
from pathlib import Path
from typing import Dict, Any, Mapping, TypedDict
import argparse
from jsonschema import validate, ValidationError

from ota_http_server.logger import get_app_logger
from ota_http_server.core.network_access import DEFAULT_ADMIN_NETWORKS

logger = get_app_logger(__name__)

# Check Python version at runtime
if sys.version_info >= (3, 11):
    import tomllib as toml # Use the built-in tomllib for Python 3.11+
else:
    import tomli as toml # Use the external tomli for Python 3.7 to 3.10

class TemplateConfig(TypedDict, total=False):
    template_name: str
    template_version: str
    template_description: Dict[str, Any]

class LoggingConfig(TypedDict, total=False):
    verbose: int
    log_prefix: bool
    use_color: bool
    use_string_handler: bool
    version_option: bool
    exc_full_stack: bool

class ParametersConfig(TypedDict, total=False):
    cert: str
    key: str
    no_certs: bool
    jwt_alg: str
    jwt_expiry: int
    jwt_max_expiry: int
    jwt_secret: str | None
    jwt_issuer: str | None
    jwt_audience: str | None
    jwt_user_audience: str
    jwt_user_expiry: int
    admin_networks: list[str]
    host: str
    port: int
    www_dir: str
    firmware_dir: str
    url_firmware: str
    admin_activity_log: str
    ota_download_log: str
    ota_audit_log: str
    password_min_length: int
    password_max_length: int
    log_rotation_strategy: str
    log_rotation_max_bytes: int
    log_rotation_backup_count: int
    log_rotation_when: str
    log_rotation_interval: int
    app_directory: str
    init_db_migrate: bool
    migrate_dry_run: bool
    trace_sql: bool
    user_id: int
    username: str
    user_password: str
    user_email: str
    user_role: str
    user_full_name: str | None
    user_country: str | None
    user_record: bool
    user_status: str | None
    project_id: int
    project_name: str
    project_display_name: str
    project_description: str
    project_created_by: int
    target_id: int
    target_name: str
    device_id: int
    device_uuid: str
    device_pid: int
    device_record: bool
    device_status: str | None
    device_model: str
    device_serial_number: str
    device_current_version: str
    device_channel: str | None
    firmware_id: int
    firmware_pid: int
    firmware_version: str
    firmware_file: str
    firmware_release_notes: str
    firmware_release_channel: str
    firmware_record: bool
    firmware_status: str | None

class DatabaseMySQLConfig(TypedDict, total=False):
    myhost: str
    myport: int
    mydatabase: str
    myuser: str
    mypassword: str
    mypool_size: int
    myecho: bool
    migrations_dir: str
    ssl_mode: str
    ssl_ca: str | None
    ssl_cert: str | None
    ssl_key: str | None

class databaseSQLiteConfig(TypedDict, total=False):
    db_file: str
    migrations_dir: str

class DatabasePostgreSQLConfig(TypedDict, total=False):
    pghost: str
    pgport: int
    pgdatabase: str
    pguser: str
    pgpassword: str
    pgpool_size: int
    pgecho: bool
    migrations_dir: str
    ssl_mode: str
    ssl_ca: str | None
    ssl_cert: str | None
    ssl_key: str | None

class DatabaseConfig(TypedDict, total=False):
    dbtype: str
    mysql: DatabaseMySQLConfig
    sqlite: databaseSQLiteConfig
    postgresql: DatabasePostgreSQLConfig

class ConfigDict(TypedDict):
    template: TemplateConfig
    logging: LoggingConfig
    parameters: ParametersConfig
    database: DatabaseConfig

# Centralized list of valid user roles, used across the codebase (e.g.
# config CLI validation, API authorization) so there is a single source
# of truth for what roles exist.
USER_ROLES = frozenset({"admin", "manager", "viewer", "operator"})
FIRMWARE_CHANNELS = ("stable", "beta", "dev")
DEVICE_STALE_AFTER_DAYS = 14
_MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "database" / "migrations"

class Config:
    def __init__(self) -> None:
        self.config: ConfigDict = self.DEFAULT_CONFIG

    DEFAULT_CONFIG: ConfigDict = {
        'template': {
            'template_name': "pymodule",
            'template_version': "4.0.2",
            'template_description': { 'text': """Template with CLI interface, configuration options in a file, logger and unit tests""", 'content-type': "text/plain" }
        },
        'logging': {
            'verbose': 3,
            'log_prefix': True,
            'use_color': True,
            'use_string_handler': False,
            'version_option': False,
            'exc_full_stack': False
        },
        'parameters': {
            'cert': "cert.pem",
            'key': "key.pem",
            'no_certs': False,
            'jwt_alg': "HS256",
            'jwt_expiry': 300,
            'jwt_max_expiry': 3600,
            'jwt_secret': None,
            'jwt_issuer': "ota_http_server",
            'jwt_audience': "ota_api",
            'jwt_user_audience': "ota_users_api",
            'jwt_user_expiry': 1800,
            'admin_networks': list(DEFAULT_ADMIN_NETWORKS),
            'host': "0.0.0.0",
            'port': 8071,
            'www_dir': "www",
            'firmware_dir': "firmware",
            'url_firmware': "firmware",
            "admin_activity_log": "admin_activity.log",
            "ota_download_log": "ota_download.log",
            "ota_audit_log": "ota_download.log",
            "password_min_length": 8,
            "password_max_length": 1024,
            "log_rotation_strategy": "hybrid",
            "log_rotation_max_bytes": 10 * 1024 * 1024,
            "log_rotation_backup_count": 14,
            "log_rotation_when": "midnight",
            "log_rotation_interval": 1,
            'app_directory': "C:\\ProgramData\\ota_http_server",
            'init_db_migrate': True,
            'migrate_dry_run': False,
            'trace_sql': False,
            'user_id': None,
            'username': None,
            'user_password': None,
            'user_email': None,
            'user_role': None,
            'user_full_name': None,
            'user_country': None,
            'user_record': False,
            'user_status': None,
            'project_id': None,
            'project_name': None,
            'project_display_name': None,
            'project_description': None,
            'project_created_by': None,
            'target_id': None,
            'target_name': None,
            'device_id': None,
            'device_uuid': None,
            'device_pid': None,
            'device_record': False,
            'device_status': None,
            'device_model': None,
            'device_serial_number': None,
            'device_current_version': None,
            'device_channel': None,
            "firmware_id": None,
            'firmware_pid': None,
            'firmware_version': None,
            'firmware_file': None,
            'firmware_release_notes': None,
            'firmware_release_channel': None,
            'firmware_record': False,
            'firmware_status': None
        },
        'database': {
            'dbtype': "sqlite",
            'mysql': {
                'myhost': "localhost",
                'myport': 3306,
                'mydatabase': "ota_db",
                'myuser': "ota_user",
                'mypassword': "ota_password",
                'mypool_size': 10,
                'myecho': False,
                "migrations_dir": str(_MIGRATIONS_DIR / "mysql"),
                "ssl_mode": "disabled",
                "ssl_ca": None,
                "ssl_cert": None,
                "ssl_key": None
            },
            "sqlite": {
                "db_file": "ota_db.sqlite",
                "migrations_dir": str(_MIGRATIONS_DIR / "sqlite")
            },
            "postgresql": {
                "pghost": "localhost",
                "pgport": 5432,
                "pgdatabase": "ota_db",
                "pguser": "ota_user",
                "pgpassword": "ota_password",
                "pgpool_size": 10,
                "pgecho": False,
                "migrations_dir": str(_MIGRATIONS_DIR / "postgresql"),
                "ssl_mode": "disabled",
                "ssl_ca": None,
                "ssl_cert": None,
                "ssl_key": None
            }
        }
    }

    # When adding / removing changing configuration parameters, change following validation appropriately
    CONFIG_SCHEMA = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "logging": {
                "type": "object",
                "properties": {
                    "verbose": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 6
                    },
                    "log_prefix": {
                        "type": "boolean"
                    },
                    "use_color": {
                        "type": "boolean"
                    },
                    "use_string_handler": {
                        "type": "boolean"
                    },
                    "version_option": {
                        "type": "boolean"
                    },
                    "exc_full_stack": {
                        "type": "boolean"
                    }
                },
                "additionalProperties": False
            },
            "parameters": {
                "type": "object",
                "properties": {
                    "cert": {
                        "type": "string"
                    },
                    "key": {
                        "type": "string"
                    },
                    "no_certs": {
                        "type": "boolean"
                    },
                    "jwt_alg": {
                        "type": "string"
                    },
                    "jwt_expiry": {
                        "type": "number"
                    },
                    "jwt_max_expiry": {
                        "type": "number"
                    },
                    "jwt_secret": {
                        "type": ["string", "null"]
                    },
                    "jwt_issuer": {
                        "type": ["string", "null"]
                    },
                    "jwt_audience": {
                        "type": ["string", "null"]
                    },
                    "jwt_user_audience": {
                        "type": "string"
                    },
                    "jwt_user_expiry": {
                        "type": "number"
                    },
                    "admin_networks": {
                        "type": "array",
                        "items": {
                            "type": "string"
                        }
                    },
                    "host": {
                        "type": "string"
                    },
                    "port": {
                        "type": "number"
                    },
                    "www_dir": {
                        "type": "string"
                    },
                    "firmware_dir": {
                        "type": "string"
                    },
                    "url_firmware": {
                        "type": "string"
                    },
                    "admin_activity_log": {
                        "type": "string"
                    },
                    "ota_download_log": {
                        "type": "string"
                    },
                    "ota_audit_log": {
                        "type": "string"
                    },
                    "password_min_length": {
                        "type": "number",
                        "minimum": 1
                    },
                    "password_max_length": {
                        "type": "number",
                        "minimum": 1
                    },
                    "log_rotation_strategy": {
                        "type": "string",
                        "enum": ["size", "time", "hybrid"]
                    },
                    "log_rotation_max_bytes": {
                        "type": "number"
                    },
                    "log_rotation_backup_count": {
                        "type": "number"
                    },
                    "log_rotation_when": {
                        "type": "string"
                    },
                    "log_rotation_interval": {
                        "type": "number"
                    },
                    "app_directory": {
                        "type": "string"
                    },
                    "init_db_migrate": {
                        "type": "boolean"
                    },
                    "migrate_dry_run": {
                        "type": "boolean"
                    },
                    "trace_sql": {
                        "type": "boolean"
                    },
                    "user_id": {
                        "type": "number"
                    },
                    "username": {
                        "type": "string"
                    },
                    "user_password": {
                        "type": "string"
                    },
                    "user_email": {
                        "type": "string"
                    },
                    "user_role": {
                        "type": "string"
                    },
                    "user_full_name": {
                        "type": "string"
                    },
                    "user_country": {
                        "type": "string"
                    },
                    "user_record": {
                        "type": "boolean"
                    },
                    "user_status": {
                        "type": "string"
                    },
                    "project_id": {
                        "type": "number"
                    },
                    "project_name": {
                        "type": "string"
                    },
                    "project_display_name" : {
                        "type": "string"
                    },
                    "project_description": {
                        "type": "string"
                    },
                    "project_created_by": {
                        "type": "number"
                    },
                    "target_id": {
                        "type": "number"
                    },
                    "target_name": {
                        "type": "string"
                    },
                    "device_id": {
                        "type": "number"
                    },
                    "device_uuid": {
                        "type": "string"
                    },
                    "device_pid": {
                        "type": "number"
                    },
                    "device_record": {
                        "type": "boolean"
                    },
                    "device_status": {
                        "type": "string"
                    },
                    "device_model": {
                        "type": "string"
                    },
                    "device_serial_number": {
                        "type": "string"
                    },
                    "device_current_version": {
                        "type": "string"
                    },
                    "device_channel": {
                        "type": "string"
                    },
                    "firmware_id": {
                        "type": "number"
                    },
                    "firmware_pid": {
                        "type": "number"
                    },
                    "firmware_version": {
                        "type": "string"
                    },
                    "firmware_file": {
                        "type": "string"
                    },
                    "firmware_release_notes": {
                        "type": "string"
                    },
                    "firmware_release_channel": {
                        "type": "string"
                    },
                    "firmware_record": {
                        "type": "boolean"
                    },
                    "firmware_status": {
                        "type": "string"
                    }
                },
                "additionalProperties": False
            },
            "database": {
                "type": "object",
                "properties": {
                    "dbtype": {
                        "type": "string"
                    },
                    "mysql": {
                        "type": "object",
                        "properties": {
                            "myhost": {
                                "type": "string"
                            },
                            "myport": {
                                "type": "number"
                            },
                            "mydatabase": {
                                "type": "string"
                            },
                            "myuser": {
                                "type": "string"
                            },
                            "mypassword": {
                                "type": "string"
                            },
                            "mypool_size": {
                                "type": "number"
                            },
                            "myecho": {
                                "type": "boolean"
                            },
                            "migrations_dir": {
                                "type": "string"
                            },
                            "ssl_mode": {
                                "type": "string",
                                "enum": [
                                    "disabled", "disable", "off", "false", "none",
                                    "prefer", "preferred",
                                    "required", "require", "on", "true",
                                    "verify_ca", "verify-ca",
                                    "verify_identity", "verify-identity",
                                    "verify_full", "verify-full"
                                ]
                            },
                            "ssl_ca": {
                                "type": ["string", "null"]
                            },
                            "ssl_cert": {
                                "type": ["string", "null"]
                            },
                            "ssl_key": {
                                "type": ["string", "null"]
                            }
                        },
                        "additionalProperties": False
                    },
                    "sqlite": {
                        "type": "object",
                        "properties": {
                            "db_file": {
                                "type": "string"
                            },
                            "migrations_dir": {
                                "type": "string"
                            }
                        },
                        "additionalProperties": False
                    },
                    "postgresql": {
                        "type": "object",
                        "properties": {
                            "pghost": {
                                "type": "string"
                            },
                            "pgport": {
                                "type": "number"
                            },
                            "pgdatabase": {
                                "type": "string"
                            },
                            "pguser": {
                                "type": "string"
                            },
                            "pgpassword": {
                                "type": "string"
                            },
                            "pgpool_size": {
                                "type": "number"
                            },
                            "pgecho": {
                                "type": "boolean"
                            },
                            "migrations_dir": {
                                "type": "string"
                            },
                            "ssl_mode": {
                                "type": "string",
                                "enum": [
                                    "disabled", "disable", "off", "false", "none",
                                    "prefer", "preferred",
                                    "required", "require", "on", "true",
                                    "verify_ca", "verify-ca",
                                    "verify_identity", "verify-identity",
                                    "verify_full", "verify-full"
                                ]
                            },
                            "ssl_ca": {
                                "type": ["string", "null"]
                            },
                            "ssl_cert": {
                                "type": ["string", "null"]
                            },
                            "ssl_key": {
                                "type": ["string", "null"]
                            }
                        },
                        "additionalProperties": False
                    }
                },
                "additionalProperties": False
            }
        },
        "additionalProperties": False
    }

    def load_toml(self,file_path:str) -> Dict[str, Any]:
        """
        Load a TOML file with exception handling.

        :param file_path: Path to the TOML file
        :return: Parsed TOML data as a dictionary
        :raises FileNotFoundError: If the file does not exist
        :raises tomli.TOMLDecodeError / tomllib.TOMLDecodeError: If there is a parsing error
        """
        try:
            # Open the file in binary mode (required by both tomli and tomllib)
            with open(file_path, 'rb') as f:
                return toml.load(f)

        except FileNotFoundError as e:
            logger.error("%s",str(e))
            raise e  # Optionally re-raise the exception if you want to propagate it
        except toml.TOMLDecodeError as e:
            logger.error("Error: Failed to parse TOML file '%s'. Invalid TOML syntax.",file_path)
            raise e  # Re-raise the exception for further handling
        except Exception as e:
            logger.error("An unexpected error occurred while loading the TOML file: %s",str(e))
            raise e  # Catch-all for any other unexpected exceptions

    def load_config_file(self, file_path: str="config.toml") -> Dict[str, Any]:
        # skip the configuration file if an empty name is given
        if file_path == '':
            return {}
        # Convert None to default value of 'config.json'
        if file_path == "config.toml":
            logger.warning("CFG: Using default '%s'",file_path)
            file_path = 'config.toml'
        try:
            config_file = self.load_toml(file_path=file_path)
            validate(instance=config_file, schema=self.CONFIG_SCHEMA)
        except ValidationError as e:
            logger.warning("Configuration validation error in %s: %s",file_path,str(e))
            raise ValueError from e
        except Exception as e:
            logger.error("Exception when trying to load %s: %s",file_path,str(e))
            raise e

        self.deep_update(config=self.config, config_file=config_file)

        return config_file

    def deep_update(self,config:Mapping[str, Any], config_file: Dict[str, Any]) -> None:
        """
        Recursively updates a dictionary (`config`) with the contents of another dictionary (`config_file`).
        It performs a deep merge, meaning that if a key contains a nested dictionary in both `config`
        and `config_file`, the nested dictionaries are merged instead of replaced.

        Parameters:
        - config (Dict[str, Any]): The original dictionary to be updated.
        - config_file (Dict[str, Any]): The dictionary containing updated values.

        Returns:
        - None: The update is done in place, so the `config` dictionary is modified directly.
        """
        for key, value in config_file.items():
            if isinstance(value, dict) and key in config and isinstance(config[key], dict):
                # If both values are dictionaries, recurse to merge deeply
                self.deep_update(config[key], value)
            else:
                # Otherwise, update the key with the new value from config_file if it is present there
                if value is not None:
                    config[key] = value

    def load_config_env(self) -> ConfigDict:
        """
        Load configuration from environment variables.

        :return: Updated configuration dictionary
        """
        env_overrides = {
            "parameters": {
                "jwt_alg": os.getenv("OTA_JWT_ALGORITHM"),
                "jwt_expiry": os.getenv("OTA_JWT_EXPIRY_SECONDS"),
                "jwt_max_expiry": os.getenv("OTA_JWT_MAX_EXPIRY_SECONDS"),
                "jwt_secret": os.getenv("OTA_JWT_SECRET"),
                "admin_activity_log": os.getenv("OTA_ADMIN_ACTIVITY_LOG"),
                "ota_download_log": os.getenv("OTA_OTA_DOWNLOAD_LOG") or os.getenv("OTA_OTA_AUDIT_LOG") or os.getenv("OTA_SERVER_OTA_LOG"),
                "ota_audit_log": os.getenv("OTA_OTA_AUDIT_LOG") or os.getenv("OTA_OTA_DOWNLOAD_LOG") or os.getenv("OTA_SERVER_OTA_LOG"),
                "log_rotation_strategy": os.getenv("OTA_LOG_ROTATION_STRATEGY"),
                "log_rotation_max_bytes": os.getenv("OTA_LOG_ROTATION_MAX_BYTES"),
                "log_rotation_backup_count": os.getenv("OTA_LOG_ROTATION_BACKUP_COUNT"),
                "log_rotation_when": os.getenv("OTA_LOG_ROTATION_WHEN"),
                "log_rotation_interval": os.getenv("OTA_LOG_ROTATION_INTERVAL"),
                "jwt_issuer": os.getenv("OTA_JWT_ISSUER"),
                "jwt_audience": os.getenv("OTA_JWT_AUDIENCE"),
                "jwt_user_audience": os.getenv("OTA_JWT_USER_AUDIENCE"),
                "jwt_user_expiry": os.getenv("OTA_JWT_USER_EXPIRY_SECONDS"),
                "password_min_length": os.getenv("OTA_PASSWORD_MIN_LENGTH"),
                "password_max_length": os.getenv("OTA_PASSWORD_MAX_LENGTH"),
                "app_directory": os.getenv("OTA_APP_DIRECTORY")
            },
            "database": {
                "dbtype": os.getenv("OTA_DB_TYPE"),
                "mysql": {
                    "myhost": os.getenv("OTA_MY_HOST"),
                    "myport": os.getenv("OTA_MY_PORT"),
                    "mydatabase": os.getenv("OTA_MY_DATABASE"),
                    "myuser": os.getenv("OTA_MY_USER"),
                    "mypassword": os.getenv("OTA_MY_PASSWORD"),
                    "mypool_size": os.getenv("OTA_MY_POOL_SIZE"),
                    "myecho": os.getenv("OTA_MY_ECHO"),
                    "ssl_mode": os.getenv("OTA_MY_SSL_MODE"),
                    "ssl_ca": os.getenv("OTA_MY_SSL_CA"),
                    "ssl_cert": os.getenv("OTA_MY_SSL_CERT"),
                    "ssl_key": os.getenv("OTA_MY_SSL_KEY")
                },
                "sqlite": {
                    "dbfile": os.getenv("OTA_DB_FILE")
                },
                "postgresql": {
                    "pghost": os.getenv("OTA_PG_HOST"),
                    "pgport": os.getenv("OTA_PG_PORT"),
                    "pgdatabase": os.getenv("OTA_PG_DATABASE"),
                    "pguser": os.getenv("OTA_PG_USER"),
                    "pgpassword": os.getenv("OTA_PG_PASSWORD"),
                    "pgpool_size": os.getenv("OTA_PG_POOL_SIZE"),
                    "pgecho": os.getenv("OTA_PG_ECHO"),
                    "ssl_mode": os.getenv("OTA_PG_SSL_MODE"),
                    "ssl_ca": os.getenv("OTA_PG_SSL_CA"),
                    "ssl_cert": os.getenv("OTA_PG_SSL_CERT"),
                    "ssl_key": os.getenv("OTA_PG_SSL_KEY")
                }
            }
        }
        self.deep_update(config=self.config, config_file=env_overrides)

        return self.config

    def merge_cli_options(self, config_cli: argparse.Namespace | None = None) -> ConfigDict:    # pylint: disable=too-many-branches
        # handle CLI options if started from CLI interface
        if config_cli:
            if config_cli.command is not None:
                self.config['command'] = config_cli.command

            if config_cli.version_option is not None:
                self.config['logging']['version_option'] = config_cli.version_option
            if config_cli.exc_full_stack is not None:
                self.config['logging']['exc_full_stack'] = config_cli.exc_full_stack

            # Handle general options
            if config_cli.verbose is not None:
                self.config['logging']['verbose'] = config_cli.verbose
            if config_cli.log_prefix is not None:
                self.config['logging']['log_prefix'] = config_cli.log_prefix
            if config_cli.use_color is not None:
                self.config['logging']['use_color'] = config_cli.use_color
            if config_cli.use_string_handler is not None:
                self.config['logging']['use_string_handler'] = config_cli.use_string_handler
            if getattr(config_cli, "admin_activity_log", None) is not None:
                self.config["parameters"]["admin_activity_log"] = config_cli.admin_activity_log
            if getattr(config_cli, "ota_download_log", None) is not None:
                self.config["parameters"]["ota_download_log"] = config_cli.ota_download_log
                self.config["parameters"]["ota_audit_log"] = config_cli.ota_download_log
            if getattr(config_cli, "ota_audit_log", None) is not None:
                self.config["parameters"]["ota_audit_log"] = config_cli.ota_audit_log
                self.config["parameters"]["ota_download_log"] = config_cli.ota_audit_log
            if getattr(config_cli, "log_rotation_strategy", None) is not None:
                self.config["parameters"]["log_rotation_strategy"] = config_cli.log_rotation_strategy
            if getattr(config_cli, "log_rotation_max_bytes", None) is not None:
                self.config["parameters"]["log_rotation_max_bytes"] = config_cli.log_rotation_max_bytes
            if getattr(config_cli, "log_rotation_backup_count", None) is not None:
                self.config["parameters"]["log_rotation_backup_count"] = config_cli.log_rotation_backup_count
            if getattr(config_cli, "log_rotation_when", None) is not None:
                self.config["parameters"]["log_rotation_when"] = config_cli.log_rotation_when
            if getattr(config_cli, "log_rotation_interval", None) is not None:
                self.config["parameters"]["log_rotation_interval"] = config_cli.log_rotation_interval

            # Handle database options
            if config_cli.dbtype is not None:
                self.config['database']['dbtype'] = config_cli.dbtype
            # MySQL database options
            if config_cli.myhost is not None:
                self.config['database']['mysql']['myhost'] = config_cli.myhost
            if config_cli.myport is not None:
                self.config['database']['mysql']['myport'] = config_cli.myport
            if config_cli.mydatabase is not None:
                self.config['database']['mysql']['mydatabase'] = config_cli.mydatabase
            if config_cli.myuser is not None:
                self.config['database']['mysql']['myuser'] = config_cli.myuser
            if config_cli.mypassword is not None:
                self.config['database']['mysql']['mypassword'] = config_cli.mypassword
            if config_cli.mypool_size is not None:
                self.config['database']['mysql']['mypool_size'] = config_cli.mypool_size
            if config_cli.myecho is not None:
                self.config['database']['mysql']['myecho'] = config_cli.myecho
            if getattr(config_cli, "myssl_mode", None) is not None:
                self.config['database']['mysql']['ssl_mode'] = config_cli.myssl_mode
            if getattr(config_cli, "myssl_ca", None) is not None:
                self.config['database']['mysql']['ssl_ca'] = config_cli.myssl_ca
            if getattr(config_cli, "myssl_cert", None) is not None:
                self.config['database']['mysql']['ssl_cert'] = config_cli.myssl_cert
            if getattr(config_cli, "myssl_key", None) is not None:
                self.config['database']['mysql']['ssl_key'] = config_cli.myssl_key

            # SQLite database options
            if config_cli.dbfile is not None:
                self.config['database']['sqlite']['dbfile'] = config_cli.dbfile

            # PostgreSQL database options
            if config_cli.pghost is not None:
                self.config['database']['postgresql']['pghost'] = config_cli.pghost
            if config_cli.pgport is not None:
                self.config['database']['postgresql']['pgport'] = config_cli.pgport
            if config_cli.pgdatabase is not None:
                self.config['database']['postgresql']['pgdatabase'] = config_cli.pgdatabase
            if config_cli.pguser is not None:
                self.config['database']['postgresql']['pguser'] = config_cli.pguser
            if config_cli.pgpassword is not None:
                self.config['database']['postgresql']['pgpassword'] = config_cli.pgpassword
            if config_cli.pgpool_size is not None:
                self.config['database']['postgresql']['pgpool_size'] = config_cli.pgpool_size
            if config_cli.pgecho is not None:
                self.config['database']['postgresql']['pgecho'] = config_cli.pgecho
            if getattr(config_cli, "pgssl_mode", None) is not None:
                self.config['database']['postgresql']['ssl_mode'] = config_cli.pgssl_mode
            if getattr(config_cli, "pgssl_ca", None) is not None:
                self.config['database']['postgresql']['ssl_ca'] = config_cli.pgssl_ca
            if getattr(config_cli, "pgssl_cert", None) is not None:
                self.config['database']['postgresql']['ssl_cert'] = config_cli.pgssl_cert
            if getattr(config_cli, "pgssl_key", None) is not None:
                self.config['database']['postgresql']['ssl_key'] = config_cli.pgssl_key

            # trace sql
            if config_cli.trace_sql is not None:
                self.config["parameters"]["trace_sql"] = config_cli.trace_sql

            if config_cli.command == 'runserver':
                if config_cli.cert is not None:
                    self.config['parameters']['cert'] = config_cli.cert
                if config_cli.key is not None:
                    self.config['parameters']['key'] = config_cli.key
                if config_cli.no_certs is not None:
                    self.config['parameters']['no_certs'] = config_cli.no_certs
                if config_cli.jwt_alg is not None:
                    self.config['parameters']['jwt_alg'] = config_cli.jwt_alg
                if config_cli.jwt_expiry is not None:
                    self.config['parameters']['jwt_expiry'] = config_cli.jwt_expiry
                if config_cli.jwt_max_expiry is not None:
                    self.config['parameters']['jwt_max_expiry'] = config_cli.jwt_max_expiry
                if config_cli.jwt_secret is not None:
                    self.config['parameters']['jwt_secret'] = config_cli.jwt_secret
                if config_cli.jwt_issuer is not None:
                    self.config['parameters']['jwt_issuer'] = config_cli.jwt_issuer
                if config_cli.jwt_audience is not None:
                    self.config['parameters']['jwt_audience'] = config_cli.jwt_audience
                if getattr(config_cli, "jwt_user_audience", None) is not None:
                    self.config['parameters']['jwt_user_audience'] = config_cli.jwt_user_audience
                if getattr(config_cli, "jwt_user_expiry", None) is not None:
                    self.config['parameters']['jwt_user_expiry'] = config_cli.jwt_user_expiry
                if config_cli.app_directory is not None:
                    self.config["parameters"]["app_directory"] = config_cli.app_directory
                # server parameters
                if config_cli.host is not None:
                    self.config['parameters']['host'] = config_cli.host
                if config_cli.port is not None:
                    self.config['parameters']['port'] = config_cli.port
                if config_cli.www_dir is not None:
                    self.config['parameters']['www_dir'] = config_cli.www_dir
                if config_cli.firmware_dir is not None:
                    self.config['parameters']['firmware_dir'] = config_cli.firmware_dir
                if config_cli.url_firmware is not None:
                    self.config['parameters']['url_firmware'] = config_cli.url_firmware

            if config_cli.command == 'db':
                if config_cli.db_command is not None:
                    self.config['db_command'] = config_cli.db_command
                # here db commands must be handled for parameters
                if config_cli.db_command == "init-db":
                    if config_cli.init_db_migrate is not None:
                        self.config['parameters']['init_db_no_migrate'] = config_cli.init_db_migrate
                if config_cli.db_command == "migrate":
                    if config_cli.migrate_dry_run is not None:
                        self.config["parameters"]["migrate_dry_run"] = config_cli.migrate_dry_run
                if config_cli.db_command == "rollback":
                    pass

            if config_cli.command == 'user':
                if config_cli.user_command is not None:
                    self.config['user_command'] = config_cli.user_command
                # add
                if config_cli.user_command == 'add':
                    if config_cli.username is not None:
                        self.config["parameters"]["username"] = config_cli.username
                    if config_cli.user_password is not None:
                        self.config["parameters"]["user_password"] = config_cli.user_password
                    if config_cli.user_email is not None:
                        self.config["parameters"]["user_email"] = config_cli.user_email
                    if config_cli.user_role is not None:
                        self.config["parameters"]["user_role"] = config_cli.user_role
                    self.config["parameters"]["user_full_name"] = config_cli.user_full_name
                    self.config["parameters"]["user_country"] = config_cli.user_country
                # enable
                if config_cli.user_command == 'enable':
                    if config_cli.user_id is not None:
                        self.config["parameters"]["user_id"] = config_cli.user_id
                    if config_cli.username is not None:
                        self.config["parameters"]["username"] = config_cli.username
                # disable
                if config_cli.user_command == 'disable':
                    if config_cli.user_id is not None:
                        self.config["parameters"]["user_id"] = config_cli.user_id
                    if config_cli.username is not None:
                        self.config["parameters"]["username"] = config_cli.username
                # delete
                if config_cli.user_command == 'delete':
                    if config_cli.user_id is not None:
                        self.config["parameters"]["user_id"] = config_cli.user_id
                    if config_cli.username is not None:
                        self.config["parameters"]["username"] = config_cli.username
                # get
                if config_cli.user_command == 'get':
                    if config_cli.user_id is not None:
                        self.config["parameters"]["user_id"] = config_cli.user_id
                    if config_cli.username is not None:
                        self.config["parameters"]["username"] = config_cli.username
                # list
                if config_cli.user_command == 'list':
                    self.config["parameters"]["user_full_name"] = config_cli.user_full_name
                    self.config["parameters"]["user_country"] = config_cli.user_country
                    if getattr(config_cli, 'user_record', None) is not None:
                        self.config["parameters"]["user_record"] = config_cli.user_record
                    else:
                        self.config["parameters"]["user_record"] = False
                    if getattr(config_cli, 'user_status', None) is not None:
                        self.config["parameters"]["user_status"] = config_cli.user_status
                    else:
                        self.config["parameters"]["user_status"] = None
                # password-change
                if config_cli.user_command == 'password-change':
                    if config_cli.user_id is not None:
                        self.config["parameters"]["user_id"] = config_cli.user_id
                    if config_cli.username is not None:
                        self.config["parameters"]["username"] = config_cli.username

            if config_cli.command == 'project':
                if config_cli.project_command is not None:
                    self.config["project_command"] = config_cli.project_command
                # add
                if config_cli.project_command == 'add':
                    if config_cli.project_name is not None:
                        self.config["parameters"]["project_name"] = config_cli.project_name
                    if config_cli.project_display_name is not None:
                        self.config["parameters"]["project_display_name"] = config_cli.project_display_name
                    if config_cli.project_description is not None:
                        self.config["parameters"]["project_description"] = config_cli.project_description
                    if config_cli.project_created_by is not None:
                        self.config["parameters"]["project_created_by"] = config_cli.project_created_by
                # enable
                if config_cli.project_command == "enable":
                    if config_cli.project_id is not None:
                        self.config["parameters"]["project_id"] = config_cli.project_id
                    if config_cli.project_name is not None:
                        self.config["parameters"]["project_name"] = config_cli.project_name
                # disable
                if config_cli.project_command == "disable":
                    if config_cli.project_id is not None:
                        self.config["parameters"]["project_id"] = config_cli.project_id
                    if config_cli.project_name is not None:
                        self.config["parameters"]["project_name"] = config_cli.project_name
                # delete
                if config_cli.project_command == "delete":
                    if config_cli.project_id is not None:
                        self.config["parameters"]["project_id"] = config_cli.project_id
                    if config_cli.project_name is not None:
                        self.config["parameters"]["project_name"] = config_cli.project_name
                # get
                if config_cli.project_command == "get":
                    if config_cli.project_id is not None:
                        self.config["parameters"]["project_id"] = config_cli.project_id
                    if config_cli.project_name is not None:
                        self.config["parameters"]["project_name"] = config_cli.project_name
                # list
                if config_cli.project_command == 'list':
                    if config_cli.project_record is not None:
                        self.config["parameters"]["project_record"] = True
                    else:
                        self.config["parameters"]["project_record"] = False

            if config_cli.command == "target":
                if config_cli.target_command is not None:
                    self.config["target_command"] = config_cli.target_command
                if config_cli.target_command == "add":
                    if config_cli.target_name is not None:
                        self.config["parameters"]["target_name"] = config_cli.target_name
                if config_cli.target_command == "get":
                    if config_cli.target_id is not None:
                        self.config["parameters"]["target_id"] = config_cli.target_id
                    if config_cli.target_name is not None:
                        self.config["parameters"]["target_name"] = config_cli.target_name

            if config_cli.command == "device":
                if config_cli.device_command is not None:
                    self.config["device_command"] = config_cli.device_command
                # add
                if config_cli.device_command == "add":
                    if config_cli.device_uuid is not None:
                        self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                    if config_cli.device_pid is not None:
                        self.config["parameters"]["device_pid"] = config_cli.device_pid
                    if config_cli.device_model is not None:
                        self.config["parameters"]["device_model"] = config_cli.device_model
                    if config_cli.device_serial_number is not None:
                        self.config["parameters"]["device_serial_number"] = config_cli.device_serial_number
                    if config_cli.device_current_version is not None:
                        self.config["parameters"]["device_current_version"] = config_cli.device_current_version
                    if getattr(config_cli, "target_id", None) is not None:
                        self.config["parameters"]["target_id"] = config_cli.target_id
                    if getattr(config_cli, "target_name", None) is not None:
                        self.config["parameters"]["target_name"] = config_cli.target_name
                # change target
                if config_cli.device_command == "change-target":
                    if config_cli.device_id is not None:
                        self.config["parameters"]["device_id"] = config_cli.device_id
                    if config_cli.device_uuid is not None:
                        self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                    if getattr(config_cli, "target_id", None) is not None:
                        self.config["parameters"]["target_id"] = config_cli.target_id
                    if getattr(config_cli, "target_name", None) is not None:
                        self.config["parameters"]["target_name"] = config_cli.target_name
                if config_cli.device_command == "set-channel":
                    self.config["parameters"]["device_id"] = config_cli.device_id
                    self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                    self.config["parameters"]["device_channel"] = config_cli.device_channel
                if config_cli.device_command == "rollout-status":
                    self.config["parameters"]["device_pid"] = config_cli.device_pid
                    self.config["parameters"]["project_name"] = config_cli.project_name
                # enable
                if config_cli.device_command == "enable":
                    if config_cli.device_id is not None:
                        self.config["parameters"]["device_id"] = config_cli.device_id
                    if config_cli.device_uuid is not None:
                        self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                # disable
                if config_cli.device_command == "disable":
                    if config_cli.device_id is not None:
                        self.config["parameters"]["device_id"] = config_cli.device_id
                    if config_cli.device_uuid is not None:
                        self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                # delete
                if config_cli.device_command == "delete":
                    if config_cli.device_id is not None:
                        self.config["parameters"]["device_id"] = config_cli.device_id
                    if config_cli.device_uuid is not None:
                        self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                # get
                if config_cli.device_command in ("get", "issue-credential"):
                    if config_cli.device_id is not None:
                        self.config["parameters"]["device_id"] = config_cli.device_id
                    if config_cli.device_uuid is not None:
                        self.config["parameters"]["device_uuid"] = config_cli.device_uuid
                # list
                if config_cli.device_command == "list":
                    if getattr(config_cli, "device_record", None) is not None:
                        self.config["parameters"]["device_record"] = config_cli.device_record
                    else:
                        self.config["parameters"]["device_record"] = False
                    if getattr(config_cli, "device_status", None) is not None:
                        self.config["parameters"]["device_status"] = config_cli.device_status
                    else:
                        self.config["parameters"]["device_status"] = None
                    if getattr(config_cli, "device_pid", None) is not None:
                        self.config["parameters"]["device_pid"] = config_cli.device_pid
                    else:
                        self.config["parameters"]["device_pid"] = None

            if config_cli.command == "userdev":
                if config_cli.userdev_command is not None:
                    self.config["userdev_command"] = config_cli.userdev_command
                for option in ("userdev_user_id", "userdev_username", "userdev_device_id", "userdev_device_uuid", "userdev_expires"):
                    value = getattr(config_cli, option, None)
                    if value is not None:
                        self.config["parameters"][option] = value

            if config_cli.command == "firmware":
                if config_cli.firmware_command is not None:
                    self.config["firmware_command"] = config_cli.firmware_command
                # add
                if config_cli.firmware_command == "add":
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                    if config_cli.firmware_file is not None:
                        self.config["parameters"]["firmware_file"] = config_cli.firmware_file
                    if config_cli.firmware_release_notes is not None:
                        self.config["parameters"]["firmware_release_notes"] = config_cli.firmware_release_notes
                    if config_cli.firmware_release_channel is not None:
                        self.config["parameters"]["firmware_release_channel"] = config_cli.firmware_release_channel
                    if getattr(config_cli, "target_id", None) is not None:
                        self.config["parameters"]["target_id"] = config_cli.target_id
                    if getattr(config_cli, "target_name", None) is not None:
                        self.config["parameters"]["target_name"] = config_cli.target_name
                # change target
                if config_cli.firmware_command == "change-target":
                    if config_cli.firmware_id is not None:
                        self.config["parameters"]["firmware_id"] = config_cli.firmware_id
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                    if getattr(config_cli, "target_id", None) is not None:
                        self.config["parameters"]["target_id"] = config_cli.target_id
                    if getattr(config_cli, "target_name", None) is not None:
                        self.config["parameters"]["target_name"] = config_cli.target_name
                # enable
                if config_cli.firmware_command == "enable":
                    if config_cli.firmware_id is not None:
                        self.config["parameters"]["firmware_id"] = config_cli.firmware_id
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                # disable
                if config_cli.firmware_command == "disable":
                    if config_cli.firmware_id is not None:
                        self.config["parameters"]["firmware_id"] = config_cli.firmware_id
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                # get
                if config_cli.firmware_command == "get":
                    if config_cli.firmware_id is not None:
                        self.config["parameters"]["firmware_id"] = config_cli.firmware_id
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                # replace
                if config_cli.firmware_command == "replace":
                    if config_cli.firmware_id is not None:
                        self.config["parameters"]["firmware_id"] = config_cli.firmware_id
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                    if config_cli.firmware_file is not None:
                        self.config["parameters"]["firmware_file"] = config_cli.firmware_file
                # delete
                if config_cli.firmware_command == "delete":
                    if config_cli.firmware_id is not None:
                        self.config["parameters"]["firmware_id"] = config_cli.firmware_id
                    if config_cli.firmware_pid is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    if config_cli.firmware_version is not None:
                        self.config["parameters"]["firmware_version"] = config_cli.firmware_version
                # list
                if config_cli.firmware_command == "list":
                    if config_cli.firmware_record is not None:
                        self.config["parameters"]["firmware_record"] = True
                    else:
                        self.config["parameters"]["firmware_record"] = False
                    if getattr(config_cli, "firmware_status", None) is not None:
                        self.config["parameters"]["firmware_status"] = config_cli.firmware_status
                    else:
                        self.config["parameters"]["firmware_status"] = None
                    if getattr(config_cli, "firmware_pid", None) is not None:
                        self.config["parameters"]["firmware_pid"] = config_cli.firmware_pid
                    else:
                        self.config["parameters"]["firmware_pid"] = None

        return self.config

def parse_args() -> argparse.Namespace:
    """Parse command-line arguments, including nested options for mqtt and MS Protocol."""
    parser = argparse.ArgumentParser(formatter_class=argparse.RawTextHelpFormatter,
                                     description='Secure OTA server with JWT and audit logging',
                                     epilog="""
Configuration priority: (lowest) defaults -> config file -> environment variables -> CLI options (highest)

Examples:

options:
  -h, --help     show this help message and exit

Environment variables:
  OTA_JWT_ALGORITHM       JWT algorithm to use (default 'HS256')
  OTA_JWT_EXPIRY_SECONDS  JWT expiry time in seconds (default 300)
  OTA_JWT_MAX_EXPIRY_SECONDS JWT max expiry time in seconds (default 3600)
  OTA_JWT_SECRET          JWT secret key, can be overridden by --jwt-secret CLI option
  OTA_JWT_ISSUER          JWT issuer claim value, can be overridden by --jwt-issuer CLI option
  OTA_JWT_AUDIENCE        JWT audience claim value, can be overridden by --jwt-audience CLI option
  OTA_JWT_USER_AUDIENCE   JWT audience claim value for REST API user tokens, can be overridden by --jwt-user-audience CLI option
  OTA_JWT_USER_EXPIRY_SECONDS REST API user JWT expiry time in seconds (default 1800), can be overridden by --jwt-user-expiry CLI option
  OTA_ADMIN_ACTIVITY_LOG  Path to the admin activity log file in AppPaths.logs (default 'admin_activity.log')
  OTA_OTA_DOWNLOAD_LOG    Path to the OTA download request log file in AppPaths.logs (default 'ota_download.log')
  OTA_OTA_AUDIT_LOG       Alias for OTA_OTA_DOWNLOAD_LOG
  OTA_LOG_ROTATION_STRATEGY Rotation strategy for rotating logs: size, time, hybrid (default 'hybrid')
  OTA_LOG_ROTATION_MAX_BYTES Size threshold in bytes for size/hybrid rotation (default 10485760)
  OTA_LOG_ROTATION_BACKUP_COUNT Number of rotated files to keep (default 14)
  OTA_LOG_ROTATION_WHEN   Time-based rotation schedule (default 'midnight')
  OTA_LOG_ROTATION_INTERVAL Interval for time-based rotation (default 1)
  OTA_DB                  Path to the OTA database file (default 'ota_db.toml'), can be overridden by --ota-db CLI option
  OTA_DB_CACHE_TTL        Cache time-to-live for the OTA database in seconds (default 300), can be overridden by --ota-db-cache-ttl CLI option
  OTA_MY_HOST             Database host (default 'localhost'), can be overridden by --myhost CLI option
  OTA_MY_PORT             Database port (default 3306), can be overridden by --myport CLI option
  OTA_MY_DATABASE         Database name (default 'ota_db'), can be overridden by --mydatabase CLI option
  OTA_MY_USER             Database user (default 'ota_user'), can be overridden by --myuser CLI option
  OTA_MY_PASSWORD         Database password, can be overridden by --mypassword CLI option
  OTA_MY_POOL_SIZE        Database connection pool size (default 10), can be overridden by --mypool-size CLI option
  OTA_MY_ECHO             Enable database echo (default False), can be overridden by --myecho CLI option
  OTA_MY_SSL_MODE         MySQL SSL mode: disabled, prefer, required, verify_ca, verify_full (default 'disabled'), can be overridden by --myssl-mode CLI option
  OTA_MY_SSL_CA           Path to CA certificate for MySQL SSL, can be overridden by --myssl-ca CLI option
  OTA_MY_SSL_CERT         Path to client certificate for MySQL SSL, can be overridden by --myssl-cert CLI option
  OTA_MY_SSL_KEY          Path to client private key for MySQL SSL, can be overridden by --myssl-key CLI option
  OTA_PG_HOST             PostgreSQL host (default 'localhost'), can be overridden by --pghost CLI option
  OTA_PG_PORT             PostgreSQL port (default 5432), can be overridden by --pgport CLI option
  OTA_PG_DATABASE         PostgreSQL database name (default 'ota_db'), can be overridden by --pgdatabase CLI option
  OTA_PG_USER             PostgreSQL user (default 'ota_user'), can be overridden by --pguser CLI option
  OTA_PG_PASSWORD         PostgreSQL password, can be overridden by --pgpassword CLI option
  OTA_PG_POOL_SIZE        PostgreSQL connection pool size (default 10), can be overridden by --pgpool-size CLI option
  OTA_PG_ECHO             Enable PostgreSQL echo (default False), can be overridden by --pgecho CLI option
  OTA_PG_SSL_MODE         PostgreSQL SSL mode: disabled, prefer, required, verify_ca, verify_full (default 'disabled'), can be overridden by --pgssl-mode CLI option
  OTA_PG_SSL_CA           Path to CA certificate for PostgreSQL SSL, can be overridden by --pgssl-ca CLI option
  OTA_PG_SSL_CERT         Path to client certificate for PostgreSQL SSL, can be overridden by --pgssl-cert CLI option
  OTA_PG_SSL_KEY          Path to client private key for PostgreSQL SSL, can be overridden by --pgssl-key CLI option
  OTA_APP_DIRECTORY       Path to the application directory (default 'C:\\ProgramData\\ota_http_server'), can be overridden by --app-directory CLI option

Examples:

Use default configuration values in the program, default config file is 'config.toml' in the current directory and environment variables:
  ota_http_server

Use a different port than the default 8071:
  ota_http_server --port 18070

Use a custom configuration file instead of the default 'config.toml':
  ota_http_server --config myota/config.toml

For use behind a reverse proxy with SSL termination, you can disable certificates in the OTA server and let the reverse proxy handle SSL:
  ota_http_server --no-certs

"""
)

    # -------------------
    # General options
    # -------------------
    general_group = parser.add_argument_group("General Options")
    general_group.add_argument('--config', type=str, dest='config', default='config.toml', help="Name of the configuration file, default is 'config.toml'" )
    general_group.add_argument('--no-config', action='store_const', const='', dest='config', help="Do not use a configuration file (only defaults & options)")
    general_group.add_argument('-v', dest='version_option', action='store_true', default=False, help='Show version information of the module')

    # -------------------
    # Logging options
    # -------------------
    logging_group = parser.add_argument_group("Logging Options")
    logging_group.add_argument('--verbose', type=int, choices=[0, 1, 2, 3, 4, 5, 6], dest='verbose', help="Verbosity level: 0=CRITICAL, 1=ERROR, 2=WARNING, 3=QUIET, 4=INFO, 5=VERBOSE, 6=DEBUG. Default hardcoded is 3 or taken from config file/environment variable.")
    prefix_group = logging_group.add_mutually_exclusive_group()
    prefix_group.add_argument("--log-prefix", action="store_const", const=True, dest="log_prefix", help="Enable log prefixes (timestamp, module, level)")
    prefix_group.add_argument("--no-log-prefix", action="store_const", const=False, dest="log_prefix", help="Disable log prefixes (print only the message)")
    color_group = logging_group.add_mutually_exclusive_group()
    color_group.add_argument("--use-color", action="store_const", const=True, dest="use_color", help="Enable colored log output")
    color_group.add_argument("--no-use-color", action="store_const", const=False, dest="use_color", help="Disable colored log output")
    string_handler_group = logging_group.add_mutually_exclusive_group()
    string_handler_group.add_argument("--use-string-handler", action="store_const", const=True, dest="use_string_handler", help="Enable string handler to store logs in an internal buffer")
    string_handler_group.add_argument("--no-use-string-handler", action="store_const", const=False, dest="use_string_handler", help="Disable string handler to store logs in an internal buffer")
    logging_group.add_argument("--admin-activity-log", dest="admin_activity_log", help="Admin activity log file name in AppPaths.logs (default 'admin_activity.log')")
    logging_group.add_argument("--ota-download-log", dest="ota_download_log", help="OTA download request log file name in AppPaths.logs (default 'ota_download.log')")
    logging_group.add_argument("--ota-audit-log", dest="ota_audit_log", help="Alias for --ota-download-log")
    logging_group.add_argument("--log-rotation-strategy", dest="log_rotation_strategy", choices=["size", "time", "hybrid"], help="Rotation strategy for rotating logs: size, time, hybrid")
    logging_group.add_argument("--log-rotation-max-bytes", dest="log_rotation_max_bytes", type=int, help="Maximum size in bytes before rotating for size/hybrid strategies")
    logging_group.add_argument("--log-rotation-backup-count", dest="log_rotation_backup_count", type=int, help="Number of rotated files to keep")
    logging_group.add_argument("--log-rotation-when", dest="log_rotation_when", help="Timed rotation schedule, e.g. midnight, D, H")
    logging_group.add_argument("--log-rotation-interval", dest="log_rotation_interval", type=int, help="Timed rotation interval")
    exception_group = logging_group.add_mutually_exclusive_group()
    exception_group.add_argument("--exc-full-stack", action="store_const", const=True, dest='exc_full_stack', help="Enable full stack logging for exceptions (useful for development and debugging)")
    exception_group.add_argument("--no-exc-full-stack", action="store_const", const=False, dest='exc_full_stack', help="Disable full stack logging for exceptions (useful for production)")

    # database options
    db_group = parser.add_argument_group("Database")
    db_group.add_argument("--dbtype", dest="dbtype", type=str, choices=["mysql", "sqlite", "postgresql"], required=False, help="Database type (mysql, sqlite, or postgresql), overrides OTA_DB_TYPE environment variable")
    # MySQL options
    db_group.add_argument("--myhost", dest="myhost", type=str, help="Database host (default 'localhost'), overrides OTA_MY_HOST environment variable")
    db_group.add_argument("--myport", dest="myport", type=int, help="Database port (default 3306), overrides OTA_MY_PORT environment variable")
    db_group.add_argument("--mydatabase", dest="mydatabase", type=str, help="Database name (default 'ota_db'), overrides OTA_MY_DATABASE environment variable")
    db_group.add_argument("--myuser", dest="myuser", type=str, help="Database user (default 'ota_user'), overrides OTA_MY_USER environment variable")
    db_group.add_argument("--mypassword", dest="mypassword", type=str, help="Database password, overrides OTA_MY_PASSWORD environment variable")
    db_group.add_argument("--mypool-size", dest="mypool_size", type=int, help="Database connection pool size (default 10), overrides OTA_MY_POOL_SIZE environment variable")
    myecho_group = db_group.add_mutually_exclusive_group()
    myecho_group.add_argument("--myecho", dest="myecho", action="store_const", const=True, help="Enable database echo (default False), overrides OTA_MY_ECHO environment variable")
    myecho_group.add_argument("--no-myecho", dest="myecho", action="store_const", const=False, help="Disable database echo (default False), overrides OTA_MY_ECHO environment variable")
    db_group.add_argument("--myssl-mode", dest="myssl_mode", type=str, choices=["disabled", "disable", "prefer", "preferred", "required", "require", "verify_ca", "verify-ca", "verify_full", "verify-full"], help="MySQL SSL mode (default 'disabled'), overrides OTA_MY_SSL_MODE environment variable")
    db_group.add_argument("--myssl-ca", dest="myssl_ca", type=str, help="Path to CA certificate for MySQL SSL, overrides OTA_MY_SSL_CA environment variable")
    db_group.add_argument("--myssl-cert", dest="myssl_cert", type=str, help="Path to client certificate for MySQL SSL, overrides OTA_MY_SSL_CERT environment variable")
    db_group.add_argument("--myssl-key", dest="myssl_key", type=str, help="Path to client private key for MySQL SSL, overrides OTA_MY_SSL_KEY environment variable")
    # SQLite options
    db_group.add_argument("--dbfile", dest="dbfile", type=str, help="Path to the SQLite database file (default 'ota_db.sqlite'), overrides OTA_DB_FILE environment variable")
    # PostgreSQL options
    db_group.add_argument("--pghost", dest="pghost", type=str, help="PostgreSQL host (default 'localhost'), overrides OTA_PG_HOST environment variable")
    db_group.add_argument("--pgport", dest="pgport", type=int, help="PostgreSQL port (default 5432), overrides OTA_PG_PORT environment variable")
    db_group.add_argument("--pgdatabase", dest="pgdatabase", type=str, help="PostgreSQL database name (default 'ota_db'), overrides OTA_PG_DATABASE environment variable")
    db_group.add_argument("--pguser", dest="pguser", type=str, help="PostgreSQL user (default 'ota_user'), overrides OTA_PG_USER environment variable")
    db_group.add_argument("--pgpassword", dest="pgpassword", type=str, help="PostgreSQL password, overrides OTA_PG_PASSWORD environment variable")
    db_group.add_argument("--pgpool-size", dest="pgpool_size", type=int, help="PostgreSQL connection pool size (default 10), overrides OTA_PG_POOL_SIZE environment variable")
    pgecho_group = db_group.add_mutually_exclusive_group()
    pgecho_group.add_argument("--pgecho", dest="pgecho", action="store_const", const=True, help="Enable PostgreSQL echo (default False), overrides OTA_PG_ECHO environment variable")
    pgecho_group.add_argument("--no-pgecho", dest="pgecho", action="store_const", const=False, help="Disable PostgreSQL echo (default False), overrides OTA_PG_ECHO environment variable")
    db_group.add_argument("--pgssl-mode", dest="pgssl_mode", type=str, choices=["disabled", "disable", "prefer", "preferred", "required", "require", "verify_ca", "verify-ca", "verify_full", "verify-full"], help="PostgreSQL SSL mode (default 'disabled'), overrides OTA_PG_SSL_MODE environment variable")
    db_group.add_argument("--pgssl-ca", dest="pgssl_ca", type=str, help="Path to CA certificate for PostgreSQL SSL, overrides OTA_PG_SSL_CA environment variable")
    db_group.add_argument("--pgssl-cert", dest="pgssl_cert", type=str, help="Path to client certificate for PostgreSQL SSL, overrides OTA_PG_SSL_CERT environment variable")
    db_group.add_argument("--pgssl-key", dest="pgssl_key", type=str, help="Path to client private key for PostgreSQL SSL, overrides OTA_PG_SSL_KEY environment variable")

    # trace SQL
    trace_sql_group = parser.add_mutually_exclusive_group()
    trace_sql_group.add_argument("--trace-sql", dest="trace_sql", action="store_const", const=True, help="Activates SQL tracing")
    trace_sql_group.add_argument("--no-trace-sql", dest="trace_sql", action="store_const", const=False, help="De-activates SQL tracing")

    app_dir_group = parser.add_argument_group("Application Directory")
    app_dir_group.add_argument("--app-directory", dest="app_directory", type=str, help="Path to the application directory (default 'C:\\ProgramData\\ota_http_server'), overrides OTA_APP_DIRECTORY environment variable.\nHere the configuration file, audit log and database files are stored.\nIf the directory does not exist, it will be created automatically.")

    # application options & parameters
    subparsers = parser.add_subparsers(dest="command", required=False, help="Sub-command to run. If not specified, no action will be taken.")

    run_parser = subparsers.add_parser("runserver", help="Start OTA HTTP server")

    certs_group = run_parser.add_argument_group("Certificates")
    certs_ex_group = certs_group.add_mutually_exclusive_group()
    certs_ex_group.add_argument("--no-certs", dest="no_certs", action="store_const", const=True, help="Disable SSL certificates (use plain HTTP)")
    certs_ex_group.add_argument("--certs", dest="no_certs", action="store_const", const=False, help="Enable SSL certificates (use plain HTTP)")
    certs_group.add_argument("--cert", dest="cert", help="Path to certificate file")
    certs_group.add_argument("--key", dest="key", help="Path to private key file")

    jwt_group = run_parser.add_argument_group("JWT")
    jwt_group.add_argument("--jwt-alg", dest="jwt_alg", type=str, help="JWT algorithm to use (default 'HS256'), overrides OTA_JWT_ALGORITHM environment variable")
    jwt_group.add_argument("--jwt-expiry", dest="jwt_expiry", type=int, help="JWT expiry time in seconds (default 300), overrides OTA_JWT_EXPIRY_SECONDS environment variable")
    jwt_group.add_argument("--jwt-max-expiry", dest="jwt_max_expiry", type=int, help="JWT max expiry time in seconds (default 3600), overrides OTA_JWT_MAX_EXPIRY_SECONDS environment variable")
    jwt_group.add_argument("--jwt-secret", dest="jwt_secret", type=str, help="JWT secret key, overrides OTA_JWT_SECRET environment variable")
    jwt_group.add_argument("--jwt-issuer", dest="jwt_issuer", type=str, help="JWT issuer claim value, overrides OTA_JWT_ISSUER environment variable")
    jwt_group.add_argument("--jwt-audience", dest="jwt_audience", type=str, help="JWT audience claim value, overrides OTA_JWT_AUDIENCE environment variable")
    jwt_group.add_argument("--jwt-user-audience", dest="jwt_user_audience", type=str, help="JWT audience claim value for REST API user tokens, overrides OTA_JWT_USER_AUDIENCE environment variable")
    jwt_group.add_argument("--jwt-user-expiry", dest="jwt_user_expiry", type=int, help="REST API user JWT expiry time in seconds (default 1800), overrides OTA_JWT_USER_EXPIRY_SECONDS environment variable")

    server_group = run_parser.add_argument_group("Server", description="""Server configuration options
  Firmware URL has format host:port/url_firmware/project/version.
  The version is resolved through firmware metadata in the database.
  'url_firmware' is usually 'firmware' and corresponds to 'firmware-dir' in the file system under 'www-dir'.
  'www-dir' is the root directory of the http server.""")
    server_group.add_argument("--host", dest="host", help="Listening host")
    server_group.add_argument("--port", dest="port", type=int, help="Listening port")
    server_group.add_argument("--www-dir", dest="www_dir", help="Root directory for files (default 'www')")
    server_group.add_argument("--firmware-dir", dest="firmware_dir", help="Subdirectory for firmware files (default 'firmware')")
    server_group.add_argument("--url-firmware", dest="url_firmware", help="The URL path segment for firmware (default 'firmware', corresponds with `firmware-dir`)")

    # db
    db_parser = subparsers.add_parser(name="db", help="Database operations")
    db_subparsers = db_parser.add_subparsers(dest="db_command", required=True)
    # db init-db
    init_db_parser = db_subparsers.add_parser(name="init-db", help="Initialize the database")
    init_db_migrate_group = init_db_parser.add_mutually_exclusive_group()
    init_db_migrate_group.add_argument("--migrate", dest="init_db_migrate", action="store_const", const=True, help="Create database without executing migrations")
    init_db_migrate_group.add_argument("--no-migrate", dest="init_db_migrate", action="store_const", const=False, help="Create database without executing migrations")
    # db migrate
    migration_parser = db_subparsers.add_parser(name="migrate", help="Execute all available and not yet executed migrations up")
    migration_parser.add_argument("--dry-run",dest="migrate_dry_run", action="store_const", const=True, help="Shows what would do without doing it really")
    # db rollback#
    rollback_parser = db_subparsers.add_parser(name="rollback", help="Execute rollback of the last migration")

    # user
    user_parser = subparsers.add_parser(name="user", help="Users manipulation operations")
    user_subparsers = user_parser.add_subparsers(dest="user_command", required=True)
    # user add
    add_user_parser = user_subparsers.add_parser(name="add", help="Add new user")
    add_user_parser.add_argument("--name", dest="username", type=str, required=True, help="Username of the new created user")
    add_user_parser.add_argument("--password", dest="user_password", type=str, required=True, help="Password of the new created user")
    add_user_parser.add_argument("--email", dest="user_email", type=str, required=True, help="Email of the new created user")
    add_user_parser.add_argument("--role", dest="user_role", type=str, required=True, choices=USER_ROLES, help="Password of the new created user")
    add_user_parser.add_argument("--full-name", dest="user_full_name", help="Optional full name")
    add_user_parser.add_argument("--country", dest="user_country", help="Optional ISO 3166-1 alpha-2 or alpha-3 country code")
    # user enable
    enable_user_parser = user_subparsers.add_parser(name="enable", help="Enable user")
    enable_user_parser.add_argument("--user-id", dest="user_id", type=int, required=False, help="ID of the user to be enabled")
    enable_user_parser.add_argument("--username", dest="username", type=str, required=False, help="Username of the user to be enabled. Give --user-id or --username. --user-id takes precedence.")
    # user disable
    disable_user_parser = user_subparsers.add_parser(name="disable", help="Disable user")
    disable_user_parser.add_argument("--user-id", dest="user_id", type=int, required=False, help="ID of the user to be disabled")
    disable_user_parser.add_argument("--username", dest="username", type=str, required=False, help="Username of the user to be disabled. Give --user-id or --username. --user-id takes precedence.")
    # user delete
    delete_user_parser = user_subparsers.add_parser(name="delete", help="Permanently delete user")
    delete_user_group = delete_user_parser.add_mutually_exclusive_group(required=True)
    delete_user_group.add_argument("--user-id", dest="user_id", type=int, help="ID of the user to be deleted")
    delete_user_group.add_argument("--username", dest="username", type=str, help="Username of the user to be deleted")
    # user get
    get_user_parser = user_subparsers.add_parser(name="get", help="Get user information")
    get_user_parser.add_argument("--user-id", dest="user_id", type=int, required=False, help="ID of the user to be retrieved")
    get_user_parser.add_argument("--username", dest="username", type=str, required=False, help="Username of the user to be retrieved. Give --user-id or --username. --user-id takes precedence.")
    # user password-change
    password_change_user_parser = user_subparsers.add_parser(name="password-change", help="Change (reset) a user's password. The new password is prompted for securely and is never accepted as a command-line argument.")
    password_change_user_parser.add_argument("--user-id", dest="user_id", type=int, required=False, help="ID of the user whose password is changed")
    password_change_user_parser.add_argument("--username", dest="username", type=str, required=False, help="Username of the user whose password is changed. Give --user-id or --username. --user-id takes precedence.")
    # list
    list_user_parser = user_subparsers.add_parser(name="list", help="List all users")
    list_user_parser.add_argument("--record", dest="user_record", action="store_const", const=True, help="List full records of users, including all fields. If not specified, only a summary of users will be listed.")
    list_user_parser.add_argument("--full-name", dest="user_full_name", help="Filter by full name substring")
    list_user_parser.add_argument("--country", dest="user_country", help="Filter by ISO 3166-1 country code")
    user_status_group = list_user_parser.add_mutually_exclusive_group()
    user_status_group.add_argument("--enabled", dest="user_status", action="store_const", const="enabled", help="List enabled users only")
    user_status_group.add_argument("--disabled", dest="user_status", action="store_const", const="disabled", help="List disabled users only")

    # project
    project_parser = subparsers.add_parser(name="project", help="Projects manipulation operations")
    project_subparsers = project_parser.add_subparsers(dest="project_command", required=True)
    # project add
    add_project_parser = project_subparsers.add_parser(name="add", help="Add new project")
    add_project_parser.add_argument("--name", dest="project_name", type=str, required=True, help="Name of the new created project")
    add_project_parser.add_argument("--display_name", dest="project_display_name", type=str, required=False, help="Display name of the new created project")
    add_project_parser.add_argument("--description", dest="project_description", type=str, required=False, help="Description of the new created project")
    add_project_parser.add_argument("--created-by", dest="project_created_by", type=int, required=True, help="ID of the user who created the project")
    # project enable
    enable_project_parser = project_subparsers.add_parser(name="enable", help="Enable project")
    enable_project_parser.add_argument("--id", dest="project_id", type=int, required=False, help="ID of the project to be enabled")
    enable_project_parser.add_argument("--name", dest="project_name", type=str, required=False, help="Name of the project to be enabled. Give --id or --name. --id takes precedence.")
    # project disable
    disable_project_parser = project_subparsers.add_parser(name="disable", help="Disable project")
    disable_project_parser.add_argument("--id", dest="project_id", type=int, required=False, help="ID of the project to be disabled")
    disable_project_parser.add_argument("--name", dest="project_name", type=str, required=False, help="Name of the project to be disabled. Give --id or --name. --id takes precedence.")
    # project delete
    delete_project_parser = project_subparsers.add_parser(name="delete", help="Permanently delete project")
    delete_project_group = delete_project_parser.add_mutually_exclusive_group(required=True)
    delete_project_group.add_argument("--id", dest="project_id", type=int, help="ID of the project to be deleted")
    delete_project_group.add_argument("--name", dest="project_name", type=str, help="Name of the project to be deleted")
    # project get
    get_project_parser = project_subparsers.add_parser(name="get", help="Get project information")
    get_project_parser.add_argument("--id", dest="project_id", type=int, required=False, help="ID of the project to be retrieved")
    get_project_parser.add_argument("--name", dest="project_name", type=str, required=False, help="Name of the project to be retrieved. Give --id or --name. --id takes precedence.")
    # project list
    list_project_parser = project_subparsers.add_parser(name="list", help="List all projects")
    list_project_parser.add_argument("--record", dest="project_record", action="store_const", const=True, help="List full records of projects, including all fields. If not specified, only a summary of projects will be listed.")

    # target
    target_parser = subparsers.add_parser(name="target", help="Targets manipulation operations")
    target_subparsers = target_parser.add_subparsers(dest="target_command", required=True)
    add_target_parser = target_subparsers.add_parser(name="add", help="Add new target")
    add_target_parser.add_argument("--name", dest="target_name", type=str, required=True, help="Name of the new created target")
    get_target_parser = target_subparsers.add_parser(name="get", help="Get target information")
    get_target_parser.add_argument("--id", dest="target_id", type=int, required=False, help="ID of the target to be retrieved")
    get_target_parser.add_argument("--name", dest="target_name", type=str, required=False, help="Name of the target to be retrieved. Give --id or --name. --id takes precedence.")
    target_subparsers.add_parser(name="list", help="List all targets")

    # device
    device_parser = subparsers.add_parser(name="device", help="Devices manipulation operations")
    device_subparsers = device_parser.add_subparsers(dest="device_command", required=True)
    # device add
    add_device_parser = device_subparsers.add_parser(name="add", help="Add new device")
    add_device_parser.add_argument("--uuid", dest="device_uuid", type=str, required=True, help="Device UUIDv4")
    add_device_parser.add_argument("--pid", dest="device_pid", type=int, required=True, help="ID of the project the device is related to")
    add_device_parser.add_argument("--model", dest="device_model", type=str, required=False, help="Optional model of the device, user added string")
    add_device_parser.add_argument("--sn", dest="device_serial_number", type=str, required=False, help="Optional serial number of the device")
    add_device_parser.add_argument("--version", dest="device_current_version", type=str, required=False, help="Optional version of the device's firmware")
    add_device_parser.add_argument("--target-id", dest="target_id", type=int, required=False, help="ID of the target the device is related to")
    add_device_parser.add_argument("--target-name", dest="target_name", type=str, required=False, help="Name of the target the device is related to. --target-id takes precedence.")
    credential_parser = device_subparsers.add_parser(name="issue-credential", help="Issue a new device check-in credential")
    credential_group = credential_parser.add_mutually_exclusive_group(required=True)
    credential_group.add_argument("--id", dest="device_id", type=int, help="Device ID")
    credential_group.add_argument("--uuid", dest="device_uuid", type=str, help="Device UUID")
    change_target_device_parser = device_subparsers.add_parser(name="change-target", help="Change device target")
    change_target_device_parser.add_argument("--id", dest="device_id", type=int, required=False, help="ID of the device whose target will be changed")
    change_target_device_parser.add_argument("--uuid", dest="device_uuid", type=str, required=False, help="UUIDv4 of the device whose target will be changed")
    change_target_device_parser.add_argument("--target-id", dest="target_id", type=int, required=False, help="ID of the target to assign")
    change_target_device_parser.add_argument("--target-name", dest="target_name", type=str, required=False, help="Name of the target to assign. --target-id takes precedence.")
    set_channel_device_parser = device_subparsers.add_parser(name="set-channel", help="Set device firmware channel")
    set_channel_device_group = set_channel_device_parser.add_mutually_exclusive_group(required=True)
    set_channel_device_group.add_argument("--id", dest="device_id", type=int, help="Device ID")
    set_channel_device_group.add_argument("--uuid", dest="device_uuid", type=str, help="Device UUID")
    set_channel_device_parser.add_argument("--channel", dest="device_channel", choices=FIRMWARE_CHANNELS, required=True, help="Firmware channel to assign")
    # device enable
    enable_device_parser = device_subparsers.add_parser(name="enable", help="Enable device")
    enable_device_parser.add_argument("--id", dest="device_id", type=int, required=False, help="ID of the device to be enabled")
    enable_device_parser.add_argument("--uuid", dest="device_uuid", type=str, required=False, help="UUIDv4 of the device to be enabled")
    # device disable
    disable_device_parser = device_subparsers.add_parser(name="disable", help="Disable device")
    disable_device_parser.add_argument("--id", dest="device_id", type=int, required=False, help="ID of the device to be disabled")
    disable_device_parser.add_argument("--uuid", dest="device_uuid", type=str, required=False, help="UUIDv4 of the device to be disabled")
    # device delete
    delete_device_parser = device_subparsers.add_parser(name="delete", help="Permanently delete device")
    delete_device_group = delete_device_parser.add_mutually_exclusive_group(required=True)
    delete_device_group.add_argument("--id", dest="device_id", type=int, help="ID of the device to be deleted")
    delete_device_group.add_argument("--uuid", dest="device_uuid", type=str, help="UUIDv4 of the device to be deleted")
    # device get
    get_device_parser = device_subparsers.add_parser(name="get", help="Retrieve device information")
    get_device_parser.add_argument("--id", dest="device_id", type=int, required=False, help="ID of the device to be retrieved")
    get_device_parser.add_argument("--uuid", dest="device_uuid", type=str, required=False, help="UUIDv4 of the device to be retrieved")
    # device list
    list_device_parser = device_subparsers.add_parser(name="list", help="List devices")
    list_device_parser.add_argument("--record", dest="device_record", action="store_const", const=True, help="List full records of devices, including all fields. If not specified, only a summary of devices will be listed.")
    device_status_group = list_device_parser.add_mutually_exclusive_group()
    device_status_group.add_argument("--enabled", dest="device_status", action="store_const", const="enabled", help="List enabled devices only")
    device_status_group.add_argument("--disabled", dest="device_status", action="store_const", const="disabled", help="List disabled devices only")
    list_device_parser.add_argument("--pid", dest="device_pid", type=int, required=False, help="List devices for project ID only")
    rollout_parser = device_subparsers.add_parser(name="rollout-status", help="Show firmware rollout status for a project")
    rollout_group = rollout_parser.add_mutually_exclusive_group(required=True)
    rollout_group.add_argument("--pid", dest="device_pid", type=int, help="Project ID")
    rollout_group.add_argument("--name", dest="project_name", type=str, help="Project name")

    # user-device assignments
    userdev_parser = subparsers.add_parser(name="userdev", help="User-device permission operations")
    userdev_subparsers = userdev_parser.add_subparsers(dest="userdev_command", required=True)
    for command, help_text in (
        ("add", "Add a user-device permission"),
        ("get", "Get a user-device permission"),
        ("isexp", "Check whether a user-device permission is expired"),
        ("setexp", "Set or remove a user-device permission expiry"),
        ("delete", "Delete a user-device permission"),
    ):
        command_parser = userdev_subparsers.add_parser(command, help=help_text)
        user_group = command_parser.add_mutually_exclusive_group(required=True)
        user_group.add_argument("--userid", dest="userdev_user_id", type=int, help="User ID")
        user_group.add_argument("--username", dest="userdev_username", type=str, help="Username")
        device_group = command_parser.add_mutually_exclusive_group(required=True)
        device_group.add_argument("--devid", dest="userdev_device_id", type=int, help="Device ID")
        device_group.add_argument("--devuuid", dest="userdev_device_uuid", type=str, help="Device UUID")
        if command in ("add", "setexp"):
            command_parser.add_argument(
                "--expires",
                dest="userdev_expires",
                type=str,
                help="ISO 8601 timestamp, e.g. 2026-09-18T12:30:00+00:00",
            )

    # firmware
    firmware_parser = subparsers.add_parser(name="firmware", help="Firmware manipulation operations", )
    firmware_subparsers = firmware_parser.add_subparsers(dest="firmware_command", required=True)
    # firmware add
    add_firmware_parser = firmware_subparsers.add_parser(name="add", help="Add new firmware")
    add_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=True, help="ID of the project the firmware is related to")
    add_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=True, help="Version of the firmware")
    add_firmware_parser.add_argument("--file", dest="firmware_file", type=str, required=True, help="Firmware filename without path elements")
    add_firmware_parser.add_argument("--notes", dest="firmware_release_notes", type=str, required=False, help="Release notes for the firmware")
    add_firmware_parser.add_argument("--channel", dest="firmware_release_channel", type=str, choices=FIRMWARE_CHANNELS, default="stable", required=False, help="Release channel for the firmware (e.g., stable, dev, beta)")
    add_firmware_parser.add_argument("--target-id", dest="target_id", type=int, required=False, help="ID of the target the firmware is related to")
    add_firmware_parser.add_argument("--target-name", dest="target_name", type=str, required=False, help="Name of the target the firmware is related to. --target-id takes precedence.")
    change_target_firmware_parser = firmware_subparsers.add_parser("change-target", help="Change firmware target")
    # firmware change-target
    change_target_firmware_parser.add_argument("--id", dest="firmware_id", type=int, required=False, help="ID of the firmware whose target will be changed")
    change_target_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="ID of the project the firmware is related to")
    change_target_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=False, help="Version of the firmware whose target will be changed")
    change_target_firmware_parser.add_argument("--target-id", dest="target_id", type=int, required=False, help="ID of the target to assign")
    change_target_firmware_parser.add_argument("--target-name", dest="target_name", type=str, required=False, help="Name of the target to assign. --target-id takes precedence.")
    # firmware enable
    enable_firmware_parser = firmware_subparsers.add_parser("enable", help="Enable firmware to be downloaded for OTA")
    enable_firmware_parser.add_argument("--id", dest="firmware_id", type=int, required=False, help="ID of the firmware to be enabled")
    enable_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="ID of the project the firmware is related to")
    enable_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=False, help="Version of the firmware")
    # firmware disable
    disable_firmware_parser = firmware_subparsers.add_parser("disable", help="Disable firmware to be downloaded for OTA")
    disable_firmware_parser.add_argument("--id", dest="firmware_id", type=int, required=False, help="ID of the firmware to be disabled")
    disable_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="ID of the project the firmware is related to")
    disable_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=False, help="Version of the firmware")
    # firmware get
    get_firmware_parser = firmware_subparsers.add_parser("get", help="Retrieve data for firmware")
    get_firmware_parser.add_argument("--id", dest="firmware_id", type=int, required=False, help="ID of the firmware to be retrieved")
    get_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="ID of the project the firmware is related to")
    get_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=False, help="Version of the firmware")
    # firmware replace
    replace_firmware_parser = firmware_subparsers.add_parser("replace", help="Replace an uploaded firmware file for a project version")
    replace_firmware_parser.add_argument("--id", dest="firmware_id", type=int, required=False, help="ID of the firmware record to replace. --id takes precedence over --pid/--version.")
    replace_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="ID of the project the firmware is related to")
    replace_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=False, help="Version of the firmware to replace")
    replace_firmware_parser.add_argument("--file", dest="firmware_file", type=str, required=True, help="Path to the new firmware file")
    # firmware delete
    delete_firmware_parser = firmware_subparsers.add_parser("delete", help="Delete uploaded firmware file and corresponding database record")
    delete_firmware_parser.add_argument("--id", dest="firmware_id", type=int, required=False, help="ID of the firmware record to delete. --id takes precedence over --pid/--version.")
    delete_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="ID of the project the firmware is related to")
    delete_firmware_parser.add_argument("--version", dest="firmware_version", type=str, required=False, help="Version of the firmware to delete")
    # firmware list
    list_firmware_parser = firmware_subparsers.add_parser("list", help="List available firmware")
    list_firmware_parser.add_argument("--record", dest="firmware_record", action="store_const", const=True, help="List full records of firmware, including all fields. If not specified, only a summary of firmware will be listed.")
    firmware_status_group = list_firmware_parser.add_mutually_exclusive_group()
    firmware_status_group.add_argument("--enabled", dest="firmware_status", action="store_const", const="enabled", help="List enabled firmware only")
    firmware_status_group.add_argument("--disabled", dest="firmware_status", action="store_const", const="disabled", help="List disabled firmware only")
    list_firmware_parser.add_argument("--pid", dest="firmware_pid", type=int, required=False, help="List firmware for project ID only")

    return parser.parse_args()

def get_app_configuration() -> Config:
    """Get the application configuration.

    This function initializes the Config class, loads the configuration file,
    applies environment variable overrides, and returns the final configuration.

    Returns:
        ConfigDict: The final application configuration.
    """

    # Step 1: Create config object with default configuration
    config_instance = Config()
    # Step 2: Parse command-line arguments
    args = parse_args()
    if args.version_option:
        # If version option is requested, skip loading other configurations
        config_instance.config['logging']['version_option'] = True
        return config_instance

    # Step 3: Try to load configuration from configuration file
    config_file = args.config
    try:
        config_instance.load_config_file(config_file)
    except Exception as e:
        logger.info("Error with loading configuration file. Giving up.\n%s",str(e))
        raise

    # Step 4: Load config from environment variables (if set)
    try:
        config_instance.load_config_env()
    except Exception as e:
        logger.info("Error with loading environment variables. Giving up.\n%s",str(e))
        raise

    # Step 5: Merge default config, config.json, and command-line arguments
    config_instance.merge_cli_options(args)

    return config_instance
