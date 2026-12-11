# OTA Firmware Server

A self-hosted OTA firmware management server for IoT devices such as ESP32.

Upload, organize and securely distribute firmware releases to your devices through
a REST API and HTTP/HTTPS firmware endpoints.

Built with Python and Flask, with JWT authentication, device/project management,
SQLite/MySQL/PostgreSQL support and Apache reverse-proxy/load-balancing support.

- [OTA Firmware Server](#ota-firmware-server)
  - [Why another OTA server?](#why-another-ota-server)
  - [🗺 Architecture](#-architecture)
  - [🚀 Quick Start (source installation)](#-quick-start-source-installation)
    - [Prerequisites](#prerequisites)
    - [Installing `ota_http_server` as a editable project](#installing-ota_http_server-as-a-editable-project)
    - [Producing distributable package](#producing-distributable-package)
    - [Run the server.](#run-the-server)
  - [Features](#features)
  - [Database](#database)
    - [Users](#users)
    - [Projects](#projects)
    - [Devices](#devices)
    - [Firmware](#firmware)
  - [Database Migrations](#database-migrations)
  - [Command-Line Interface](#command-line-interface)
    - [Global and server options](#global-and-server-options)
      - [MySQL](#mysql)
      - [PostgreSQL](#postgresql)
      - [Abstract SSL Configuration for Databases](#abstract-ssl-configuration-for-databases)
    - [Database operations](#database-operations)
    - [User operations](#user-operations)
    - [Project operations](#project-operations)
    - [Target operations](#target-operations)
    - [Device operations](#device-operations)
    - [User-device permission operations](#user-device-permission-operations)
    - [Firmware operations](#firmware-operations)
    - [Administrative activity logging](#administrative-activity-logging)
  - [Editable project - directory Structure](#editable-project---directory-structure)
  - [Configuration](#configuration)
    - [Default Hardcoded Values (Lowest Priority).](#default-hardcoded-values-lowest-priority)
    - [Configuration File (`config.toml`)](#configuration-file-configtoml)
    - [Environment Variables.](#environment-variables)
    - [Command-Line Options (Highest Priority)](#command-line-options-highest-priority)
    - [Configuration Hierarchy (Visual)](#configuration-hierarchy-visual)
  - [Structure of OTA URL](#structure-of-ota-url)
  - [Standalone Mode](#standalone-mode)
    - [Start with SSL (default)](#start-with-ssl-default)
    - [Start without SSL (for Apache reverse proxy)](#start-without-ssl-for-apache-reverse-proxy)
  - [Apache Reverse Proxy Mode](#apache-reverse-proxy-mode)
    - [Running multiple ota\_http\_server](#running-multiple-ota_http_server)
    - [Apache VirtualHost configuration](#apache-virtualhost-configuration)
    - [httpd-proxy-ota.conf:](#httpd-proxy-otaconf)
  - [JWT-Based Authentication for OTA Access](#jwt-based-authentication-for-ota-access)
    - [Token format and trust model](#token-format-and-trust-model)
    - [Token generation](#token-generation)
    - [JWT claims used by the current implementation](#jwt-claims-used-by-the-current-implementation)
    - [Token verification rules](#token-verification-rules)
    - [Token usage by devices](#token-usage-by-devices)
    - [Audit logging](#audit-logging)
    - [Security notes](#security-notes)
    - [Recommended additions and implementation notes](#recommended-additions-and-implementation-notes)
  - [REST API](#rest-api)
    - [REST API authentication](#rest-api-authentication)
    - [REST API authorization](#rest-api-authorization)
    - [General conventions](#general-conventions)
    - [System endpoints](#system-endpoints)
    - [REST API users](#rest-api-users)
    - [Password policy](#password-policy)
    - [REST API projects](#rest-api-projects)
    - [REST API devices](#rest-api-devices)
    - [Device check-in](#device-check-in)
    - [REST API user-device assignments](#rest-api-user-device-assignments)
    - [REST API firmware](#rest-api-firmware)
    - [REST API errors](#rest-api-errors)
  - [Favicon](#favicon)
    - [Example OTA Firmware URL](#example-ota-firmware-url)
  - [Testing](#testing)
    - [MySQL](#mysql-1)
    - [PostgreSQL](#postgresql-1)
    - [Examples (PowerShell)](#examples-powershell)
  - [Code Quality and Static Analysis](#code-quality-and-static-analysis)
    - [🧠 Type Checking with `mypy`](#-type-checking-with-mypy)
    - [🧹 Code Linting with pylint](#-code-linting-with-pylint)
    - [🧩 `mypy` vs `pylint` — Comparison Overview](#-mypy-vs-pylint--comparison-overview)
    - [✅ Summary](#-summary)


A lightweight Python/Flask-based firmware server for Over-The-Air (OTA) updates.
The project is organized as a `pyproject.toml` `poetry` driven project.
Supports **JWT-based authentication** and can run in two modes:

- **Standalone mode** — Flask runs directly (with optional SSL)
- **Reverse proxy mode** — Behind Apache (HTTP or HTTPS) with load balancing

## Why another OTA server?

There are many OTA solutions for IoT devices, but they often assume a
cloud platform, vendor-specific infrastructure, or a particular deployment
model.

`ota_http_server` is intended for developers who want to run their own
OTA infrastructure.

Typical use cases:

- ESP32/ESP8266 fleets
- Industrial IoT
- Private networks
- Factory deployments
- Development/test environments
- Self-hosted IoT infrastructure
- Multiple firmware projects and device types

---

## 🗺 Architecture

```
               +--------------------------+
               | OTA Client (ESP32, etc.) |
               +------------+-------------+
                            |
                            v
               +--------------------------+
               | Apache HTTP Server       |
               | TLS, proxy, load balancer|
               +------------+-------------+
                            |
           +----------------+----------------+
           |                |                |
           v                v                v
    +-------------+  +-------------+  +-------------+
    | Flask App   |  | Flask App   |  | Flask App   |
    |   (8071)    |  |   (8072)    |  |   (8073)    |
    +-------------+  +-------------+  +-------------+
           |                |                |
           +----------------+----------------+
                            |
           +----------------+----------------+
           |                                 |
           v                                 v
 +---------------------------+   +---------------------------+
 | Database (choose one)     |   | Firmware files            |
 | SQLite, MySQL, PostgreSQL |   | www/firmware/<project>/   |
 | Users, devices, metadata  |   | <binary>                  |
 +---------------------------+   +---------------------------+
```

The diagram shows reverse proxy mode; in standalone mode the client connects
directly to a Flask app. The database stores records and firmware metadata,
while firmware binaries are stored as files. Multiple app instances need
access to the same database and firmware files for consistent results.

---

## 🚀 Quick Start (source installation)

### Prerequisites

1. Install `Python version >= 3.12`
2. Install pipx
   1. pip install pipx
   2. pipx ensurepath
3. Using pipx install poetry.
   1. pipx install poetry

### Installing `ota_http_server` as a editable project

1. Clone the repository from https://github.com/jwalkerbg/ota_http_server.git.
2. Execute `poetry update`
3. Execute `poetry install -vvv` in the repository root.
4. Activate python environment with `poetry env activate`. The command will activate the environment or emit a command that shall be executed. This activates editable environment for developers.

### Producing distributable package

1. Execute `poetry build -vvv` in the repository root. This will produce distributable packages in `dist` subfolder.
2. Open new shell and execute `cd dist` then `pipx install ota_http_server-3.0.1-cp314-cp314-win_amd64.whl` (if executed in Windows environment). See the exact name of the `whl` file. This will install `ota_http_server` system wide. Similar command will install the server in Linux environment. Remember: use `pipx`, not `pip`. If you want to see what `pipx` does execute `pipx` with option `-vvv`.

### Run the server.

1. **Run the server**:
```bash
ota_http_server --help
```

## Features

* Serve firmware files from a defined directory structure
* Optional JWT token authentication (Authorization: Bearer <JWT> or ?token=<JWT>)
* JWT Token generation through administrative route with admin token/password
* HTTPS support in standalone mode
* Easy integration behind Apache reverse proxy
* Built-in favicon.ico serving
* Load balancing for multiple Flask instances

## Database

The application keeps firmware metadata and other records in a relational database; firmware binaries are stored as files. By default it uses SQLite (`ota_db.sqlite`), but the project also supports MySQL and PostgreSQL backends through the `database` configuration section. The database model is centered around four main entities: users, projects, devices, and firmware records.

### Users

The `users` table stores application accounts used for authentication and access control.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Internal row identifier |
| `username` | TEXT | Unique account name |
| `password_hash` | TEXT | Stored as a hash, never as plaintext |
| `email` | TEXT | Unique email address |
| `role` | TEXT | Role-based access control (`admin`, `manager`, `operator`, `viewer`) |
| `is_active` | INTEGER | `1` = enabled, `0` = disabled |
| `created_at` | TEXT | Created timestamp |
| `updated_at` | TEXT | Last modification timestamp |

The `users` table is the parent record for project ownership and for any future admin actions tied to a specific operator.

### Projects

The `projects` table groups firmware releases into logical product families.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Internal row identifier |
| `name` | TEXT | Unique project key, used in URLs and lookups |
| `display_name` | TEXT | Human-readable project label |
| `description` | TEXT | Optional description |
| `created_by` | INTEGER | Foreign key to `users.id` |
| `is_active` | INTEGER | `1` = enabled, `0` = disabled |
| `created_at` | TEXT | Created timestamp |
| `updated_at` | TEXT | Last modification timestamp |

A project belongs to a single creator user and may be enabled or disabled without deleting its history.

### Devices

The `devices` table tracks hardware instances that are allowed to receive OTA updates. In the application layer the identifier is exposed as a UUID-style device ID, but the database column is represented as `device_id`.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Internal row identifier |
| `device_id` | TEXT | Unique device identifier (UUID or similar) |
| `project_id` | INTEGER | Foreign key to `projects.id` |
| `model` | TEXT | Device model name |
| `serial_number` | TEXT | Optional manufacturer serial number |
| `current_version` | TEXT | Last known firmware version |
| `channel` | TEXT | Firmware update channel: `stable`, `beta`, or `dev`; defaults to `stable` |
| `last_seen` | TEXT | Last time the device contacted the server |
| `is_active` | INTEGER | `1` = active, `0` = disabled |
| `created_at` | TEXT | Created timestamp |
| `updated_at` | TEXT | Last modification timestamp |

The schema enforces a unique `device_id`, and the `serial_number` column also has a unique partial index when it is not null.

### Firmware

The `firmware` table stores binary metadata for each project version. Each row represents a firmware variant bound to a target. The combination `(project_id, version, target_id)` is unique.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Internal row identifier |
| `project_id` | INTEGER | Foreign key to `projects.id` |
| `target_id` | INTEGER | Foreign key to `targets.id` |
| `version` | TEXT | Firmware version label |
| `filename` | TEXT | File name stored on disk |
| `file_size` | INTEGER | File size in bytes |
| `checksum` | TEXT | Checksum for integrity validation |
| `release_notes` | TEXT | Optional release notes |
| `channel` | TEXT | `stable`, `beta`, or `dev` |
| `created_at` | TEXT | Created timestamp |
| `updated_at` | TEXT | Last modification timestamp |

The unique constraint on `(project_id, version, target_id)` applies across channels.

## Database Migrations

The database schema is versioned through Python migration scripts located in `src/ota_http_server/database/migrations/sqlite` (and the `mysql` / `postgresql` migration directories for MySQL / PostgreSQL deployments). The PostgreSQL migrations mirror the MySQL ones, using native PostgreSQL types: `BIGINT GENERATED ALWAYS AS IDENTITY` keys, `BOOLEAN` flags and `TIMESTAMPTZ` timestamps. Because PostgreSQL supports transactional DDL, each migration is applied atomically.

Migration files follow the naming convention:

```text
NNN_name_of_migration.py
```

Example:

```text
001_create_user_table.py
002_create_projects_table.py
003_create_devices_table.py
004_create_firmware_table.py
```

Each migration implements an `up(conn)` method to apply schema changes and a `down(conn)` method to roll them back. The runner maintains a `schema_version` table to record the latest successfully applied migration.

Typical migration commands are:

```bash
ota_http_server db init-db --migrate
ota_http_server db migrate
ota_http_server db migrate --dry-run
ota_http_server db rollback
ota_http_server db rollback --all
```

`db init-db` creates the database if needed; with `--migrate` it applies the migration set immediately. `db migrate` runs any pending migrations in order. `db rollback` reverts the most recent migration, while `--all` rolls back all applied migrations.

## Command-Line Interface

The project exposes a single entry-point command named `ota_http_server` with subcommands for server startup, database maintenance, and CRUD operations for users, projects, devices, and firmware.

### Global and server options

Common entry points include:

```bash
ota_http_server --help
ota_http_server runserver --help
```

Server configuration options include host, port, certificate settings, JWT flags, and database connection parameters. The database can be selected with `--dbtype` (`sqlite`, `mysql` or `postgresql`), while SQLite file path is controlled with `--dbfile`.
To print executed SQL statements in logs for SQLite, MySQL and PostgreSQL, enable SQL tracing with `--trace-sql` (or `--myecho` / `--pgecho` for MySQL / PostgreSQL compatibility) and set logging verbosity to debug (`--verbose 6`).

#### MySQL

| CLI option | Environment variable | `config.toml` key (`[database.mysql]`) | Default |
|---|---|---|---|
| `--myhost` | `OTA_MY_HOST` | `myhost` | `localhost` |
| `--myport` | `OTA_MY_PORT` | `myport` | `3306` |
| `--mydatabase` | `OTA_MY_DATABASE` | `mydatabase` | `ota_db` |
| `--myuser` | `OTA_MY_USER` | `myuser` | `ota_user` |
| `--mypassword` | `OTA_MY_PASSWORD` | `mypassword` | `ota_password` |
| `--mypool-size` | `OTA_MY_POOL_SIZE` | `mypool_size` | `10` |
| `--myecho` / `--no-myecho` | `OTA_MY_ECHO` | `myecho` | `false` |
| `--myssl-mode` | `OTA_MY_SSL_MODE` | `ssl_mode` | `disabled` |
| `--myssl-ca` | `OTA_MY_SSL_CA` | `ssl_ca` | `null` |
| `--myssl-cert` | `OTA_MY_SSL_CERT` | `ssl_cert` | `null` |
| `--myssl-key` | `OTA_MY_SSL_KEY` | `ssl_key` | `null` |

#### PostgreSQL

PostgreSQL parameters use the `pg` prefix to distinguish them from the MySQL ones:

| CLI option | Environment variable | `config.toml` key (`[database.postgresql]`) | Default |
|---|---|---|---|
| `--pghost` | `OTA_PG_HOST` | `pghost` | `localhost` |
| `--pgport` | `OTA_PG_PORT` | `pgport` | `5432` |
| `--pgdatabase` | `OTA_PG_DATABASE` | `pgdatabase` | `ota_db` |
| `--pguser` | `OTA_PG_USER` | `pguser` | `ota_user` |
| `--pgpassword` | `OTA_PG_PASSWORD` | `pgpassword` | `ota_password` |
| `--pgpool-size` | `OTA_PG_POOL_SIZE` | `pgpool_size` | `10` (maximum size of the `psycopg_pool` connection pool) |
| `--pgecho` / `--no-pgecho` | `OTA_PG_ECHO` | `pgecho` | `false` |
| `--pgssl-mode` | `OTA_PG_SSL_MODE` | `ssl_mode` | `disabled` |
| `--pgssl-ca` | `OTA_PG_SSL_CA` | `ssl_ca` | `null` |
| `--pgssl-cert` | `OTA_PG_SSL_CERT` | `ssl_cert` | `null` |
| `--pgssl-key` | `OTA_PG_SSL_KEY` | `ssl_key` | `null` |

#### Abstract SSL Configuration for Databases

When the database server is hosted over the Internet or an untrusted network, database communication must be encrypted. `ota_http_server` provides a unified abstract set of SSL settings that automatically maps to the specific drivers for MySQL (`mysql-connector-python`) and PostgreSQL (`psycopg`):

| Abstract `ssl_mode` | MySQL Connector Parameter | PostgreSQL (`psycopg`) Parameter | Description |
|---|---|---|---|
| `disabled` | `ssl_disabled=True` | `sslmode="disable"` | Unencrypted connection. |
| `prefer` | `ssl_disabled=False`, `ssl_verify_cert=False` | `sslmode="prefer"` | Attempt SSL; fallback to unencrypted if unsupported. |
| `required` | `ssl_disabled=False`, `ssl_verify_cert=False` | `sslmode="require"` | Enforce encrypted connection without validating certificates. |
| `verify_ca` | `ssl_disabled=False`, `ssl_verify_cert=True`, `ssl_ca=<path>` | `sslmode="verify-ca"`, `sslrootcert=<path>` | Enforce SSL and verify server certificate against CA root. |
| `verify_full` | `ssl_disabled=False`, `ssl_verify_cert=True`, `ssl_verify_identity=True`, `ssl_ca=<path>` | `sslmode="verify-full"`, `sslrootcert=<path>` | Enforce SSL, verify CA root and verify server hostname matches certificate identity. |

Client certificate authentication (mutual TLS / mTLS) is supported by providing `ssl_cert` and `ssl_key`:
- MySQL: maps to `ssl_cert` and `ssl_key`
- PostgreSQL: maps to `sslcert` and `sslkey`

Example:

```bash
ota_http_server --dbtype postgresql --pghost localhost --pgdatabase ota_db --pguser ota_user --pgpassword <password> db init-db --migrate
```

Tests against a real PostgreSQL server are described in [Testing](#testing).

### Database operations

```bash
ota_http_server db init-db --migrate
ota_http_server db migrate --dry-run
ota_http_server db rollback --all
```

These commands are used to prepare the database and to keep the schema synchronized with the codebase.

### User operations

```bash
ota_http_server user add --name admin --password secret --email admin@example.com --role admin
ota_http_server user list --record
ota_http_server user list --enabled
ota_http_server user add --name ivan --password secret --email ivan@example.com --role viewer --full-name "Ivan Dimitrov Petrov" --country BGR
ota_http_server user list --enabled --country BG --full-name Petrov
ota_http_server user get --username admin
ota_http_server user enable --user-id 1
ota_http_server user disable --username admin
ota_http_server user delete --user-id 1   # or --username admin (not both)
ota_http_server user password-change --username john
ota_http_server user password-change --user-id 2
```

User records support creation, retrieval, listing, activation/deactivation, and password changes.

`user password-change` is an administrative password reset: it selects the target user with `--user-id` or `--username` (`--user-id` takes precedence) and prompts securely for the new password and its confirmation using `getpass`. Passwords are never accepted as command-line arguments, displayed, or logged. The new password must satisfy the configured password policy and is stored only as an Argon2 hash. Resetting a password never activates, deactivates, or changes the role of the user account.

### Project operations

```bash
ota_http_server project add --name smart_home --display_name "Smart Home" --description "Main project" --created-by 1
ota_http_server project list --record
ota_http_server project get --name smart_home
ota_http_server project enable --id 1
ota_http_server project disable --name smart_home
ota_http_server project delete --id 1   # or --name smart_home (not both)
```

Projects group firmware and devices, and each project can be enabled or disabled independently.

### Target operations

```bash
ota_http_server target add --name ESP32
ota_http_server target list
ota_http_server target get --name ESP32
```

Targets provide a shared classification for devices and firmware. A default `Not defined` target is created by database migration and assigned to existing records.

### Device operations

```bash
ota_http_server device add --uuid 11111111-2222-4333-8444-555555666666 --pid 1 --model ESP32 --sn ABC123 --version 1.2.0
ota_http_server device list --pid 1
ota_http_server device get --uuid 11111111-2222-4333-8444-555555666666
ota_http_server device rollout-status --pid 1
ota_http_server device rollout-status --name smart_home
ota_http_server device issue-credential --uuid 11111111-2222-4333-8444-555555666666
ota_http_server device change-target --uuid 11111111-2222-4333-8444-555555666666 --target-name ESP32
ota_http_server device set-channel --uuid 11111111-2222-4333-8444-555555666666 --channel beta
ota_http_server device enable --id 1
ota_http_server device disable --uuid 11111111-2222-4333-8444-555555666666
ota_http_server device delete --id 1   # or --uuid <uuid> (not both)
```

Devices are associated with a project and target and maintain their current firmware version and last-seen status.
New device registrations require a valid UUIDv4. UUID text accepted by Python's
`uuid.UUID` is stored as supplied; existing device identifiers are not changed.
`device rollout-status` requires either a project ID (`--pid`) or project name
(`--name`). It includes active and disabled devices and compares each reported
version with the highest active firmware version matching its project, target
and channel. Version status is `current`, `behind`, `ahead`, or `unknown`
(no check-in, no matching firmware, or an invalid reported version). A device
is stale when its last check-in was more than 14 days ago (the
`DEVICE_STALE_AFTER_DAYS` constant in `core/config.py`); a device that has
never checked in has unknown staleness. The report shows the most recently
reported health and the result of the latest update attempt, even if later
check-ins did not include an update. Stale and failed counts can overlap the
version-status counts. A stale device is not necessarily offline: devices
currently check in on boot and after update attempts, not periodically.
Devices created by the CLI use the `stable` channel. Use `device set-channel`
with `--id` or `--uuid` to change it to `stable`, `beta`, or `dev`. The channel
is shown by `device get` and in both `device list` and `device list --record`.
`device add` prints a unique check-in credential once. Store it securely on the
device. `device issue-credential` issues a new credential for an existing
device and immediately invalidates its previous credential; it also prints the
new secret once. CLI output containing a credential must be kept private.

### User-device permission operations

```bash
ota_http_server userdev add --username alice --devuuid 11111111-2222-4333-8444-555555666666 --expires 2026-09-18T12:30:00+00:00
ota_http_server userdev get --userid 1 --devid 2
ota_http_server userdev isexp --username alice --devuuid 11111111-2222-4333-8444-555555666666
ota_http_server userdev setexp --userid 1 --devid 2
ota_http_server userdev delete --username alice --devuuid 11111111-2222-4333-8444-555555666666
```

The `--userid`/`--username` and `--devid`/`--devuuid` options are mutually exclusive. The
`--expires` option accepts an ISO 8601 timestamp, preferably including a UTC offset, such as
`2026-09-18T12:30:00+00:00` (UTC) or `2026-09-18T15:30:00+03:00`. Omitting `--expires` from
`setexp` removes the existing expiry.

### Firmware operations

```bash
ota_http_server firmware add --pid 1 --version 1.2.0 --file firmware_v1_2_0.bin --notes "Bug fixes" --channel stable
ota_http_server firmware list --pid 1
ota_http_server firmware get --pid 1 --version 1.2.0
ota_http_server firmware change-target --pid 1 --version 1.2.0 --target-name ESP32
ota_http_server firmware enable --pid 1 --version 1.2.0
ota_http_server firmware disable --id 2
ota_http_server firmware replace --id 2 --file firmware_v1_2_1.bin
ota_http_server firmware delete --pid 1 --version 1.2.0
```

Firmware records include release metadata, target assignment, binary checksum information, and active/inactive status for OTA distribution.
New firmware versions must be valid PEP 440 versions understood by
`packaging.version`, such as `1.2.3`, `1.2.3rc1`, or `1.2.3+build.1`.
The original version string is stored without normalization.

### Administrative activity logging

Administrative CLI activities on data entities and admin token generation via HTTP are logged to `AppPaths.logs/admin_activity.log` in JSON-lines format.
Logged actions are:

- `add`
- `enable`
- `disable`
- `remove` (mapped from firmware `delete`)
- `change` (mapped from device/firmware `change-target` and device `set-channel`)
- `list`
- `get`

Firmware download requests are intentionally not written to this file.

Supported rotation criteria for this log (and reusable for other logs) are:

- `size` (rotate when file reaches a max size)
- `time` (rotate on schedule, e.g. daily at midnight UTC)
- `hybrid` (rotate on size or schedule, whichever comes first)

Current default: `hybrid` with daily midnight UTC + size cap.

## Editable project - directory Structure

```
project_root/
├── src/
│   └── ota_http_server
│       ├── cli/
│       ├── core/
│       ├── logger/
│       └── extensions/
├── tests/
├── certs/
│   ├── gen
│   ├── gen.bat
├── www/
│   ├── favicon.ico
│   └── firmware/
│       ├── projectA/
│       │   └── firmware_v1.bin
│       └── projectB/
│           ├── firmware_v1.bin
│           └── firmware_v2.bin
├── build.py
├── pyproject.toml
├── config.toml
├── ota_db.toml
├── ota_start.bat
└── README.md
```

## Configuration

The `OTA HTTP Server` is fully configurable with a `four-level configuration hierarchy`, from lowest-priority defaults to highest-priority overrides:

### Default Hardcoded Values (Lowest Priority).

The server ships with `built-in default values` for all configuration parameters. These serve as a fallback when no other configuration source provides a value.

Example defaults include:

* JWT algorithm: "HS256"
* JWT expiry: 30 minutes
* Audit log file: "ota_audit.log"
* Admin activity log file: "admin_activity.log"
* Admin networks: `["127.0.0.0/8", "::1/128"]` (loopback only)
* Rotation strategy: "hybrid" (daily midnight UTC or max size, whichever comes first)
* Firmware directories: "firmware", "www"

### Configuration File (`config.toml`)

Users can override defaults by providing a `TOML configuration file` (`config.toml`). This allows persistent, project-wide configuration without touching the CLI.

Example `config.toml`:
```
[parameters]
host = "0.0.0.0"
port = 8080
no_certs = false
jwt_alg = "HS512"
jwt_expiry = 60
jwt_secret = "supersecret"
admin_networks = ["127.0.0.0/8", "::1/128", "192.168.20.0/24"]
www_dir = "www"
firmware_dir = "firmware"
url_firmware = "firmware"
```
Note: In the configuration file, keys use `underscores` (`_`), while the corresponding CLI options use `hyphens` (`-`).

### Environment Variables.

For `dynamic runtime overrides`, the server can read environment variables. These are read on server start only, not on every http(s) request afterwards. These take precedence over values defined in `config.toml`. These variables are as follows:

* "jwt_alg": os.getenv("OTA_JWT_ALGORITHM"),
* "jwt_expiry": os.getenv("OTA_JWT_EXPIRY_SECONDS"),
* "jwt_max_expiry": os.getenv("OTA_JWT_MAX_EXPIRY_SECONDS"),
* "jwt_secret": os.getenv("OTA_JWT_SECRET"),
* "admin_activity_log": os.getenv("OTA_ADMIN_ACTIVITY_LOG")
* "log_rotation_strategy": os.getenv("OTA_LOG_ROTATION_STRATEGY")
* "log_rotation_max_bytes": os.getenv("OTA_LOG_ROTATION_MAX_BYTES")
* "log_rotation_backup_count": os.getenv("OTA_LOG_ROTATION_BACKUP_COUNT")
* "log_rotation_when": os.getenv("OTA_LOG_ROTATION_WHEN")
* "log_rotation_interval": os.getenv("OTA_LOG_ROTATION_INTERVAL")
* "jwt_issuer": os.getenv("OTA_JWT_ISSUER"),
* "jwt_audience": os.getenv("OTA_JWT_AUDIENCE"),
* "password_min_length": os.getenv("OTA_PASSWORD_MIN_LENGTH"),
* "password_max_length": os.getenv("OTA_PASSWORD_MAX_LENGTH"),
* "ota_db": os.getenv("OTA_DATABASE"),
* "ota_db_cache_ttl": os.getenv("OTA_DB_CACHE_TTL")

Above is a code snippet from `core/config.py` and correspondence between the `environment variables` and the `options` can be seen.

Note: Environment variables allow system-level or containerized overrides without editing files.

### Command-Line Options (Highest Priority)

The `CLI options` override all other configuration sources. This is ideal for temporary adjustments or one-off executions.

Example usage:

```
ota_http_server --host 0.0.0.0 --port 8071 --no-certs
```

### Configuration Hierarchy (Visual)

Highest priority → Lowest priority:

```
CLI Options        → override everything
    ↑
Environment Vars   → override config.toml & defaults
    ↑
config.toml        → override hardcoded defaults
    ↑
Default Hardcoded  → fallback values
```

## Structure of OTA URL

The firmware image is selected from the OTA JWT, so the download URL has no
project or version path components:

`https://ota.mycompany.com:8070/firmware?token=<JWT>`

Use `/<url_firmware>` as the canonical firmware download path.


The server root directory is `www` by default, relative to the directory where OTA server is started. It can be changed in `config.toml` with the parameter `www_dir` or with the CLI option `--www-dir`.

Next level directory must present below `www` that is a container for the firmware files for all projects. By default it is `firmware`. It corresponds to te first element in URL after the domain and port.
The directory name in the file system can be changed by `firmware_dir` parameter (`--firmware-dir` option). The first element in the URL path can be changed / renamed by `url_firmware` parameter (`--url-firmware`).

The project and firmware version are not included in the download URL. The
server resolves the requested version to the real binary image name using
firmware metadata and matches by `(project, version, device target)`.

## Standalone Mode

You can run the server directly with Python.

### Start with SSL (default)

```bash
ota_http_server \
    --cert certs/ca_cert.pem \
    --key certs/ca_key.pem \
    --host 0.0.0.0 \
    --port 8070 \
    --www-dir www \
    --firmware-dir firmware \
    --url-firmware firmware
```

### Start without SSL (for Apache reverse proxy)

```bash
ota_http_server --no-certs --port 8071
```

Execute `ota_http_server --help` to see all options.

See the virtual host and reverse proxy configurations to figure out ports usage.


## Apache Reverse Proxy Mode

### Running multiple ota_http_server

You can place multiple instances of ```ota_http_server``` behind Apache for load balancing.

```bash
ota_http_server --no-certs --port 8071
ota_http_server --no-certs --port 8072
ota_http_server --no-certs --port 8073
```

### Apache VirtualHost configuration

```
Listen 8070

<IfModule !mod_ssl.c>
LoadModule ssl_module lib/modules/mod_ssl.so
</IfModule>

<VirtualHost *:8070>
    ServerName mycompany.com

    SSLEngine on
    SSLCertificateFile "E:/data/https_server/certs/mycompany.com-chain.pem"
    SSLCertificateKeyFile "E:/data/https_server/certs/mycompany.com-key.pem"

    Include e:/data/vhosts/httpd-proxy-ota.conf

    ErrorLog e:/data/log/ota.error.log
    TransferLog e:/data/log/ota.transfer.log
</VirtualHost>
```

The certificate CN field must be the same as the domain name in the url.

### httpd-proxy-ota.conf:

```
<IfModule !mod_lbmethod_byrequests.c>
    LoadModule lbmethod_byrequests_module lib/modules/mod_lbmethod_byrequests.so
</IfModule>
<IfModule !mod_proxy.c>
    LoadModule proxy_module lib/modules/mod_proxy.so
</IfModule>
<IfModule !mod_proxy_http.c>
    LoadModule proxy_http_module lib/modules/mod_proxy_http.so
</IfModule>
<IfModule !mod_proxy_balancer.c>
    LoadModule proxy_balancer_module lib/modules/mod_proxy_balancer.so
</IfModule>

ProxyPreserveHost On

<Proxy "balancer://flaskcluster">
    BalancerMember http://127.0.0.1:8071
    #BalancerMember http://127.0.0.1:8072
    #BalancerMember http://127.0.0.1:8073
    ProxySet lbmethod=byrequests
</Proxy>

ProxyPass "/" "balancer://flaskcluster/"
ProxyPassReverse "/" "balancer://flaskcluster/"
```

3. Authentication

JWT authentication is required. Clients can pass JWT in the header or as an URL parameter.

```
GET /firmware?token=<JWT>
```

## JWT-Based Authentication for OTA Access

The OTA server requires JWT-based access control for firmware downloads.

The current implementation enforces the token on the OTA endpoint that serves firmware:

- `/firmware` (firmware selection is read from the JWT)

The security model is intentionally strict:

- the token must be valid and unexpired
- the token must include the `project`, `download_vs`, and `sub` claims
- `sub` contains the device UUID and resolves to an active device registered for the project
- the token must have the required roles (`device`, `fw_download`)
- the audience and issuer must match the configured values

### Token format and trust model

JWTs are created by the server on demand and signed with the configured secret and algorithm. The actual implementation verifies the token using the configured `jwt_secret`, `jwt_algorithm`, `jwt_issuer`, and `jwt_audience` values.

The verification flow in the current code allows:

- `Authorization: Bearer <token>`
- `?token=<token>` for `GET` and `HEAD` requests only

For non-safe HTTP methods, query-string tokens are rejected with `405`.

### Token generation

Tokens are issued dynamically via the `/api/v1/auth` REST API:

```http
POST /api/v1/auth/ota
```

This endpoint requires a valid REST API access token, obtained by first
authenticating via `POST /api/v1/auth/login` (see [REST API authentication](#rest-api-authentication)).
The `X-Admin-Secret` header used by the previous `/admin/generate_token`
endpoint has been removed; authorization is now performed as follows:

- the caller's access token must be valid and unexpired
- the caller's role must grant the `device.ota` permission (currently `operator`, `admin`, and `manager`)
- the caller must have a `users_devices` assignment for the target device (looked up by `device_id`), and that assignment must not be expired

Requests failing any of these checks are rejected with `401` (missing/invalid
access token) or `403` (role or device assignment does not permit OTA).

Required headers:

| Header | Required | Description |
| --- | --- | --- |
| `Authorization` | Yes | `Bearer <access_token>` obtained from `POST /api/v1/auth/login` |
| `Content-Type` | Yes | Must be `application/json` |

Request body:

```json
{
  "device_id": "e6f87d77-4216-4be1-ab83-b5fa6792b747",
  "project": "smart_fan",
  "expires_seconds": 300,
  "current_vs": "1.0.0",
  "download_vs": "2.0.0"
}
```

Fields in the request body:

- `device_id` — UUID for the device that will use the token; must be a device registered in the database and assigned to the caller via `users_devices`
- `project` — Target project name, must match the OTA project
- `expires_seconds` — Optional, token lifetime in seconds; the server caps it by `jwt_max_expiry`
- `current_vs` — Optional current device firmware version included in the token payload
- `download_vs` — Required; the firmware version the token authorizes, or `latest` to select the newest applicable release

When `download_vs` is `latest`, `/firmware` selects the highest version of
active firmware matching the device's project, target, and current channel.
If there is no match, it returns `404`; it does not fall back to another
channel. An explicit version is looked up by project, target, and version,
without filtering by the device's channel.
If a matching active firmware record has an incompatible version from before
version validation was introduced, the server logs the record details and
returns `500` without serving firmware. Correct the version or deactivate the
record before retrying.

The server currently enforces a minimum validation set:

- `device_id` must be a valid UUID and must resolve to a registered device
- `project` must be provided
- `download_vs` must be provided
- `expires_seconds` is clamped to `jwt_max_expiry`

Example:

```bash
curl -X POST https://yourserver:8070/api/v1/auth/ota \
  -H "Authorization: Bearer $OTA_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "device_id": "e6f87d77-4216-4be1-ab83-b5fa6792b747",
        "project": "smart_fan",
        "expires_seconds": 300,
        "current_vs": "1.0.0",
        "download_vs": "2.0.0"
      }'
```

The response is a JSON object containing the signed JWT and the payload used to generate it:

```json
{
  "token": "eyJ...",
  "expires_at": "2026-08-19T14:00:00+00:00",
  "payload": {
    "aud": "ota_api",
    "exp": 1755585600,
    "current_vs": "1.0.0",
    "download_vs": "2.0.0",
    "iat": 1755585000,
    "iss": "ota_http_server",
    "jti": "e6f87d77-4216-4be1-ab83-b5fa6792b747-1755585000",
    "project": "smart_fan",
    "roles": [
      "device",
      "fw_download"
    ],
    "sub": "e6f87d77-4216-4be1-ab83-b5fa6792b747"
  }
}
```

### JWT claims used by the current implementation

The current code verifies and relies on these claims:

| Claim | Meaning |
| --- | --- |
| `aud` | Target audience, must match `jwt_audience` (default: `ota_api`) |
| `exp` | Expiration timestamp; token is rejected when expired |
| `iat` | Issued-at timestamp |
| `iss` | Issuer, must match `jwt_issuer` (default: `ota_http_server`) |
| `jti` | Unique identifier of the generated token |
| `project` | Project name the token is valid for |
| `roles` | Must contain both `device` and `fw_download` |
| `sub` | Device UUID; used to resolve the device record and its target |
| `current_vs` | Device firmware version at token creation time |
| `download_vs` | Version the token authorizes the device to download |

The `current_vs` claim is now included in the token payload so the token carries both the device’s current firmware version and the authorized target version.

### Token verification rules

When a request reaches an OTA endpoint, the server does the following:

1. Reads the token from `Authorization: Bearer ...` or `?token=...`
2. Verifies the signature and expiry using the configured secret and algorithm
3. Checks the `aud` claim against `jwt_audience`
4. Checks the `iss` claim against `jwt_issuer`
5. Reads the project and download version from the verified token
6. Enforces required roles: `device`, `fw_download`
7. Resolves the device UUID from `sub` and requires an active device registered for the project
8. Allows the request only if the device is registered for that project and active

### Token usage by devices

A device should send the token as a bearer token in the HTTP header when possible:

```http
GET /firmware
Authorization: Bearer <jwt>
```

For `GET` and `HEAD` requests, a query-string token is also accepted:

```http
GET /firmware?token=<jwt>
```

The server does not permit query string tokens for non-safe methods.

### Audit logging

Token generation is logged for traceability through the same admin activity logger used by CLI admin commands.
On success the server records an event with `interface=http`, `entity=token`, `action=generate`, and target details (IP, device, project, expiration).

Firmware download requests are logged to a separate rotatable log file, `ota_download.log`, using the same JSON event format and rotation policy as the admin activity log. The OTA request logger records the project, version, route, IP address, HTTP status code, and outcome for `/firmware` requests.

Example log entry:

```json
{"action":"download","entity":"firmware","interface":"http","outcome":"success","target":{"ip":"127.0.0.1","path":"/firmware","project":"smart_fan","status_code":200,"version":"2.0.0"},"timestamp":"2026-08-19T14:00:00+00:00"}
```

### Security notes

- Keep `OTA_JWT_SECRET` out of source control; prefer environment variables or secret stores
- Always use HTTPS in production when issuing and consuming tokens
- Use short expirations (for example 5–60 minutes) and rotate secrets as part of operational hygiene
- Do not reuse tokens across devices or projects
- Prefer `Authorization: Bearer ...` over query parameters, because query parameters are less safe and are limited to `GET`/`HEAD`

### Recommended additions and implementation notes

The JWT flow is now aligned with the codebase:

1. `download_vs` is the effective authorization version for the OTA transfer
2. `current_vs` is recorded in the JWT payload when the token is issued, so the device state is preserved with the authorization grant
3. `sub` must match the `X-Device-ID` header or `device_id` query parameter
4. `?token=` is accepted only for safe methods (`GET` and `HEAD`)
5. `expires_seconds` is capped by `jwt_max_expiry` before the token is signed
6. Future revocation and rotation policies can still be added later, but the current token model is now explicit and auditable

## REST API

The server provides a JSON REST API under `/api/v1`. REST API authentication uses username/password login and short-lived JWT access tokens. After authentication, each endpoint applies a centralized resource/action permission based on the user's current database role.

### REST API authentication

Login is available without a token:

```bash
curl -X POST http://localhost:8070/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"operator","password":"secret"}'
```

A successful login returns a JWT access token valid for 30 minutes by default:

```json
{
  "access_token": "<JWT>",
  "token_type": "Bearer",
  "expires_in": 1800
}
```

Send the token in the `Authorization` header for protected REST API requests:

```bash
curl http://localhost:8070/api/v1/auth/me \
  -H "Authorization: Bearer <JWT>"
```

`GET /api/v1/auth/me` returns the authenticated user's public information. Passwords and password hashes are never returned. Other management endpoints require a valid user Bearer token; the device check-in endpoint instead requires a device credential as described below. The server validates the JWT signature, configured algorithm, issuer, audience, issued-at time, and expiration, then loads the user from the database. The database remains authoritative: deleted or inactive users cannot use previously issued tokens, and the current database role is used for authorization.

User-token settings can be configured independently from OTA/device token settings:

| Setting | Default | Environment variable | CLI option |
| --- | --- | --- | --- |
| User-token audience | `ota_users_api` | `OTA_JWT_USER_AUDIENCE` | `--jwt-user-audience` |
| User-token lifetime (seconds) | `1800` | `OTA_JWT_USER_EXPIRY_SECONDS` | `--jwt-user-expiry` |

The user tokens reuse the configured JWT secret, algorithm, and issuer (`jwt_secret`, `jwt_alg`, and `jwt_issuer`), but use a separate audience from OTA/device authentication. Configure the secret through the configuration file, environment, or CLI; never commit a production secret to source control. Use HTTPS in production for login and Bearer-token requests.

Authentication failures return `401 Unauthorized` using the standard JSON error envelope. Invalid credentials use the same generic message for unknown users, incorrect passwords, and inactive users.

### REST API authorization

Authorization is permission-based and is applied after authentication. Each endpoint declares one centralized permission in `ota_http_server.api.authorization`. A successfully authenticated user receives `403 Forbidden` when their role does not include the required permission.

The supported roles and permissions are:

| Role | Permissions |
| --- | --- |
| `viewer` | Read system status, projects, devices, and firmware; download firmware; access `/auth/me` |
| `operator` | All viewer permissions, plus create/update projects and devices, upload/update firmware, full management of user-device assignments, and issuing OTA tokens (`device.ota`) for assigned devices |
| `admin` | All defined permissions, including user management, device OTA, and delete operations |
| `manager` | All defined permissions, same as `admin` |

Login and `/auth/me` are available to every role. Authorization does not trust a role claim from the JWT for access decisions; it uses the authenticated user's current role from the database. The REST user authentication flow is separate from OTA/device authentication, which continues to use its own device-oriented JWT validation and claims.

### General conventions

* Collection endpoints accept both the path with and without a trailing slash.
* Resource identifiers are numeric database IDs unless stated otherwise.
* `GET` and `PATCH` resource endpoints return the resource as a JSON object.
* Collection endpoints return an object containing an array named after the resource: `users`, `projects`, `devices`, or `firmware`.
* `POST` creation endpoints return `201 Created`; successful updates and actions return `200 OK`.
* JSON request bodies must be objects. Unknown fields are rejected with `400 Bad Request`.

### System endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1` | Returns API version, status, and route links. |
| `GET` | `/api/v1/status` | Returns `{"status": "ok", "time": "..."}`. This is the supported status endpoint; the unversioned `/status` route is not available. |

### REST API users

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/users?state=enabled\|disabled&name=Petrov&country=BG` | List users, optionally combining active state, name substring and country filters. |
| `POST` | `/api/v1/users` | Create a user. Required JSON fields: `username`, `password`, `email`, `role`; optional: `name`, `country`. |
| `GET` | `/api/v1/users/<id>` | Get a user. Password hashes are never returned. |
| `PATCH` | `/api/v1/users/<id>` | Update one or more of `username`, `email`, `role`, `name`, and `country`. |
| `DELETE` | `/api/v1/users/<id>` | Permanently delete a user. Returns `409` if the user still owns projects. |
| `POST` | `/api/v1/users/<id>/activate` | Activate a user. |
| `POST` | `/api/v1/users/<id>/deactivate` | Deactivate a user. |
| `POST` | `/api/v1/users/me/password` | Self-service password change. JSON body: `{"current_password": "old-secret", "new_password": "new-secret", "confirm_password": "new-secret"}`. Requires the current password. |
| `POST` | `/api/v1/users/<id>/password` | Administrative password reset; the current password is not required. JSON body: `{"new_password": "new-secret", "confirm_password": "new-secret"}`. Requires the `users.update` permission. |

`name` and `country` can be empty strings; names are limited to 1024 characters.
Country accepts valid ISO 3166-1
alpha-2 or alpha-3 codes, case-insensitively, and is stored and returned as
uppercase alpha-2 (for example, `BGR` becomes `BG`). Name filters match literal
substrings without SQL wildcard interpretation; case matching follows the
database's lowercase rules.

Password management details:

* Both endpoints return `{"id": <user-id>, "message": "Password updated"}` on success and never return a password or password hash. Password hashes are never accepted as input; unknown JSON fields are rejected with `400 Bad Request`.
* The new password must satisfy the configured password policy (`password_min_length` / `password_max_length`, see below) and `confirm_password` must match `new_password`; violations return `400 Bad Request`.
* An incorrect `current_password` on the self-service endpoint returns `400 Bad Request`. Inactive users cannot use the self-service endpoint (`401 Unauthorized`), while administrators may reset the password of an inactive user without activating the account.
* Password changes never modify the user's role, active state, or other account properties.
* Password changes do not revoke previously issued JWT access tokens: the project has no token blacklist, so existing tokens remain valid until they expire. The old password can no longer be used to log in.
* Password operations are recorded in the admin activity log with non-sensitive data only (timestamp, interface, actor/target user IDs, action `password-change` or `password-reset`, outcome). Passwords and password hashes are never logged.

Example:

```bash
curl -X POST http://localhost:8070/api/v1/users \
  -H "Content-Type: application/json" \
  -d '{"username":"operator","password":"secret","email":"operator@example.com","role":"operator"}'
```

### Password policy

Password validation is centralized in `ota_http_server.core.password_policy` and is shared by the CLI, the REST API, and the user service layer. The policy is deliberately modest so it does not interfere with password managers or generated passwords: only length limits are enforced. Both limits are configurable:

| Setting | Default | Environment variable |
| --- | --- | --- |
| `password_min_length` | `8` | `OTA_PASSWORD_MIN_LENGTH` |
| `password_max_length` | `1024` | `OTA_PASSWORD_MAX_LENGTH` |

The limits can also be set in the `[parameters]` section of `config.toml`. Empty passwords and mismatched confirmations are always rejected, and passwords are stored only as Argon2 hashes.

### REST API projects

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/projects?state=enabled\|disabled` | List projects, optionally filtered by state. |
| `GET` | `/api/v1/projects?userid=<id>` | Filter projects by creator user ID. |
| `GET` | `/api/v1/projects?username=<name>` | Filter projects by creator username. `userid` and `username` cannot be combined. |
| `POST` | `/api/v1/projects` | Create a project. Required JSON fields: `name`, `created_by`; optional fields: `display_name`, `description`. |
| `GET` | `/api/v1/projects/<id>` | Get a project. |
| `PATCH` | `/api/v1/projects/<id>` | Update one or more of `name`, `display_name`, and `description`. |
| `DELETE` | `/api/v1/projects/<id>` | Permanently delete a project. Returns `409` if devices or firmware still reference it. |
| `POST` | `/api/v1/projects/<id>/activate` | Activate a project. |
| `POST` | `/api/v1/projects/<id>/deactivate` | Deactivate a project. |

### REST API devices

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/devices?state=enabled\|disabled` | List devices, optionally filtered by state. |
| `GET` | `/api/v1/devices?project_id=<id>` | Filter devices by project ID. |
| `GET` | `/api/v1/devices?project_name=<name>` | Filter devices by project name. Cannot be combined with `project_id`. |
| `GET` | `/api/v1/devices?target_id=<id>` | Filter devices by target ID. Cannot be combined with `target_name`. |
| `GET` | `/api/v1/devices?target_name=<name>` | Filter devices by target name. Cannot be combined with `target_id`. |
| `GET` | `/api/v1/devices?current_version=<version>` | Filter devices by exact current-version string. |
| `GET` | `/api/v1/devices/rollout-status?project_id=<id>` | Report rollout status for one project; alternatively use `project_name=<name>`. |
| `POST` | `/api/v1/devices` | Create a device. Required JSON fields: `uuid`, `project_id`. Optional fields: `target_id`, `model`, `serial_number`, `current_version`, `channel`. |
| `GET` | `/api/v1/devices/<id>` | Get a device. |
| `PATCH` | `/api/v1/devices/<id>` | Update one or more of `project_id`, `target_id`, `model`, `serial_number`, `current_version`, and `channel`. |
| `DELETE` | `/api/v1/devices/<id>` | Permanently delete a device and its user assignments. |
| `POST` | `/api/v1/devices/<id>/activate` | Activate a device. |
| `POST` | `/api/v1/devices/<id>/deactivate` | Deactivate a device. |
| `POST` | `/api/v1/devices/<id>/credential` | Issue a new check-in credential; admin or manager only. Invalidates the previous credential. |
| `GET` | `/api/v1/devices/<id>/check-ins` | List the device's recorded check-ins, newest first. |

If `target_id` is omitted when creating a device, the default `Not defined` target is assigned.

The rollout-status endpoint requires exactly one of `project_id` or `project_name`
and the `devices.read` permission. It returns `400` for invalid selectors and
`404` if the project does not exist. For example:

```json
{
  "project": {"id": 1, "name": "smart_home"},
  "devices": [{
    "id": 1,
    "uuid": "11111111-2222-4333-8444-555555666666",
    "target_id": 1,
    "target": "ESP32",
    "channel": "stable",
    "current_version": "1.0",
    "desired_version": "2.0",
    "version_status": "behind",
    "last_seen": "2026-01-15T12:00:00+00:00",
    "stale": false,
    "health": "healthy",
    "update_result": "failed",
    "is_active": true
  }],
  "summary": {"total": 1, "current": 0, "behind": 1, "ahead": 0,
              "unknown": 0, "stale": 0, "failed": 1}
}
```

`last_seen` is an ISO 8601 UTC timestamp. A never-seen device has `null`
`last_seen` and `stale`; other unavailable values are also `null`. The status
and summary semantics match the CLI report, including disabled devices and
overlapping stale and failed counts.

Device channels are `stable`, `beta`, and `dev`. Migration 011 assigns `stable`
to existing devices, and new devices default to `stable` when `channel` is
omitted. Device GET and list responses include the channel. To change it:

```bash
curl -X PATCH http://localhost:8070/api/v1/devices/1 \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{"channel":"beta"}'
```

Changing the channel affects subsequent `latest` downloads; it does not change
the firmware already running on the device.

Device creation returns the device record and a `credential` field. The secret
is returned only in the creation or issuance response; subsequent reads and
lists do not expose it. The database stores only a SHA-256 verifier of the
random credential. Securely provision the secret to the device over a protected
channel; do not put it in logs. The issuance endpoint is also how existing
devices acquire a credential after upgrading and how a lost credential is
replaced. Existing devices have no check-in credential until one is issued.
Credential responses set `Cache-Control: no-store`.

### Device check-in

After boot or an update attempt, the device sends an HTTPS request using its
own credential, not an administrative JWT or the OTA download token:

```http
POST /api/v1/ota/check-in
Authorization: Bearer <device-credential>
Content-Type: application/json
```

```json
{
  "event_id": "f40b2f6d-9409-45af-a30b-8dbbe7d600b5",
  "current_version": "2.1.0",
  "health": "healthy",
  "update": {"target_version": "2.1.0", "result": "installed"}
}
```

`event_id` is a UUID generated by the device for each event. `health` is
`healthy`, `degraded`, or `unhealthy`. Omit `update` on an ordinary boot;
otherwise `result` must be `installed` or `failed`, with a `target_version`.
For `installed`, the target must match `current_version`. Report the version
actually running, even after a failure. Versions are nonempty strings of at
most 255 characters.

The server derives the device identity from the credential and rejects invalid,
replaced, or inactive-device credentials with `401`. It stores the event and
updates the device's version and server-side `last_seen` timestamp atomically.
A successful response is `200` with `{"status": "accepted", "event_id": "..."}`.
When retrying, send the same event ID and payload: the server returns `200`
with status `duplicate` without reapplying the event. Reusing an event ID for a
different payload returns `409`. Reports are applied in arrival order, so
devices should retry pending reports in order. Check-in history is deleted
when the device is deleted; rolling back migration 010 also removes this
history and all check-in verifiers.
Device list filters can be combined; `project_id` and `project_name` are mutually exclusive, as are `target_id` and `target_name`.

### REST API user-device assignments

A user-device assignment grants a user permission to operate a device, with an optional expiry timestamp. Endpoints that identify an existing assignment (`GET`, `PATCH`, `DELETE`) do so via query parameters, since the resource has no single numeric ID: exactly one of `userid`/`username` must identify the user, and exactly one of `devid`/`devuuid` must identify the device.

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/v1/userdevices` | Create an assignment. JSON body identifies the user via `user_id` or `username` (exactly one), and the device via `device_id` or `device_uuid` (exactly one). Optional field: `expires_at` (ISO 8601 timestamp). |
| `GET` | `/api/v1/userdevices?userid=<id>\|username=<name>&devid=<id>\|devuuid=<uuid>` | Get an assignment. |
| `GET` | `/api/v1/userdevices/expiration?userid=<id>\|username=<name>&devid=<id>\|devuuid=<uuid>` | Report `{"user_id", "device_id", "expired"}` for an assignment. |
| `PATCH` | `/api/v1/userdevices?userid=<id>\|username=<name>&devid=<id>\|devuuid=<uuid>` | Set or clear the assignment's expiry. JSON body: `{"expires_at": "..."}`. Omitting `expires_at` (or setting it to `null`) removes the existing expiry. |
| `DELETE` | `/api/v1/userdevices?userid=<id>\|username=<name>&devid=<id>\|devuuid=<uuid>` | Delete an assignment. |

Example:

```bash
curl -X POST http://localhost:8070/api/v1/userdevices \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","device_uuid":"11111111-2222-4333-8444-555555666666","expires_at":"2026-09-18T12:30:00+00:00"}'
```

### REST API firmware

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/firmware?state=enabled\|disabled` | List firmware, optionally filtered by state. |
| `GET` | `/api/v1/firmware?project_id=<id>` | Filter firmware by project ID. |
| `GET` | `/api/v1/firmware?project_name=<name>` | Filter firmware by project name. Cannot be combined with `project_id`. |
| `GET` | `/api/v1/firmware?target_id=<id>\|target_name=<name>` | Filter firmware by target ID or name. These parameters cannot be combined. |
| `GET` | `/api/v1/firmware?channel=<stable\|beta\|dev>` | Filter firmware by channel. |
| `POST` | `/api/v1/firmware` | Upload firmware using `multipart/form-data`. Required fields: `file`, `project_id`, `version`. Optional fields: `target_id`, `channel`, `release_notes`. |
| `GET` | `/api/v1/firmware/<id>` | Get firmware metadata. |
| `PATCH` | `/api/v1/firmware/<id>` | Update one or more of `version`, `release_notes`, `channel`, and `target_id`. |
| `DELETE` | `/api/v1/firmware/<id>` | Delete the firmware database record and image file. |
| `GET` | `/api/v1/firmware/<id>/download` | Download the firmware image as an attachment. |

Supported firmware channels are `stable`, `beta`, and `dev`. If `target_id` or `channel` is omitted during upload, the defaults are `Not defined` and `stable` respectively. Firmware filenames must pass the server's filename validation.
Versions supplied when uploading firmware or updating its metadata must be valid
PEP 440 versions understood by `packaging.version`; invalid versions return `400`.

Example upload:

```bash
curl -X POST http://localhost:8070/api/v1/firmware \
  -F "file=@firmware_v1.bin" \
  -F "project_id=1" \
  -F "version=1.0.0" \
  -F "channel=stable" \
  -F "release_notes=Initial release"
```

### REST API errors

API errors are returned as JSON with a consistent envelope:

```json
{
  "error": {
    "code": 404,
    "message": "Device id=999 not found"
  }
}
```

HTTP errors such as `400`, `404`, `405`, and `409` use their corresponding status code. Unexpected API failures return `500` and the message `Internal server error`.

## Favicon

The server automatically serves ```/favicon.ico``` from the ```www/``` directory if present.
Browsers usually cache this file, so it will only be requested once. Devices initiating OTA do not request ```favicon.ico```.

### Example OTA Firmware URL

With token
```bash
https://mycompany.com/firmware?token=<JWT>
```

Without token
```bash
https://mycompany.com/firmware
```

## Testing

Run the whole test suite from the project environment:

```bash
python -m pytest tests
```

Tests that need a real MySQL or PostgreSQL server are **skipped** unless the environment variables below are set. Without them the rest of the suite runs normally against SQLite and fakes.

> ⚠️ Use dedicated test databases only. MySQL tests **drop every table** in the test database before and after each test. The MySQL fixture refuses to run unless the database name ends with `_test`.

### MySQL

Tests: `tests/core/test_mysql_delete.py`, `tests/core/test_mysql_pool.py` (the connection-pool exhaustion test), and SSL tests in `tests/core/test_db_ssl.py`. Requires the `mysql-connector-python` package.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `OTA_TEST_MYSQL_HOST` | yes | – | MySQL server host |
| `OTA_TEST_MYSQL_PORT` | no | `3306` | MySQL server port |
| `OTA_TEST_MYSQL_DB` | yes | – | Test database name; must end with `_test` (e.g. `ota_test`) |
| `OTA_TEST_MYSQL_USER` | yes | – | User with full rights on the test database |
| `OTA_TEST_MYSQL_PASSWORD` | yes | – | Password of that user |
| `OTA_TEST_MYSQL_SSL_MODE` | no | `disabled` | Abstract SSL mode (`prefer`, `required`, `verify_ca`, `verify_full`) |
| `OTA_TEST_MYSQL_SSL_CA` | no | – | Path to CA root certificate file (e.g. `certsd/ca_cert.pem`) |
| `OTA_TEST_MYSQL_SSL_CERT` | no | – | Path to client certificate file (e.g. `certsd/client_cert.pem`) |
| `OTA_TEST_MYSQL_SSL_KEY` | no | – | Path to client private key file (e.g. `certsd/client_key.pem`) |

### PostgreSQL

Tests: `tests/core/test_postgres_service.py` and SSL tests in `tests/core/test_db_ssl.py`. Requires the `psycopg` and `psycopg_pool` packages (the whole module is imported by the PostgreSQL service, so collecting tests fails without them).

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `OTA_TEST_PG_HOST` | yes | – | PostgreSQL server host |
| `OTA_TEST_PG_PORT` | no | `5432` | PostgreSQL server port |
| `OTA_TEST_PG_DB` | yes | – | Test database name |
| `OTA_TEST_PG_USER` | yes | – | User allowed to create and drop schemas |
| `OTA_TEST_PG_PASSWORD` | yes | – | Password of that user |
| `OTA_TEST_PG_SSL_MODE` | no | `disabled` | Abstract SSL mode (`prefer`, `required`, `verify_ca`, `verify_full`) |
| `OTA_TEST_PG_SSL_CA` | no | – | Path to CA root certificate file (e.g. `certsd/ca_cert.pem`) |
| `OTA_TEST_PG_SSL_CERT` | no | – | Path to client certificate file (e.g. `certsd/client_cert.pem`) |
| `OTA_TEST_PG_SSL_KEY` | no | – | Path to client private key file (e.g. `certsd/client_key.pem`) |

Each PostgreSQL test runs in its own temporary schema, which is dropped afterwards, so other data in the database is not touched.

### Examples (PowerShell)

MySQL:

```powershell
$env:OTA_TEST_MYSQL_HOST = "localhost"
$env:OTA_TEST_MYSQL_DB = "ota_test"
$env:OTA_TEST_MYSQL_USER = "ota_user"
$env:OTA_TEST_MYSQL_PASSWORD = "<password>"
python -m pytest tests/core/test_mysql_delete.py tests/core/test_mysql_pool.py
```

PostgreSQL:

```powershell
$env:OTA_TEST_PG_HOST = "localhost"
$env:OTA_TEST_PG_DB = "ota_test"
$env:OTA_TEST_PG_USER = "ota_user"
$env:OTA_TEST_PG_PASSWORD = "<password>"
python -m pytest tests/core/test_postgres_service.py
```

On Linux/macOS use `export OTA_TEST_MYSQL_HOST=localhost` etc. Do not commit credentials; set them in your shell or CI secrets.

## Code Quality and Static Analysis

This project uses **static analysis** tools to ensure consistent, clean, and type-safe Python code.
All tools are fully integrated with **Poetry**, so they can be run directly from the project environment.

---

### 🧠 Type Checking with `mypy`

[`mypy`](https://mypy.readthedocs.io/) performs **static type checking** for Python.
It validates type hints, detects inconsistencies, and helps prevent many runtime errors.

**Configuration** is defined in `pyproject.toml` under the `[tool.mypy]` section.

Example configuration:
```toml
[tool.mypy]
python_version = "3.13"
warn_return_any = true
warn_unused_ignores = true
disallow_untyped_defs = true
strict_optional = true
check_untyped_defs = true
show_error_codes = true
pretty = true

[[tool.mypy.overrides]]
module = ["tests.*"]
ignore_errors = true
```
See `mypy` sections in `pyproject.toml` too.

Usage:

```bash
poetry run mypy --strict
```

✅ Good practice:

* Always include type hints for all function parameters and return types.
* Use `dict[str, Any]` instead of `Dict` for new code.
* Use `Optional[T]` or `T | None` for nullable types.

### 🧹 Code Linting with pylint

`pylint` checks for `style, formatting, and common logic issues`.
It enforces coding conventions (PEP 8) and helps maintain consistent quality across the project.

`Configuration` is defined in `pyproject.toml` under `[tool.pylint]`.

Example configuration:

```toml
[tool.pylint.'MESSAGES CONTROL']
disable = [
    "missing-module-docstring",
    "missing-class-docstring",
    "missing-function-docstring"
]

[tool.pylint.BASIC]
good-names = ["i", "j", "k", "x", "y", "z", "cfg"]

[tool.pylint.FORMAT]
max-line-length = 100
```

**Usage:**

```bash
poetry run pylint src/ota_http_server
```

✅ **Good practice:**

* Fix reported warnings progressively — not everything needs to be perfect at once.
* Use clear variable names and keep functions small and focused.
* Disable specific warnings sparingly, using inline comments (e.g. `# pylint: disable=too-many-locals`).

🧩 **Integration Tips**

* Both tools can run in `CI/CD pipelines` or `pre-commit hooks` to automatically enforce quality.
* You can run both together:

```bash
poetry run mypy --strict && poetry run pylint src/ota_http_server
```

* For local development, most editors (including `VS Code`) support real-time integration with both `mypy` and `pylint`.

⚙️ **Why This Matters**

These tools teach and enforce good engineering habits:

* `mypy` helps think in `types and contracts`
* `pylint` promotes `clarity and maintainability`
* Combined, they create a foundation for `professional, production-ready Python`

🧭 This project intentionally includes both tools so that it presents practices for structuring, typing, and linting real-world Python code.

### 🧩 `mypy` vs `pylint` — Comparison Overview

| Feature / Aspect                     | 🧠 **mypy**                                            | 🧹 **pylint**                                             |
|-------------------------------------|--------------------------------------------------------|-----------------------------------------------------------|
| **Main Purpose**                    | Static **type checking**                              | Static **code style and logic checking**                  |
| **Focus**                           | Type correctness, annotations, consistency             | Code quality, readability, and common mistakes            |
| **Analyzes**                        | Type hints (`int`, `str`, `dict[str, Any]`, etc.)      | Code structure, naming, formatting, and logic patterns    |
| **Detects Issues Like**             | - Type mismatches<br>- Missing return types<br>- Invalid assignments | - Unused variables<br>- Bad naming<br>- Missing docstrings<br>- Complex functions |
| **Driven by**                       | Type annotations (`PEP 484`, `PEP 561`)                | PEP 8 style guide and internal rules                      |
| **Requires Type Hints**             | ✅ Yes — essential for accurate checking               | ⚙️ No — works even without type hints                     |
| **Output Example**                  | `error: Incompatible types in assignment`              | `warning: Unused variable 'temp'`                         |
| **Configuration Section**           | `[tool.mypy]`                                          | `[tool.pylint]`                                           |
| **Strict Mode Available**           | ✅ `--strict`                                           | ⚙️ Configurable rules via disable/enable lists             |
| **Integration with Editors**        | Excellent (VS Code, PyCharm, etc.)                     | Excellent (VS Code, PyCharm, etc.)                        |
| **When to Use**                     | To **validate type correctness** before runtime        | To **enforce coding standards** and catch bad patterns    |
| **Example Command**                 | `poetry run mypy --strict`                             | `poetry run pylint src/ota_http_server`                   |
| **Typical Output Tone**             | Precise and technical                                  | Descriptive and advisory                                  |
| **Teaches You**                     | Thinking in **data types and contracts**               | Writing **clean, maintainable Python code**               |
| **Recommended Usage**               | Always run before linting                              | Run after mypy to check code style and structure           |

---

### ✅ Summary

- **Use `mypy`** to ensure your types and interfaces are correct.
- **Use `pylint`** to ensure your code is clean, readable, and follows conventions.
- Together, they form a **complete quality gate** for professional Python development.
