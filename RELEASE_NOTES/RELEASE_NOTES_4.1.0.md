# Release Notes - Version 4.1.0

## Overview

Version 4.1.0 adds authenticated device check-ins, device firmware channels,
rollout visibility, user name and country search, and stricter validation.
It also updates the architecture documentation and database test utilities.

**Included commits:** `62cd509eabdf399b6ffbd64443af0702cf3d676c`
through `90415a732c5fbd999d30b354ae1847aa4110710a`, inclusive.

## New Features

### Device Credentials and Check-ins (RT #471)

- Device creation issues a check-in credential; administrators can issue a new
  credential for an existing device. Issuing a replacement invalidates the
  previous credential. The secret is shown once and only its verifier is stored.
- Devices can report their running version, health and optional update result
  through `POST /api/v1/ota/check-in`. Authorized users can retrieve check-in
  history through `GET /api/v1/devices/<id>/check-ins`.
- An event ID supports safe retries: the same event and payload are treated as
  a duplicate; reusing the ID with different data returns a conflict.

### Device Firmware Channels (RT #473, #475)

- Devices have a `stable`, `beta` or `dev` channel. Existing devices and new
  devices without an explicit channel default to `stable`.
- The CLI provides `device set-channel`; the REST API supports setting the
  channel on device creation and update.
- A `latest` firmware request selects the highest active version matching the
  device's project, target and channel. Explicit-version requests are not
  filtered by device channel.

### Rollout Visibility (RT #475)

- Added `device rollout-status --pid <id>` and
  `device rollout-status --name <project-name>`, plus
  `GET /api/v1/devices/rollout-status` with either `project_id` or `project_name`.
- Reports include enabled and disabled devices, version status (`current`,
  `behind`, `ahead` or `unknown`), last check-in, health, latest update result,
  and summary counts. Version status compares the reported version with the
  highest active firmware for the device's project, target and channel.
- Staleness is independent of version status and defaults to more than 14 days
  since the last check-in, using the `DEVICE_STALE_AFTER_DAYS` constant. A
  never-seen device has unknown staleness. A stale report does not prove that a
  device is offline.
- The report is informational; it does not schedule, initiate or enforce
  firmware rollouts.

### User Name and Country (RT #361)

- Added optional user name and country fields across the CLI, REST API and
  database backends, with combined search filters.
- Country input accepts ISO 3166-1 alpha-2 or alpha-3 codes and stores the
  uppercase alpha-2 form.

## Validation and Other Improvements

- New device registrations require a valid UUIDv4. Existing identifiers are
  unchanged, and accepted UUID text is stored as supplied (RT #477).
- Firmware versions supplied during upload or metadata update must be valid
  PEP 440 versions; the original version string is retained (RT #475).
- Firmware channel definitions were consolidated (RT #473).
- Updated the architecture diagram to show database storage (RT #474).
- Updated database connection test utilities and example test configuration
  (RT #461, #471).

## Upgrade Notes

1. Back up the database and apply pending migrations using
   `ota_http_server db migrate`. Migrations 009, 010 and 011 add user fields,
   device credentials and check-in history, and device channels respectively,
   for SQLite, MySQL and PostgreSQL.
2. Existing devices do not automatically receive check-in credentials. Issue
   credentials and securely provision them to devices that will check in.
   Rolling back migration 010 removes check-in history and verifiers.
3. Review devices that should not use the default `stable` channel. The
   channel affects subsequent `latest` downloads.
4. Update integrations that register devices or upload or edit firmware to
   provide valid UUIDv4 identifiers and PEP 440 versions. Existing device
   identifiers are not rewritten. Invalid existing firmware metadata can cause
   a `latest` request to fail when that metadata matches the request.

## Included Commits

| Hash | Date | Author | Description |
| --- | --- | --- | --- |
| 62cd509 | 2026-11-12 | imc | RT #461: Moved to version 4.1.0 |
| 70720ea | 2026-11-12 | imc | RT #361: Add user name and country search |
| e8b0f45 | 2026-11-12 | imc | RT #461: Updated database server IP addresses |
| 045ac6e | 2026-11-12 | imc | RT #461: Added database connection test scripts |
| 793ce79 | 2026-11-26 | imc | RT #471: Add device credentials and check-ins |
| 88c59a6 | 2026-11-26 | imc | RT #471: Added ports and set static IPs |
| 358d464 | 2026-11-26 | imc | Added release notes for version 4.0.0 |
| 2a23d58 | 2026-11-29 | imc | RT #473: Consolidate firmware channel definitions |
| 2d282ae | 2026-11-29 | imc | Updated README documentation |
| 5df1378 | 2026-11-30 | imc | RT #474: Update architecture diagram with database storage |
| 328c3d6 | 2026-11-30 | imc | RT #475: Add device firmware update channels |
| 6840f6f | 2026-11-30 | imc | RT #475: Fix PostgreSQL device channel migration |
| 0c6c821 | 2026-11-30 | imc | RT #475: Document device firmware channels |
| 82bd401 | 2026-12-02 | imc | RT #475: Add device channel CLI support |
| f7c74c1 | 2026-12-02 | imc | RT #475: Validate firmware versions |
| 9848e5b | 2026-12-10 | imc | RT #475: Add device rollout status command |
| 8d095d2 | 2026-12-10 | imc | RT #477: Validate device UUIDv4 on registration |
| 34bb082 | 2026-12-11 | imc | RT #475: Define device stale threshold constant |
| 90415a7 | 2026-12-11 | imc | RT #475: Add rollout status REST API |

**Total commits:** 19

**Commit period:** November 12-December 11, 2026
