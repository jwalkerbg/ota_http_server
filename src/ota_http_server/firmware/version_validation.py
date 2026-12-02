from packaging.version import InvalidVersion, Version


def validate_firmware_version(version: str) -> None:
    try:
        Version(version)
    except InvalidVersion as exc:
        raise ValueError(f"Invalid firmware version {version!r}: expected a PEP 440 version") from exc
