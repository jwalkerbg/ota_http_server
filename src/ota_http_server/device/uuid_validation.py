from uuid import UUID


class InvalidDeviceUUID(ValueError):
    """A device identifier is not a valid UUIDv4."""


def validate_device_uuid(value: str) -> None:
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidDeviceUUID(f"Invalid device UUID {value!r}: expected a UUIDv4") from exc
    if parsed.version != 4:
        raise InvalidDeviceUUID(f"Invalid device UUID {value!r}: expected a UUIDv4")
