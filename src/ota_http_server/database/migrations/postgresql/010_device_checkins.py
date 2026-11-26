from typing import Any

from ota_http_server.database.migrations.migration import Migration


class Migration_010(Migration):
    version = 10
    description = "Add device credentials and check-in history"

    def up(self, conn: Any) -> None:
        conn.execute("ALTER TABLE devices ADD COLUMN credential_hash VARCHAR(64)")
        conn.execute("CREATE UNIQUE INDEX idx_device_credential ON devices(credential_hash)")
        conn.execute("""
            CREATE TABLE device_checkins (
                device_id BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                event_id VARCHAR(36) NOT NULL,
                current_version VARCHAR(255) NOT NULL,
                health VARCHAR(16) NOT NULL,
                target_version VARCHAR(255),
                result VARCHAR(16),
                received_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (device_id, event_id)
            )
        """)

    def down(self, conn: Any) -> None:
        conn.execute("DROP TABLE device_checkins")
        conn.execute("DROP INDEX idx_device_credential")
        conn.execute("ALTER TABLE devices DROP COLUMN credential_hash")


migration = Migration_010()
