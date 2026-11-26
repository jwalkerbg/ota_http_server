from typing import Any

from ota_http_server.database.migrations.migration import Migration


class Migration_010(Migration):
    version = 10
    description = "Add device credentials and check-in history"

    def up(self, conn: Any) -> None:
        conn.execute("ALTER TABLE devices ADD COLUMN credential_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL")
        conn.execute("CREATE UNIQUE INDEX idx_device_credential ON devices(credential_hash)")
        conn.execute("""
            CREATE TABLE device_checkins (
                device_id BIGINT NOT NULL,
                event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                current_version VARCHAR(255) NOT NULL,
                health VARCHAR(16) NOT NULL,
                target_version VARCHAR(255),
                result VARCHAR(16),
                received_at TIMESTAMP(6) NOT NULL,
                PRIMARY KEY (device_id, event_id),
                FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
            )
        """)

    def down(self, conn: Any) -> None:
        conn.execute("DROP TABLE device_checkins")
        conn.execute("DROP INDEX idx_device_credential ON devices")
        conn.execute("ALTER TABLE devices DROP COLUMN credential_hash")


migration = Migration_010()
