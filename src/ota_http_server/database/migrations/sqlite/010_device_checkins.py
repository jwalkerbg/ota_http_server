import sqlite3

from ota_http_server.database.migrations.migration import Migration


class Migration_010(Migration):
    version = 10
    description = "Add device credentials and check-in history"

    def up(self, conn: sqlite3.Connection) -> None:
        conn.execute("ALTER TABLE devices ADD COLUMN credential_hash TEXT")
        conn.execute("CREATE UNIQUE INDEX idx_device_credential ON devices(credential_hash)")
        conn.execute("""
            CREATE TABLE device_checkins (
                device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                event_id TEXT NOT NULL,
                current_version TEXT NOT NULL,
                health TEXT NOT NULL,
                target_version TEXT,
                result TEXT,
                received_at TEXT NOT NULL,
                PRIMARY KEY (device_id, event_id)
            )
        """)

    def down(self, conn: sqlite3.Connection) -> None:
        conn.execute("DROP TABLE device_checkins")
        conn.execute("DROP INDEX idx_device_credential")
        conn.execute("ALTER TABLE devices DROP COLUMN credential_hash")


migration = Migration_010()
