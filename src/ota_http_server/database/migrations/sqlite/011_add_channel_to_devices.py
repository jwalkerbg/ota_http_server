import sqlite3

from ota_http_server.database.migrations.migration import Migration


class Migration_011(Migration):
    version = 11
    description = "Add channel field to devices table"

    def up(self, conn: sqlite3.Connection) -> None:
        conn.execute("""
            ALTER TABLE devices ADD COLUMN channel TEXT NOT NULL DEFAULT 'stable'
        """)

    def down(self, conn: sqlite3.Connection) -> None:
        conn.execute("""
            ALTER TABLE devices DROP COLUMN channel
        """)


migration = Migration_011()
