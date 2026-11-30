import mysql.connector
import mysql.connector.errors

from ota_http_server.database.migrations.migration import Migration


class Migration_011(Migration):
    version = 11
    description = "Add channel field to devices table"

    def up(self, conn) -> None:
        conn.execute("""
            ALTER TABLE devices ADD COLUMN channel VARCHAR(50) NOT NULL DEFAULT 'stable'
        """)

    def down(self, conn) -> None:
        conn.execute("""
            ALTER TABLE devices DROP COLUMN channel
        """)


migration = Migration_011()
