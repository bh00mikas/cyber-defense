import sqlite3
from datetime import datetime

DATABASE = "ssh_defender.db"


def initialize_database():
    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            username TEXT,
            attempts INTEGER,
            severity TEXT,
            action TEXT,
            ban_duration INTEGER
        )
    """)

    connection.commit()
    connection.close()


def log_incident(
    source_ip,
    username,
    attempts,
    severity,
    action,
    ban_duration
):
    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO incidents (
            timestamp,
            source_ip,
            username,
            attempts,
            severity,
            action,
            ban_duration
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().isoformat(),
        source_ip,
        username,
        attempts,
        severity,
        action,
        ban_duration
    ))

    connection.commit()
    connection.close()


def get_incidents():
    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            timestamp,
            source_ip,
            username,
            attempts,
            severity,
            action,
            ban_duration
        FROM incidents
        ORDER BY id DESC
    """)

    incidents = cursor.fetchall()

    connection.close()

    return incidents


if __name__ == "__main__":
    initialize_database()
    print("[+] Database initialized successfully")
