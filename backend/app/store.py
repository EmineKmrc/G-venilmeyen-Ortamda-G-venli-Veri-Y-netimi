import sqlite3
from pathlib import Path

from app.config import settings


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(settings.sqlite_db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    db_path = Path(settings.sqlite_db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                public_key_pem TEXT NOT NULL,
                private_key_pem TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS secure_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_username TEXT NOT NULL,
                label TEXT NOT NULL,
                encrypted_key_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                signature_b64 TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(owner_username) REFERENCES users(username)
            );
            """
        )


def create_user(
    username: str,
    email: str,
    password_hash: str,
    public_key_pem: str,
    private_key_pem: str,
) -> bool:
    try:
        with _connect() as conn:
            conn.execute(
                """
                INSERT INTO users (username, email, password_hash, public_key_pem, private_key_pem)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, email, password_hash, public_key_pem, private_key_pem),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def get_user_by_username(username: str) -> sqlite3.Row | None:
    with _connect() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def insert_secure_record(
    owner_username: str,
    label: str,
    encrypted_key_b64: str,
    ciphertext_b64: str,
    nonce_b64: str,
    payload_hash: str,
    signature_b64: str,
) -> int:
    with _connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO secure_records
            (owner_username, label, encrypted_key_b64, ciphertext_b64, nonce_b64, payload_hash, signature_b64)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (owner_username, label, encrypted_key_b64, ciphertext_b64, nonce_b64, payload_hash, signature_b64),
        )
        return int(cursor.lastrowid)


def list_secure_records(owner_username: str) -> list[sqlite3.Row]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, owner_username, label, payload_hash, signature_b64, created_at
            FROM secure_records
            WHERE owner_username = ?
            ORDER BY id DESC
            """,
            (owner_username,),
        ).fetchall()
        return list(rows)


def get_secure_record(record_id: int, owner_username: str) -> sqlite3.Row | None:
    with _connect() as conn:
        return conn.execute(
            """
            SELECT *
            FROM secure_records
            WHERE id = ? AND owner_username = ?
            """,
            (record_id, owner_username),
        ).fetchone()
