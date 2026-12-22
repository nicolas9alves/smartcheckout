"""
Smart Checkout RFID - acesso ao SQLite em desenvolvimento/produção.

Em produção, defina DATABASE_PATH para um diretório persistente do host
(ex.: /data/checkout.db em um volume). O banco NÃO deve ser versionado no Git.
"""
import os
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "checkout.db"))).expanduser()
SCHEMA_PATH = BASE_DIR / "schema.sql"


def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db():
    """Cria/migra o banco e cria o primeiro admin somente via variáveis de ambiente."""
    conn = get_db()
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        conn.executescript(f.read())

    def ensure_column(table, column, definition):
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    ensure_column("sales", "status", "TEXT NOT NULL DEFAULT 'completed'")
    ensure_column("sales", "canceled_at", "TIMESTAMP")
    ensure_column("sales", "cancellation_reason", "TEXT")
    ensure_column("app_settings", "maintenance_mode", "INTEGER NOT NULL DEFAULT 0")
    conn.commit()

    admin = conn.execute("SELECT id FROM admin_users LIMIT 1").fetchone()
    if admin is None:
        username = os.getenv("ADMIN_USERNAME", "").strip()
        password = os.getenv("ADMIN_INITIAL_PASSWORD", "")
        if not username or not password:
            conn.close()
            raise RuntimeError(
                "Banco sem administrador. Configure ADMIN_USERNAME e "
                "ADMIN_INITIAL_PASSWORD nas variáveis de ambiente do servidor."
            )
        if len(password) < 12:
            conn.close()
            raise RuntimeError("ADMIN_INITIAL_PASSWORD deve ter pelo menos 12 caracteres.")
        conn.execute(
            "INSERT INTO admin_users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password)),
        )
        conn.commit()
        print(">> Administrador inicial criado a partir das variáveis de ambiente.")

    conn.close()


if __name__ == "__main__":
    init_db()
    print("Banco inicializado em:", DB_PATH)
