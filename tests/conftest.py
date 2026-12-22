import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

import pytest

ADMIN_PASSWORD = "senha-de-teste-123"
DEVICE_TOKEN = "token-do-terminal-de-teste"

# app.py lê o ambiente e cria o banco na importação, então isto vem antes dela.
os.environ.update(
    APP_ENV="development",
    DATABASE_PATH=str(Path(tempfile.mkdtemp()) / "teste.db"),
    FLASK_SECRET_KEY="x" * 32,
    ADMIN_USERNAME="admin",
    ADMIN_INITIAL_PASSWORD=ADMIN_PASSWORD,
    ESP32_DEVICE_TOKEN=DEVICE_TOKEN,
    STRIPE_SECRET_KEY="",
    STRIPE_WEBHOOK_SECRET="",
)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as app_module  # noqa: E402
from database import get_db  # noqa: E402

CPF = "12345678909"

BANCO_INICIAL = sqlite3.connect(":memory:")
with closing(get_db()) as _conn:
    _conn.backup(BANCO_INICIAL)


@pytest.fixture(autouse=True)
def banco():
    """Banco novo por teste, com um produto (3 em estoque) e um cliente."""
    conn = get_db()
    BANCO_INICIAL.backup(conn)
    app_module._LOGIN_ATTEMPTS.clear()
    conn.execute(
        "INSERT INTO products (id, tag_uid, name, price, stock) VALUES (1, 'AABBCCDD', 'Camisa', 79.90, 3)"
    )
    conn.execute("INSERT INTO customers (cpf, name) VALUES (?, 'Maria Teste')", (CPF,))
    conn.commit()
    yield conn
    conn.close()


def login(client, **extra):
    client.get("/admin/login")
    with client.session_transaction() as s:
        token = s["_csrf_token"]
    return client.post(
        "/admin/login",
        data={"username": "admin", "password": ADMIN_PASSWORD, "_csrf_token": token, **extra},
    )


@pytest.fixture
def visitante():
    """Navegador qualquer da internet, sem login."""
    return app_module.app.test_client()


@pytest.fixture
def terminal():
    """Navegador do caixa: ativado por um admin, que depois saiu do painel."""
    client = app_module.app.test_client()
    login(client, terminal="on")
    client.get("/admin/logout")
    return client


@pytest.fixture
def ler_tag(visitante):
    """Simula o ESP32 enviando a leitura de uma tag."""
    def _ler(uid="AABBCCDD", token=DEVICE_TOKEN):
        return visitante.post(
            "/api/scan", json={"uid": uid}, headers={"Authorization": f"Bearer {token}"}
        )
    return _ler
