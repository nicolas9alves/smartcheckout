"""Quem pode fazer o quê: visitante, terminal do caixa, ESP32 e administrador."""
import pytest
from conftest import CPF, login


@pytest.mark.parametrize("metodo, url", [
    ("get", f"/api/customer/{CPF}"),
    ("get", "/api/cart"),
    ("get", "/api/scan/latest"),
    ("post", "/api/cart/clear"),
    ("post", "/api/checkout"),
    ("post", "/api/customers"),
    ("post", "/api/checkout/pix/start"),
    ("post", "/api/checkout/stripe/start"),
    ("post", "/api/admin-card/login"),
])
def test_visitante_nao_usa_api_do_caixa(visitante, metodo, url):
    assert getattr(visitante, metodo)(url).status_code == 403


def test_visitante_nao_ve_comprovante_de_outra_pessoa(visitante, terminal, ler_tag):
    ler_tag()
    venda = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"}).get_json()
    url = f"/receipt/{venda['sale_id']}"
    assert "Maria Teste" not in visitante.get(url).get_data(as_text=True)
    assert "Maria Teste" in terminal.get(url).get_data(as_text=True)


def test_terminal_consulta_cliente(terminal):
    assert terminal.get(f"/api/customer/{CPF}").get_json()["name"] == "Maria Teste"


def test_sair_do_painel_mantem_o_terminal_mas_nao_o_admin(terminal):
    assert terminal.get("/api/cart").status_code == 200
    assert terminal.get("/admin").status_code == 302


def test_login_sem_marcar_terminal_nao_ativa_o_navegador(visitante):
    login(visitante)
    visitante.get("/admin/logout")
    assert visitante.get("/api/cart").status_code == 403


@pytest.mark.parametrize("rota", ["/api/scan", "/api/device/heartbeat"])
def test_esp32_precisa_do_token(visitante, rota):
    assert visitante.post(rota, json={"uid": "AABBCCDD"}).status_code == 401
    errado = {"Authorization": "Bearer errado"}
    assert visitante.post(rota, json={"uid": "AABBCCDD"}, headers=errado).status_code == 401


@pytest.fixture
def cartao_gerente(banco):
    banco.execute("INSERT INTO admin_cards (uid, label) VALUES ('CAFE0001', 'Gerente')")
    banco.commit()
    return "CAFE0001"


def test_cartao_do_gerente_abre_o_painel_uma_vez(terminal, ler_tag, cartao_gerente):
    evento = ler_tag(cartao_gerente).get_json()["event_id"]
    assert terminal.post("/api/admin-card/login", json={"event_id": evento}).status_code == 200
    assert terminal.get("/admin").status_code == 200
    assert terminal.post("/api/admin-card/login", json={"event_id": evento}).status_code == 403


def test_leitura_do_cartao_expira(terminal, ler_tag, cartao_gerente, banco):
    evento = ler_tag(cartao_gerente).get_json()["event_id"]
    banco.execute("UPDATE scan_events SET created_at=datetime('now', '-60 seconds') WHERE id=?", (evento,))
    banco.commit()
    assert terminal.post("/api/admin-card/login", json={"event_id": evento}).status_code == 403


def test_terminal_sem_sinal_aparece_offline(banco):
    from app import get_device_status
    banco.execute("UPDATE device_status SET last_seen=datetime('now', '-60 seconds')")
    assert get_device_status(banco)["online"] is False
    banco.execute("UPDATE device_status SET last_seen=datetime('now')")
    assert get_device_status(banco)["online"] is True


def test_login_bloqueia_apos_muitas_tentativas(visitante):
    for _ in range(6):
        login(visitante, password="errada")
    assert login(visitante).status_code == 429


def test_acao_admin_sem_csrf_e_recusada(terminal):
    login(terminal)
    assert terminal.post("/admin/payments", data={}).status_code == 400


def test_senha_nova_curta_e_recusada(visitante, banco):
    from conftest import ADMIN_PASSWORD
    login(visitante)
    with visitante.session_transaction() as s:
        csrf = s["_csrf_token"]
    antes = banco.execute("SELECT password_hash FROM admin_users").fetchone()[0]
    visitante.post("/admin/change-password", data={
        "_csrf_token": csrf, "current_password": ADMIN_PASSWORD,
        "new_password": "curta", "confirm_password": "curta",
    })
    assert banco.execute("SELECT password_hash FROM admin_users").fetchone()[0] == antes


def test_webhook_stripe_sem_segredo_nao_processa(visitante):
    assert visitante.post("/api/stripe/webhook", data=b"{}").status_code == 503
