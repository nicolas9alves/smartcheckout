"""Fluxo de compra: leitura RFID, carrinho, pagamento, estoque e cancelamento."""
from conftest import CPF, login


def estoque(banco):
    return banco.execute("SELECT stock FROM products WHERE id=1").fetchone()["stock"]


def vendas(banco):
    return banco.execute("SELECT COUNT(*) n FROM sales").fetchone()["n"]


def test_tag_entra_no_carrinho(terminal, ler_tag):
    assert ler_tag().status_code == 200
    ler_tag()
    carrinho = terminal.get("/api/cart").get_json()
    assert carrinho["items"][0]["quantity"] == 2
    assert carrinho["total"] == 159.80


def test_tag_desconhecida_e_recusada(ler_tag):
    assert ler_tag("FFFFFFFF").status_code == 404


def test_nao_passa_do_estoque(ler_tag):
    for _ in range(3):
        assert ler_tag().status_code == 200
    assert ler_tag().status_code == 409


def test_compra_baixa_estoque_e_esvazia_carrinho(terminal, ler_tag, banco):
    ler_tag()
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"})
    assert resp.status_code == 200
    assert estoque(banco) == 2
    assert terminal.get("/api/cart").get_json()["items"] == []
    mov = banco.execute("SELECT * FROM inventory_movements").fetchone()
    assert (mov["movement_type"], mov["quantity_change"], mov["stock_after"]) == ("sale", -1, 2)


def test_carrinho_vazio_nao_vende(terminal, banco):
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"})
    assert resp.status_code == 400
    assert vendas(banco) == 0


def test_cliente_sem_cadastro_nao_compra(terminal, ler_tag, banco):
    ler_tag()
    resp = terminal.post("/api/checkout", json={"cpf": "99999999999", "payment_method": "dinheiro"})
    assert resp.status_code == 400
    assert vendas(banco) == 0


def test_produto_repetido_no_carrinho_nao_deixa_estoque_negativo(terminal, banco):
    banco.executemany("INSERT INTO cart_items (product_id, quantity) VALUES (1, ?)", [(2,), (2,)])
    banco.commit()
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"})
    assert resp.status_code == 400
    assert vendas(banco) == 0
    assert estoque(banco) == 3


def test_estoque_insuficiente_desfaz_a_venda_inteira(terminal, ler_tag, banco):
    ler_tag()
    banco.execute("UPDATE products SET stock=0 WHERE id=1")
    banco.commit()
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"})
    assert resp.status_code == 400
    assert vendas(banco) == 0
    assert len(terminal.get("/api/cart").get_json()["items"]) == 1


def test_manutencao_bloqueia_produto_e_compra(terminal, ler_tag, banco):
    ler_tag()
    banco.execute("UPDATE app_settings SET maintenance_mode=1")
    banco.commit()
    assert ler_tag().status_code == 423
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"})
    assert resp.status_code == 423


def test_cartao_so_passa_direto_na_simulacao(terminal, ler_tag, banco):
    """Fora da simulação, cartão precisa passar pelo Stripe."""
    banco.execute("UPDATE payment_settings SET simulation_mode=0")
    banco.commit()
    ler_tag()
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "credito"})
    assert resp.status_code == 409
    assert vendas(banco) == 0


def test_metodo_inexistente_e_recusado(terminal, ler_tag, banco):
    ler_tag()
    resp = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "gratis"})
    assert resp.status_code == 409
    assert vendas(banco) == 0


def iniciar_pix(terminal):
    return terminal.post("/api/checkout/pix/start", json={"cpf": CPF}).get_json()["token"]


def test_pix_simulado_do_qr_a_venda(terminal, visitante, ler_tag, banco):
    ler_tag()
    token = iniciar_pix(terminal)
    assert terminal.post(f"/api/checkout/pix/{token}/finalize").status_code == 409  # ainda pendente
    assert visitante.get(f"/pagar/{token}").status_code == 200  # celular do cliente
    visitante.post(f"/api/checkout/pix/{token}/confirm")
    assert terminal.post(f"/api/checkout/pix/{token}/finalize").status_code == 200
    assert estoque(banco) == 2


def test_pix_nao_finaliza_duas_vezes(terminal, ler_tag, banco):
    ler_tag()
    token = iniciar_pix(terminal)
    terminal.post(f"/api/checkout/pix/{token}/confirm")
    terminal.post(f"/api/checkout/pix/{token}/finalize")
    ler_tag()
    assert terminal.post(f"/api/checkout/pix/{token}/finalize").status_code == 409
    assert vendas(banco) == 1


def test_pix_recusa_carrinho_alterado_depois_do_qr(terminal, ler_tag, banco):
    """Paga 1 item, adiciona outro e tenta levar os 2 pelo preço de 1."""
    ler_tag()
    token = iniciar_pix(terminal)
    ler_tag()
    terminal.post(f"/api/checkout/pix/{token}/confirm")
    assert terminal.post(f"/api/checkout/pix/{token}/finalize").status_code == 409
    assert vendas(banco) == 0


def test_cancelar_venda_devolve_estoque(terminal, ler_tag, banco):
    ler_tag()
    venda = terminal.post("/api/checkout", json={"cpf": CPF, "payment_method": "dinheiro"}).get_json()
    login(terminal)
    with terminal.session_transaction() as s:
        csrf = s["_csrf_token"]
    url = f"/admin/sales/{venda['sale_id']}/cancel"
    terminal.post(url, data={"_csrf_token": csrf})
    terminal.post(url, data={"_csrf_token": csrf})  # repetir não devolve de novo
    assert estoque(banco) == 3
