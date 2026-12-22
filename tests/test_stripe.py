"""Pagamento pelo Stripe, com um substituto falso no lugar da biblioteca."""
from types import SimpleNamespace

import pytest

import app as app_module
from conftest import CPF


@pytest.fixture
def stripe_falso(monkeypatch, banco):
    """Stripe em que todo pagamento é aprovado. Guarda os estornos pedidos."""
    sessao = SimpleNamespace(
        id="cs_1", url="https://stripe.test/cs_1", payment_status="paid", payment_intent="pi_1"
    )
    falso = SimpleNamespace(
        sessao=sessao,
        estornos=[],
        checkout=SimpleNamespace(
            Session=SimpleNamespace(create=lambda **_: sessao, retrieve=lambda _id: sessao)
        ),
    )
    falso.Refund = SimpleNamespace(create=lambda **dados: falso.estornos.append(dados))
    monkeypatch.setattr(app_module, "stripe", falso)
    monkeypatch.setattr(app_module, "STRIPE_SECRET_KEY", "chave-falsa")
    banco.execute("UPDATE payment_settings SET simulation_mode=0, stripe_enabled=1")
    banco.commit()
    return falso


def pagar(terminal):
    resp = terminal.post("/api/checkout/stripe/start", json={"cpf": CPF, "payment_method": "credito"})
    assert resp.status_code == 200


def voltar_do_stripe(terminal):
    return terminal.get("/stripe/success?session_id=cs_1").headers["Location"]


def vendas(banco):
    return banco.execute("SELECT COUNT(*) FROM sales").fetchone()[0]


def test_pagamento_aprovado_vira_uma_unica_venda(terminal, ler_tag, banco, stripe_falso):
    ler_tag()
    pagar(terminal)
    assert "/receipt/" in voltar_do_stripe(terminal)
    assert "/receipt/" in voltar_do_stripe(terminal)
    assert vendas(banco) == 1
    assert stripe_falso.estornos == []


def test_pagamento_pendente_nao_vira_venda_nem_estorno(terminal, ler_tag, banco, stripe_falso):
    ler_tag()
    pagar(terminal)
    stripe_falso.sessao.payment_status = "unpaid"
    voltar_do_stripe(terminal)
    assert vendas(banco) == 0
    assert stripe_falso.estornos == []


def test_carrinho_alterado_estorna_uma_unica_vez(terminal, ler_tag, banco, stripe_falso):
    ler_tag()
    pagar(terminal)
    ler_tag()
    assert "estornado" in voltar_do_stripe(terminal)
    assert "estornado" in voltar_do_stripe(terminal)
    assert vendas(banco) == 0
    assert [e["payment_intent"] for e in stripe_falso.estornos] == ["pi_1"]


def test_estoque_esgotado_durante_o_pagamento_estorna(terminal, ler_tag, banco, stripe_falso):
    ler_tag()
    pagar(terminal)
    banco.execute("UPDATE products SET stock=0 WHERE id=1")
    banco.commit()
    voltar_do_stripe(terminal)
    assert vendas(banco) == 0
    assert len(stripe_falso.estornos) == 1


def test_estorno_que_falha_e_tentado_de_novo(terminal, ler_tag, stripe_falso, monkeypatch):
    ler_tag()
    pagar(terminal)
    ler_tag()

    def fora_do_ar(**_):
        raise RuntimeError("Stripe fora do ar")

    estornar = stripe_falso.Refund.create
    monkeypatch.setattr(stripe_falso.Refund, "create", fora_do_ar)
    assert "estorno_pendente" in voltar_do_stripe(terminal)
    monkeypatch.setattr(stripe_falso.Refund, "create", estornar)
    voltar_do_stripe(terminal)
    assert len(stripe_falso.estornos) == 1


def test_webhook_pede_reenvio_se_o_estorno_falhar(terminal, ler_tag, stripe_falso, monkeypatch):
    ler_tag()
    pagar(terminal)
    ler_tag()
    evento = {"type": "checkout.session.completed", "data": {"object": {"id": "cs_1"}}}
    stripe_falso.Webhook = SimpleNamespace(construct_event=lambda *_: evento)
    monkeypatch.setattr(app_module, "STRIPE_WEBHOOK_SECRET", "segredo-falso")

    estornar = stripe_falso.Refund.create
    monkeypatch.setattr(stripe_falso.Refund, "create", lambda **_: 1 / 0)
    assert terminal.post("/api/stripe/webhook").status_code == 500
    monkeypatch.setattr(stripe_falso.Refund, "create", estornar)
    assert terminal.post("/api/stripe/webhook").status_code == 200
    assert len(stripe_falso.estornos) == 1
