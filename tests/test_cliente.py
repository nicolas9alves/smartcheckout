import pytest

from conftest import CPF


def test_cadastra_cpf_valido(terminal):
    resp = terminal.post("/api/customers", json={"cpf": "529.982.247-25", "name": "Ana Teste"})
    assert resp.status_code == 200
    assert terminal.get("/api/customer/52998224725").get_json()["name"] == "Ana Teste"


@pytest.mark.parametrize("cpf", ["52998224724", "11111111111", "5299822472"])
def test_recusa_cpf_invalido(terminal, cpf):
    assert terminal.post("/api/customers", json={"cpf": cpf, "name": "Ana Teste"}).status_code == 400
    assert terminal.get(f"/api/customer/{cpf}").status_code == 400


def test_cpf_valido_sem_cadastro_pede_o_nome(terminal):
    assert terminal.get("/api/customer/52998224725").status_code == 404


def test_cadastro_antigo_com_cpf_invalido_ainda_e_encontrado(terminal, banco):
    banco.execute("UPDATE customers SET cpf='12345678901' WHERE cpf=?", (CPF,))
    banco.commit()
    assert terminal.get("/api/customer/12345678901").status_code == 200
