"""Seed opcional para popular a loja de demonstração.
Não cadastra o cartão administrativo como produto.
Pode ser executado mais de uma vez: atualiza por nome e mantém estoque alto.
"""
from database import get_db, init_db

init_db()

produtos = [
    ("0A4ED8C3", "Calça Jeans Slim",       149.90, 100, "Calças"),
    ("49F4BE63", "Camisa Polo Azul",        79.90, 100, "Camisas"),
    ("4BCEDAC3", "Jaqueta Corta-vento",    199.90, 100, "Jaquetas"),
    ("9A64D8C3", "Boné Aba Reta",           49.90, 100, "Acessórios"),
    ("6BFFDBC3", "Meia Cano Alto (par)",    19.90, 100, "Acessórios"),
    (None, "Camiseta Branca Básica",         39.90, 100, "Camisetas"),
    (None, "Camiseta Preta Básica",          39.90, 100, "Camisetas"),
    (None, "Camiseta Oversized Bege",        69.90, 80,  "Camisetas"),
    (None, "Camiseta Estampada Urban",       74.90, 80,  "Camisetas"),
    (None, "Calça Jeans Reta",              159.90, 70,  "Calças"),
    (None, "Calça Cargo Preta",             179.90, 70,  "Calças"),
    (None, "Calça Moletom Cinza",           119.90, 70,  "Calças"),
    (None, "Bermuda Jeans",                  99.90, 80,  "Bermudas"),
    (None, "Bermuda Cargo",                 109.90, 80,  "Bermudas"),
    (None, "Moletom Essential Preto",       189.90, 60,  "Moletons"),
    (None, "Moletom Canguru Cinza",         199.90, 60,  "Moletons"),
    (None, "Jaqueta Jeans",                 239.90, 50,  "Jaquetas"),
    (None, "Jaqueta Bomber Preta",          269.90, 50,  "Jaquetas"),
    (None, "Boné Trucker Preto",             59.90, 90,  "Acessórios"),
    (None, "Cinto Casual Preto",             69.90, 90,  "Acessórios"),
    (None, "Carteira Slim",                  79.90, 90,  "Acessórios"),
    (None, "Meia Esportiva (par)",           24.90, 120, "Acessórios"),
]

conn = get_db()
for tag, nome, preco, estoque, categoria in produtos:
    row = conn.execute("SELECT id FROM products WHERE name=?", (nome,)).fetchone()
    if row:
        conn.execute(
            "UPDATE products SET tag_uid=?, price=?, stock=?, category=? WHERE id=?",
            (tag, preco, estoque, categoria, row["id"]),
        )
    else:
        conn.execute(
            "INSERT INTO products (tag_uid,name,price,stock,category) VALUES (?,?,?,?,?)",
            (tag, nome, preco, estoque, categoria),
        )
conn.commit()
conn.close()
print(f"{len(produtos)} produtos inseridos/atualizados.")
