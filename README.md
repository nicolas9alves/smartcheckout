# SmartCheckout RFID

Caixa de autoatendimento para loja de roupas. O cliente aproxima a etiqueta RFID da peça, o carrinho aparece na tela, e a compra baixa o estoque.

Trabalho de conclusão do curso técnico em Desenvolvimento de Sistemas (SENAI Itumbiara), revisado depois da entrega com testes automatizados e correções de segurança.

![Tela do caixa com três produtos lidos e o QR Code do Pix simulado](docs/img/checkout.png)

| Protótipo | Painel administrativo |
|---|---|
| ![ESP32, leitor RC522, LEDs e buzzer na protoboard](docs/img/prototipo.jpg) | ![Painel com vendas do dia e estoque](docs/img/painel.png) |

## Como funciona

```mermaid
flowchart LR
    T[Etiqueta RFID] --> L[ESP32 + RC522]
    L -- "HTTP(S) + token" --> F[Flask]
    F <--> B[(SQLite)]
    C[Navegador do caixa] <--> F
    F <-. opcional .-> S[Stripe em modo de teste]
```

- **Firmware (C++):** lê a etiqueta, envia o código ao servidor e responde com LED e som.
- **Servidor (Python, Flask):** carrinho, clientes, pagamento, estoque, vendas e auditoria.
- **Painel:** produtos, clientes, relatórios, exportação CSV e acesso por cartão RFID de gerente.

**Pagamento:** o Pix é simulado. O QR Code abre uma página do próprio sistema e nenhum valor é cobrado. Cartão e Pix pelo Stripe existem no código, mas só para o modo de teste.

## Rodar

Testado no Python 3.13. Não precisa do ESP32 para ver o sistema.

```bash
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
```

Defina as variáveis (PowerShell; no Linux/macOS use `export NOME=valor`):

```powershell
$env:APP_ENV = "development"
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_INITIAL_PASSWORD = "uma-senha-com-12-ou-mais"
```

```bash
python seed_products.py   # produtos de demonstração
python app.py             # http://localhost:5000
```

Entre em `/admin/login` e marque **Usar este computador como caixa**. Para simular uma leitura sem o hardware:

```powershell
Invoke-RestMethod http://localhost:5000/api/scan -Method Post -ContentType application/json -Body '{"uid":"0A4ED8C3"}'
```

Hardware: copie `firmware/smartcheckout_rfid/config.example.h` para `config.h` e preencha. Publicação em servidor: [docs/DEPLOY.md](docs/DEPLOY.md).

## Testes

```bash
python -m pytest
```

São 49 testes: fluxo de compra, estoque, Pix simulado, cancelamento, CPF, Stripe e quem pode acessar cada rota. Eles rodam a cada push no GitHub Actions. No Stripe, a biblioteca é trocada por um substituto falso; nenhum teste fala com o serviço real. O firmware não tem teste automatizado.

## O que a revisão de segurança encontrou

Os testes foram escritos antes das correções. Dos 36 primeiros, 16 falharam na versão original (primeiro commit).

| Problema | Correção |
|---|---|
| Qualquer pessoa via as leituras RFID e podia usar a do cartão do gerente para virar administrador | Rotas do caixa só respondem ao navegador ativado por um administrador |
| Nome do cliente visível para quem soubesse o CPF, e comprovantes abertos pelo número da venda | Mesma ativação do caixa |
| Era possível gerar o Pix com um item, adicionar outro e pagar só o primeiro | A venda é recusada se o carrinho mudou |
| Venda no cartão aceita sem passar pelo Stripe, mesmo fora da simulação | O servidor confere a forma de pagamento |
| Se o carrinho mudasse durante o pagamento no Stripe, o cliente pagava e ficava sem a compra | Estorno automático, com nova tentativa se falhar |
| CPF aceito com qualquer sequência de 11 dígitos | Dígitos verificadores conferidos no cadastro |
| Em servidor no horário de Brasília, a leitura do cartão nunca expirava, porque o banco grava em UTC | Comparação feita em UTC |
| Firmware aceitava HTTPS sem conferir o certificado | Exige o certificado raiz |

## Limitações

- Um caixa por servidor: o carrinho é único e o banco é SQLite.
- O código de uma etiqueta RFID pode ser clonado. O cartão do gerente é prático, mas não substitui a senha.
- Preços são guardados como número decimal; o ideal seria em centavos inteiros.
- O estorno automático ainda não foi testado com uma conta real do Stripe em modo de teste.
- O firmware compila (ESP32 Arduino 4.0.0, MFRC522 1.4.12), mas a checagem de certificado ainda não foi testada na placa.

## Uso de IA

Durante o TCC, usei IA como apoio para corrigir erros de código. A revisão posterior (testes, correções de segurança e esta documentação) foi feita com o Claude Code. Os commits com essa ajuda têm a marcação `Co-Authored-By`.

## Autor

Nícolas Alves. Licença [MIT](LICENSE).
