# Smart Checkout RFID — versão de deploy

Esta pasta é a versão preparada para hospedagem pública. Ela não contém banco de dados,
senha administrativa, chave Stripe, segredo Flask, token do ESP32 nem senha Wi‑Fi.

## Arquitetura usada

ESP32 + RC522 → HTTPS + Bearer token → Flask/Gunicorn → SQLite em volume persistente
→ Stripe Sandbox (opcional) → navegador.

Para o TCC, SQLite continua adequado porque existe um único terminal físico e o volume de
concorrência é baixo. Em uma implantação com muitos caixas simultâneos, a evolução natural
é PostgreSQL.

## Variáveis obrigatórias no servidor

- `APP_ENV=production`
- `TRUST_PROXY=1`
- `DATABASE_PATH=/data/checkout.db`
- `FLASK_SECRET_KEY` — segredo aleatório, mínimo 32 caracteres
- `ADMIN_USERNAME` — usuário inicial
- `ADMIN_INITIAL_PASSWORD` — senha inicial NOVA, mínimo 12 caracteres
- `ESP32_DEVICE_TOKEN` — token aleatório do terminal, mínimo 24 caracteres

Stripe é opcional:
- `STRIPE_SECRET_KEY=sk_test_...`
- `STRIPE_WEBHOOK_SECRET=whsec_...`

**Nunca** coloque esses valores em `app.py`, `.ino`, GitHub, slide ou print.

## Deploy sugerido no Railway

1. Crie um repositório GitHub PRIVADO e envie somente o conteúdo desta pasta `deploy/`.
2. Crie um projeto no Railway a partir do repositório.
3. Adicione um volume persistente e monte-o em `/data`.
4. Cadastre as variáveis acima no painel de variáveis/secrets.
5. Use o builder Railpack. Em Settings → Deploy, configure o Start Command:
   `gunicorn --workers 1 --threads 4 --timeout 60 --bind 0.0.0.0:$PORT app:app`.
   Configure Healthcheck Path como `/api/health`. Mantenha apenas uma réplica.
   O `railway.toml` fica como referência para serviços compatíveis; em serviços novos,
   configure esses campos no painel, pois o Railway está descontinuando esse formato.
6. Gere um domínio público HTTPS no serviço.
7. Abra `/api/health`; a resposta esperada é `{"status":"ok", ...}`.
8. Entre em `/admin/login` usando o usuário/senha definidos nas variáveis.
9. Troque a senha pelo próprio painel após o primeiro acesso.

## Stripe

### Primeiro deploy: site sem Stripe

Não é necessário configurar pagamentos agora. Deixe `STRIPE_SECRET_KEY` e
`STRIPE_WEBHOOK_SECRET` ausentes ou vazias. Um banco novo já inicia com
`simulation_mode=1` e `stripe_enabled=0`. No painel, mantenha a simulação ligada.
Esse modo serve para demonstração: não cobra dinheiro nem comprova pagamento real.
As configurações são preservadas no SQLite entre reinícios.

Para gerar os segredos Flask e ESP32, execute `python GERAR_SEGREDOS.py` localmente
e copie os valores diretamente para as variáveis do Railway. Escolha também o
usuário e a senha inicial do admin. Não envie os valores no chat nem ao GitHub.

Se publicar somente o conteúdo de `deploy/`, mantenha a raiz do serviço como `/`.
O banco será novo: cadastre produtos no admin antes de testar uma compra.
O RFID físico exige configurar e gravar o firmware com a URL HTTPS e o mesmo token.

Referências oficiais: [Flask no Railway](https://docs.railway.com/guides/flask),
[volumes](https://docs.railway.com/volumes) e
[configuração do serviço](https://docs.railway.com/config-as-code).

Use somente Sandbox/Teste durante desenvolvimento e apresentação.
A chave `sk_test_...` fica apenas nas variáveis do servidor. O webhook deve apontar para:

`https://SEU-DOMINIO/api/stripe/webhook`

Depois copie o segredo `whsec_...` para `STRIPE_WEBHOOK_SECRET` no servidor.

O webhook é o mecanismo principal de confirmação. A rota de sucesso também consulta o
Stripe server-to-server como fallback quando o navegador volta antes do webhook.

## ESP32

Use a pasta irmã `firmware_esp32/`.
1. Copie `config.example.h` para `config.h`.
2. Preencha Wi‑Fi, URL pública e `DEVICE_TOKEN`.
3. O token precisa ser igual ao `ESP32_DEVICE_TOKEN` do servidor.
4. Para internet pública, use HTTPS e configure `ROOT_CA`.
5. O firmware bloqueia HTTP público por padrão.

## Banco e dados

O arquivo `checkout.db` não é enviado ao GitHub. No primeiro boot, o banco é criado no
volume e o admin inicial vem das variáveis de ambiente. Produtos podem ser cadastrados pelo
painel ou pelo `seed_products.py` após ajustar os dados desejados.

## Melhorias de segurança desta versão

- segredo Flask fora do código;
- senha inicial fora do código e armazenada somente como hash;
- cookies `Secure`, `HttpOnly` e `SameSite=Lax` em produção;
- Gunicorn no lugar do servidor de desenvolvimento;
- `debug=False`;
- HTTPS esperado atrás do proxy;
- HSTS e cabeçalhos de segurança;
- limite de tamanho de requisição;
- proteção CSRF nas ações administrativas;
- limitação simples de tentativas de login;
- endpoint de diagnóstico público reduzido;
- endpoint de estado do dispositivo exige sessão admin;
- ESP32 autenticado por Bearer token;
- leitura RFID de admin válida por pouco tempo e de uso único;
- banco fora do repositório e em volume persistente;
- chaves Stripe somente em variáveis do servidor.

## Observação importante

Nenhum sistema conectado à internet deve ser descrito como "100% seguro". Esta versão
aplica boas práticas adequadas ao protótipo/TCC, mas uma operação comercial real ainda
exigiria monitoramento, backups automáticos, gestão de segredos, política de atualização,
proteções de infraestrutura e testes de segurança periódicos.
