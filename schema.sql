-- ============================================================
-- SMART CHECKOUT RFID - Schema do banco de dados (SQLite3)
-- ============================================================

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tag_uid TEXT UNIQUE,              -- UID da tag RFID associada (pode ser NULL até parear)
    name TEXT NOT NULL,
    price REAL NOT NULL,
    stock INTEGER NOT NULL DEFAULT 0,
    category TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cart_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL DEFAULT 1,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS sales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cpf TEXT NOT NULL,
    payment_method TEXT NOT NULL,
    total REAL NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sale_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL,
    product_id INTEGER,
    product_name TEXT NOT NULL,       -- guardado à parte pra manter histórico mesmo se o produto for excluído
    quantity INTEGER NOT NULL,
    unit_price REAL NOT NULL,
    FOREIGN KEY (sale_id) REFERENCES sales(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

-- Controla o "modo" atual do terminal: 'cart' (uso normal) ou 'pairing'
-- (admin associando uma tag física a um produto no cadastro)
CREATE TABLE IF NOT EXISTS system_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL DEFAULT 'cart',
    last_scanned_uid TEXT,
    last_scan_status TEXT
);

INSERT OR IGNORE INTO system_state (id, mode) VALUES (1, 'cart');

CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);

-- Controla os pagamentos Pix pendentes: cada "Finalizar Compra" com Pix gera
-- um token único, que vira a URL codificada no QR Code. Quando o celular do
-- cliente confirma (ou o botão de simulação é usado), o status muda pra
-- 'confirmed' e o checkout então finaliza a venda de fato.
CREATE TABLE IF NOT EXISTS pix_pending (
    token TEXT PRIMARY KEY,
    cpf TEXT NOT NULL,
    total REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending | confirmed | done
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Cadastro mínimo do cliente. O CPF é armazenado normalizado (somente dígitos).
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cpf TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Cartões RFID autorizados a abrir o painel administrativo.
CREATE TABLE IF NOT EXISTS admin_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL DEFAULT 'Cartão gerente',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Pequeno log de leituras usado pelo navegador para som e acesso por cartão.
CREATE TABLE IF NOT EXISTS scan_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- Configurações editáveis pelo painel administrativo.
CREATE TABLE IF NOT EXISTS payment_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    simulation_mode INTEGER NOT NULL DEFAULT 1,
    stripe_enabled INTEGER NOT NULL DEFAULT 0,
    pix_enabled INTEGER NOT NULL DEFAULT 1,
    credit_enabled INTEGER NOT NULL DEFAULT 1,
    debit_enabled INTEGER NOT NULL DEFAULT 1,
    cash_enabled INTEGER NOT NULL DEFAULT 1
);

INSERT OR IGNORE INTO payment_settings
(id, simulation_mode, stripe_enabled, pix_enabled, credit_enabled, debit_enabled, cash_enabled)
VALUES (1, 1, 0, 1, 1, 1, 1);

-- Pagamentos criados no Stripe aguardando confirmação/finalização.
CREATE TABLE IF NOT EXISTS stripe_pending (
    session_id TEXT PRIMARY KEY,
    cpf TEXT NOT NULL,
    payment_method TEXT NOT NULL,
    total REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    sale_id INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (sale_id) REFERENCES sales(id)
);


-- Histórico de movimentações de estoque para auditoria e rastreabilidade.
CREATE TABLE IF NOT EXISTS inventory_movements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER,
    movement_type TEXT NOT NULL,       -- sale | manual | create | delete
    quantity_change INTEGER NOT NULL,
    stock_after INTEGER,
    reference TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL
);

-- Registro de ações administrativas importantes.
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT,
    entity_id TEXT,
    details TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Preferências gerais do terminal e da interface.
CREATE TABLE IF NOT EXISTS app_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    store_name TEXT NOT NULL DEFAULT 'Smart Checkout RFID',
    terminal_name TEXT NOT NULL DEFAULT 'Terminal 01',
    low_stock_threshold INTEGER NOT NULL DEFAULT 3
);
INSERT OR IGNORE INTO app_settings (id) VALUES (1);


-- Estado do dispositivo físico reportado periodicamente pelo ESP32.
CREATE TABLE IF NOT EXISTS device_status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    terminal_id TEXT NOT NULL DEFAULT 'esp32-01',
    firmware_version TEXT,
    ip_address TEXT,
    wifi_rssi INTEGER,
    rc522_version TEXT,
    reader_ok INTEGER NOT NULL DEFAULT 0,
    uptime_ms INTEGER NOT NULL DEFAULT 0,
    last_seen TIMESTAMP
);
INSERT OR IGNORE INTO device_status (id) VALUES (1);
