"""
SMART CHECKOUT RFID - Backend Flask
-----------------------------------
ESP32 + RC522 -> HTTP -> Flask -> SQLite -> interface web.
"""
import csv
import hmac
import os
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from io import BytesIO, StringIO
from uuid import uuid4

import qrcode

try:
    import stripe
except ImportError:
    stripe = None
from database import get_db, init_db
from flask import (
    Flask,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
APP_ENV = os.getenv("APP_ENV", "production").strip().lower()
IS_PRODUCTION = APP_ENV == "production"

FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "").strip()
if IS_PRODUCTION and len(FLASK_SECRET_KEY) < 32:
    raise RuntimeError("Configure FLASK_SECRET_KEY com pelo menos 32 caracteres no servidor.")
app.secret_key = FLASK_SECRET_KEY or secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(hours=8)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    PREFERRED_URL_SCHEME="https" if IS_PRODUCTION else "http",
)
if os.getenv("TRUST_PROXY", "1" if IS_PRODUCTION else "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

init_db()
APP_STARTED_AT = time.time()
APP_VERSION = "8.0-deploy"

STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "").strip()
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
ESP32_DEVICE_TOKEN = os.getenv("ESP32_DEVICE_TOKEN", "").strip()
if IS_PRODUCTION and len(ESP32_DEVICE_TOKEN) < 24:
    raise RuntimeError("Configure ESP32_DEVICE_TOKEN com pelo menos 24 caracteres no servidor.")
if stripe is not None and STRIPE_SECRET_KEY:
    stripe.api_key = STRIPE_SECRET_KEY

# Limite simples de tentativas de login. Como o deploy usa 1 worker, o estado em memória
# é suficiente para o protótipo/TCC. Para escala real, use Redis ou serviço equivalente.
_LOGIN_ATTEMPTS = defaultdict(deque)
LOGIN_WINDOW_SECONDS = 10 * 60
LOGIN_MAX_ATTEMPTS = 6


def _client_ip():
    return request.remote_addr or "unknown"


def _login_rate_limited(ip):
    now = time.time()
    q = _LOGIN_ATTEMPTS[ip]
    while q and now - q[0] > LOGIN_WINDOW_SECONDS:
        q.popleft()
    return len(q) >= LOGIN_MAX_ATTEMPTS


def _record_failed_login(ip):
    _LOGIN_ATTEMPTS[ip].append(time.time())


def _clear_failed_logins(ip):
    _LOGIN_ATTEMPTS.pop(ip, None)


def _device_authorized():
    if not ESP32_DEVICE_TOKEN:
        return not IS_PRODUCTION
    auth = request.headers.get("Authorization", "")
    expected = f"Bearer {ESP32_DEVICE_TOKEN}"
    return hmac.compare_digest(auth, expected)


def _csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_security_context():
    return {"csrf_token": _csrf_token()}


@app.before_request
def protect_admin_mutations():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.path.startswith("/admin"):
        sent = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf_token", "")
        if not sent or not expected or not hmac.compare_digest(sent, expected):
            return "CSRF inválido", 400


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    if IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)

    return wrapped


def is_terminal():
    return bool(session.get("terminal") or session.get("admin_logged_in"))


def terminal_required(view):
    """Só o navegador do caixa, ativado por um admin no login, usa estas rotas."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not is_terminal():
            return jsonify({"status": "error", "message": "Terminal não ativado"}), 403
        return view(*args, **kwargs)

    return wrapped


def reset_session(terminal):
    session.clear()
    session.permanent = True
    if terminal:
        session["terminal"] = True


def seconds_since(timestamp):
    """Segundos desde um CURRENT_TIMESTAMP do SQLite, que é gravado em UTC."""
    moment = datetime.fromisoformat(str(timestamp)).replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - moment).total_seconds()


def normalize_cpf(cpf):
    return re.sub(r"\D", "", cpf or "")[:11]


def cpf_is_valid(cpf):
    if len(cpf) != 11 or cpf == cpf[0] * 11:
        return False
    for size in (9, 10):
        total = sum(int(digit) * (size + 1 - i) for i, digit in enumerate(cpf[:size]))
        if total * 10 % 11 % 10 != int(cpf[size]):
            return False
    return True


def mask_cpf(cpf):
    digits = normalize_cpf(cpf)
    if len(digits) != 11:
        return cpf or "—"
    return f"***.{digits[3:6]}.{digits[6:9]}-**"


@app.template_filter("cpf_mask")
def cpf_mask_filter(cpf):
    return mask_cpf(cpf)


def get_cart_with_totals(conn):
    rows = conn.execute(
        """
        SELECT ci.id AS cart_item_id, p.id AS product_id, p.name, p.price,
               ci.quantity, (p.price * ci.quantity) AS subtotal
        FROM cart_items ci
        JOIN products p ON p.id = ci.product_id
        ORDER BY ci.added_at
        """
    ).fetchall()
    items = [dict(row) for row in rows]
    total = round(sum(item["subtotal"] for item in items), 2)
    return items, total


def record_scan_event(conn, uid, status, message=""):
    cursor = conn.execute(
        "INSERT INTO scan_events (uid, status, message) VALUES (?, ?, ?)",
        (uid, status, message),
    )
    return cursor.lastrowid


def get_customer(conn, cpf):
    return conn.execute(
        "SELECT * FROM customers WHERE cpf = ?", (normalize_cpf(cpf),)
    ).fetchone()


def get_payment_settings(conn):
    row = conn.execute("SELECT * FROM payment_settings WHERE id = 1").fetchone()
    return dict(row) if row else {
        "simulation_mode": 1,
        "stripe_enabled": 0,
        "pix_enabled": 1,
        "credit_enabled": 1,
        "debit_enabled": 1,
        "cash_enabled": 1,
    }


def stripe_is_ready():
    return stripe is not None and bool(STRIPE_SECRET_KEY)


def audit(conn, action, entity_type=None, entity_id=None, details=""):
    actor = session.get("admin_username", "system") if request else "system"
    conn.execute(
        "INSERT INTO audit_log (actor, action, entity_type, entity_id, details) VALUES (?, ?, ?, ?, ?)",
        (actor, action, entity_type, str(entity_id) if entity_id is not None else None, details),
    )


def stock_movement(conn, product_id, movement_type, quantity_change, stock_after, reference=""):
    conn.execute(
        """INSERT INTO inventory_movements
           (product_id, movement_type, quantity_change, stock_after, reference)
           VALUES (?, ?, ?, ?, ?)""",
        (product_id, movement_type, quantity_change, stock_after, reference),
    )


def get_app_settings(conn):
    row = conn.execute("SELECT * FROM app_settings WHERE id=1").fetchone()
    return dict(row) if row else {
        "store_name": "Smart Checkout RFID",
        "terminal_name": "Terminal 01",
        "low_stock_threshold": 3,
        "maintenance_mode": 0,
    }


def get_device_status(conn):
    row = conn.execute("SELECT * FROM device_status WHERE id=1").fetchone()
    if not row:
        return {"online": False, "last_seen": None}
    data = dict(row)
    data["online"] = False
    if data.get("last_seen"):
        try:
            data["online"] = seconds_since(data["last_seen"]) <= 15
        except (TypeError, ValueError):
            pass
    return data


def checkout_available(conn):
    return not bool(get_app_settings(conn).get("maintenance_mode"))


def ensure_customer_exists(conn, cpf):
    customer = get_customer(conn, cpf)
    if customer is None:
        return False
    return True


# Coluna de payment_settings que liga cada forma de pagamento.
PAYMENT_METHODS = {
    "pix": "pix_enabled",
    "credito": "credit_enabled",
    "debito": "debit_enabled",
    "dinheiro": "cash_enabled",
}


def finalizar_venda(conn, cpf, payment_method):
    """Registra a venda na transação aberta por quem chama, que também faz o commit."""
    cpf = normalize_cpf(cpf)
    if not ensure_customer_exists(conn, cpf):
        return None, 0, "Cadastre o nome do cliente antes de finalizar"

    items, total = get_cart_with_totals(conn)
    if not items:
        return None, 0, "Carrinho vazio"

    # Permite desfazer só a venda, sem soltar a trava de escrita de quem chama.
    conn.execute("SAVEPOINT venda")
    cursor = conn.execute(
        "INSERT INTO sales (cpf, payment_method, total) VALUES (?, ?, ?)",
        (cpf, payment_method, total),
    )
    sale_id = cursor.lastrowid

    for item in items:
        current = conn.execute("SELECT stock FROM products WHERE id=?", (item["product_id"],)).fetchone()
        if current is None or current["stock"] < item["quantity"]:
            conn.execute("ROLLBACK TO venda")
            return None, 0, f"Estoque insuficiente para {item['name']}"
        conn.execute(
            """INSERT INTO sale_items
               (sale_id, product_id, product_name, quantity, unit_price)
               VALUES (?, ?, ?, ?, ?)""",
            (sale_id, item["product_id"], item["name"], item["quantity"], item["price"]),
        )
        new_stock = current["stock"] - item["quantity"]
        conn.execute("UPDATE products SET stock=? WHERE id=?", (new_stock, item["product_id"]))
        stock_movement(conn, item["product_id"], "sale", -item["quantity"], new_stock, f"Venda #{sale_id}")

    conn.execute("DELETE FROM cart_items")
    return sale_id, total, None


# =============================================================================
# CHECKOUT / CLIENTES
# =============================================================================
@app.route("/")
def checkout_page():
    if not is_terminal():
        return render_template("terminal_inactive.html")
    conn = get_db()
    payment_settings = get_payment_settings(conn)
    app_settings = get_app_settings(conn)
    device_status = get_device_status(conn)
    conn.close()
    return render_template(
        "checkout.html",
        payment_settings=payment_settings,
        app_settings=app_settings,
        device_status=device_status,
        stripe_ready=stripe_is_ready(),
    )


@app.route("/api/cart")
@terminal_required
def api_get_cart():
    conn = get_db()
    items, total = get_cart_with_totals(conn)
    conn.close()
    return jsonify({"items": items, "total": total})


@app.route("/api/cart/clear", methods=["POST"])
@terminal_required
def api_clear_cart():
    conn = get_db()
    conn.execute("DELETE FROM cart_items")
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/cart/items/<int:item_id>", methods=["PATCH", "DELETE"])
@terminal_required
def api_cart_item(item_id):
    conn = get_db()
    item = conn.execute(
        """SELECT ci.*, p.stock, p.name FROM cart_items ci
           JOIN products p ON p.id=ci.product_id WHERE ci.id=?""",
        (item_id,),
    ).fetchone()
    if not item:
        conn.close()
        return jsonify({"status": "error", "message": "Item não encontrado"}), 404

    if request.method == "DELETE":
        conn.execute("DELETE FROM cart_items WHERE id=?", (item_id,))
        conn.commit(); conn.close()
        return jsonify({"status": "ok"})

    data = request.get_json(silent=True) or {}
    try:
        quantity = int(data.get("quantity", item["quantity"]))
    except (TypeError, ValueError):
        conn.close()
        return jsonify({"status": "error", "message": "Quantidade inválida"}), 400
    if quantity <= 0:
        conn.execute("DELETE FROM cart_items WHERE id=?", (item_id,))
    elif quantity > item["stock"]:
        conn.close()
        return jsonify({"status": "error", "message": f"Estoque disponível: {item['stock']}"}), 409
    else:
        conn.execute("UPDATE cart_items SET quantity=? WHERE id=?", (quantity, item_id))
    conn.commit(); conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/customer/<cpf>")
@terminal_required
def api_customer_lookup(cpf):
    conn = get_db()
    customer = get_customer(conn, cpf)
    conn.close()
    if customer is None:
        if not cpf_is_valid(normalize_cpf(cpf)):
            return jsonify({"status": "error", "message": "CPF inválido"}), 400
        return jsonify({"status": "not_found"}), 404
    return jsonify({"status": "ok", "name": customer["name"]})


@app.route("/api/customers", methods=["POST"])
@terminal_required
def api_customer_create():
    data = request.get_json(silent=True) or {}
    cpf = normalize_cpf(data.get("cpf"))
    name = (data.get("name") or "").strip()

    if not cpf_is_valid(cpf):
        return jsonify({"status": "error", "message": "CPF inválido"}), 400
    if len(name) < 2:
        return jsonify({"status": "error", "message": "Informe o nome do cliente"}), 400

    conn = get_db()
    existing = get_customer(conn, cpf)
    if existing:
        conn.close()
        return jsonify({"status": "ok", "name": existing["name"], "existing": True})

    conn.execute("INSERT INTO customers (cpf, name) VALUES (?, ?)", (cpf, name))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok", "name": name, "existing": False})


@app.route("/api/payment-settings")
def api_payment_settings():
    conn = get_db()
    settings = get_payment_settings(conn)
    conn.close()
    settings["stripe_ready"] = stripe_is_ready()
    return jsonify(settings)


# =============================================================================
# RFID / EVENTOS / CARTÃO DE GERENTE
# =============================================================================
@app.route("/api/scan", methods=["POST"])
def api_scan():
    if not _device_authorized():
        return jsonify({"status": "error", "message": "Terminal não autorizado"}), 401
    data = request.get_json(silent=True) or {}
    uid = (data.get("uid") or "").strip().upper()
    if not uid:
        return jsonify({"status": "error", "message": "UID vazio"}), 400

    conn = get_db()
    state = conn.execute("SELECT * FROM system_state WHERE id = 1").fetchone()

    # Cadastro de um cartão de gerente pelo painel administrativo.
    if state["mode"] == "admin_pairing":
        conn.execute(
            "UPDATE system_state SET last_scanned_uid=?, last_scan_status='admin_captured' WHERE id=1",
            (uid,),
        )
        record_scan_event(conn, uid, "admin_pairing", "Cartão de gerente capturado")
        conn.commit()
        conn.close()
        return jsonify({"status": "ok", "mode": "admin_pairing", "uid": uid})

    # Pareamento de etiqueta RFID de produto.
    if state["mode"] == "pairing":
        conn.execute(
            "UPDATE system_state SET last_scanned_uid=?, last_scan_status='captured' WHERE id=1",
            (uid,),
        )
        record_scan_event(conn, uid, "pairing", "Tag de produto capturada")
        conn.commit()
        conn.close()
        return jsonify({"status": "ok", "mode": "pairing", "uid": uid})

    # O cartão de gerente é verificado antes dos produtos.
    admin_card = conn.execute(
        "SELECT * FROM admin_cards WHERE uid = ? AND active = 1", (uid,)
    ).fetchone()
    if admin_card:
        event_id = record_scan_event(conn, uid, "admin", admin_card["label"])
        conn.execute(
            "UPDATE system_state SET last_scanned_uid=?, last_scan_status='admin' WHERE id=1",
            (uid,),
        )
        conn.commit()
        conn.close()
        return jsonify({"status": "ok", "mode": "admin", "event_id": event_id})

    # Em manutenção o leitor continua aceitando cartões administrativos,
    # mas produtos não entram no carrinho.
    if not checkout_available(conn):
        record_scan_event(conn, uid, "maintenance", "Checkout em modo de manutenção")
        conn.commit(); conn.close()
        return jsonify({"status": "maintenance", "message": "Checkout temporariamente em manutenção"}), 423

    product = conn.execute("SELECT * FROM products WHERE tag_uid = ?", (uid,)).fetchone()
    if product is None:
        record_scan_event(conn, uid, "error", "Produto não cadastrado")
        conn.commit()
        conn.close()
        return jsonify({"status": "error", "message": "Produto não cadastrado"}), 404

    cart_item = conn.execute(
        "SELECT * FROM cart_items WHERE product_id = ?", (product["id"],)
    ).fetchone()
    qty_in_cart = cart_item["quantity"] if cart_item else 0
    if qty_in_cart + 1 > product["stock"]:
        record_scan_event(conn, uid, "error", "Estoque insuficiente")
        conn.commit()
        conn.close()
        return jsonify({"status": "error", "message": "Estoque insuficiente"}), 409

    if cart_item:
        conn.execute(
            "UPDATE cart_items SET quantity = quantity + 1 WHERE id = ?",
            (cart_item["id"],),
        )
    else:
        conn.execute(
            "INSERT INTO cart_items (product_id, quantity) VALUES (?, 1)",
            (product["id"],),
        )

    event_id = record_scan_event(conn, uid, "ok", product["name"])
    conn.execute(
        "UPDATE system_state SET last_scanned_uid=?, last_scan_status='ok' WHERE id=1",
        (uid,),
    )
    conn.commit()
    conn.close()
    return jsonify(
        {
            "status": "ok",
            "product": product["name"],
            "price": product["price"],
            "event_id": event_id,
        }
    )


@app.route("/api/scan/latest")
@terminal_required
def api_scan_latest():
    after = request.args.get("after", "0")
    try:
        after = int(after)
    except ValueError:
        after = 0

    conn = get_db()
    row = conn.execute(
        "SELECT * FROM scan_events WHERE id > ? ORDER BY id DESC LIMIT 1", (after,)
    ).fetchone()
    conn.close()
    if row is None:
        return jsonify({"event": None})
    return jsonify({"event": dict(row)})


@app.route("/api/admin-card/login", methods=["POST"])
@terminal_required
def api_admin_card_login():
    data = request.get_json(silent=True) or {}
    try:
        event_id = int(data.get("event_id", 0))
    except (TypeError, ValueError):
        event_id = 0

    conn = get_db()
    event = conn.execute(
        "SELECT * FROM scan_events WHERE id = ? AND status = 'admin'", (event_id,)
    ).fetchone()
    card = None
    if event:
        card = conn.execute(
            "SELECT * FROM admin_cards WHERE uid = ? AND active = 1", (event["uid"],)
        ).fetchone()
    if not event or not card:
        conn.close()
        return jsonify({"status": "error", "message": "Cartão inválido"}), 403

    # Evento RFID de administrador é válido por poucos segundos e só pode ser usado uma vez.
    try:
        fresh = seconds_since(event["created_at"]) <= 20
    except (TypeError, ValueError):
        fresh = False
    if not fresh:
        conn.close()
        return jsonify({"status": "error", "message": "Leitura expirada"}), 403

    used = conn.execute(
        "UPDATE scan_events SET status='admin_used' WHERE id=? AND status='admin'", (event_id,)
    )
    conn.commit()
    conn.close()
    if used.rowcount != 1:
        return jsonify({"status": "error", "message": "Leitura já utilizada"}), 403
    session.permanent = True
    session["admin_logged_in"] = True
    session["admin_username"] = f"RFID: {card['label']}"
    session["_csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"status": "ok", "redirect": url_for("admin_dashboard")})


# =============================================================================
# CHECKOUT + PIX SIMULADO (QR Code local, sem integração bancária)
# =============================================================================
@app.route("/api/checkout", methods=["POST"])
@terminal_required
def api_checkout():
    data = request.get_json(silent=True) or {}
    cpf = normalize_cpf(data.get("cpf"))
    payment_method = (data.get("payment_method") or "").strip()
    if len(cpf) != 11 or not payment_method:
        return jsonify({"status": "error", "message": "Informe CPF e forma de pagamento"}), 400

    conn = get_db()
    if not checkout_available(conn):
        conn.close()
        return jsonify({"status": "error", "message": "Checkout em modo de manutenção"}), 423
    # Fora da simulação, só dinheiro é registrado aqui: Pix e cartão passam pelo Stripe.
    settings = get_payment_settings(conn)
    enabled = settings.get(PAYMENT_METHODS.get(payment_method))
    if not enabled or (payment_method != "dinheiro" and not settings["simulation_mode"]):
        conn.close()
        return jsonify({"status": "error", "message": "Forma de pagamento indisponível"}), 409

    conn.execute("BEGIN IMMEDIATE")
    sale_id, total, error = finalizar_venda(conn, cpf, payment_method)
    conn.commit()
    conn.close()
    if error:
        return jsonify({"status": "error", "message": error}), 400
    return jsonify({"status": "ok", "sale_id": sale_id, "total": total})


@app.route("/api/checkout/pix/start", methods=["POST"])
@terminal_required
def api_pix_start():
    data = request.get_json(silent=True) or {}
    cpf = normalize_cpf(data.get("cpf"))
    if len(cpf) != 11:
        return jsonify({"status": "error", "message": "Informe um CPF válido"}), 400

    conn = get_db()
    if not checkout_available(conn):
        conn.close()
        return jsonify({"status": "error", "message": "Checkout em modo de manutenção"}), 423
    settings = get_payment_settings(conn)
    if not (settings["simulation_mode"] and settings["pix_enabled"]):
        conn.close()
        return jsonify({"status": "error", "message": "Pix simulado indisponível"}), 409
    if not ensure_customer_exists(conn, cpf):
        conn.close()
        return jsonify({"status": "error", "message": "Cadastre o nome do cliente antes de gerar o Pix"}), 400

    items, total = get_cart_with_totals(conn)
    if not items:
        conn.close()
        return jsonify({"status": "error", "message": "Carrinho vazio"}), 400

    token = uuid4().hex[:12]
    conn.execute(
        "INSERT INTO pix_pending (token, cpf, total, status) VALUES (?, ?, ?, 'pending')",
        (token, cpf, total),
    )
    conn.commit()
    conn.close()

    pay_url = url_for("pix_pay_page", token=token, _external=True)
    return jsonify({"status": "ok", "token": token, "total": total, "pay_url": pay_url})


@app.route("/api/checkout/pix/<token>/qr.png")
def api_pix_qr(token):
    pay_url = url_for("pix_pay_page", token=token, _external=True)
    image = qrcode.make(pay_url, box_size=8, border=2)
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    buffer.seek(0)
    return send_file(buffer, mimetype="image/png")


@app.route("/api/checkout/pix/<token>/status")
def api_pix_status(token):
    conn = get_db()
    row = conn.execute("SELECT * FROM pix_pending WHERE token = ?", (token,)).fetchone()
    conn.close()
    if row is None:
        return jsonify({"status": "not_found"}), 404
    return jsonify({"status": row["status"], "total": row["total"]})


@app.route("/api/checkout/pix/<token>/confirm", methods=["POST"])
def api_pix_confirm(token):
    conn = get_db()
    row = conn.execute("SELECT * FROM pix_pending WHERE token = ?", (token,)).fetchone()
    if row is None:
        conn.close()
        return jsonify({"status": "error", "message": "Cobrança não encontrada"}), 404
    if row["status"] == "pending":
        conn.execute("UPDATE pix_pending SET status='confirmed' WHERE token=?", (token,))
        conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/checkout/pix/<token>/finalize", methods=["POST"])
@terminal_required
def api_pix_finalize(token):
    conn = get_db()
    # Trava a escrita: duas finalizações simultâneas não geram duas vendas.
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute("SELECT * FROM pix_pending WHERE token = ?", (token,)).fetchone()
    if row is None:
        conn.close()
        return jsonify({"status": "error", "message": "Cobrança não encontrada"}), 404
    if row["status"] != "confirmed":
        conn.close()
        return jsonify({"status": "error", "message": "Pagamento ainda não confirmado"}), 409

    if get_cart_with_totals(conn)[1] != row["total"]:
        conn.close()
        return jsonify({"status": "error", "message": "O carrinho mudou depois do QR Code. Gere outro."}), 409

    sale_id, total, error = finalizar_venda(conn, row["cpf"], "pix")
    if error:
        conn.close()
        return jsonify({"status": "error", "message": error}), 400

    conn.execute("UPDATE pix_pending SET status='done' WHERE token=?", (token,))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok", "sale_id": sale_id, "total": total})


@app.route("/pagar/<token>")
def pix_pay_page(token):
    conn = get_db()
    row = conn.execute("SELECT * FROM pix_pending WHERE token = ?", (token,)).fetchone()
    conn.close()
    return render_template("pix_pay.html", token=token, row=row)


# =============================================================================
# STRIPE - CHECKOUT REAL / SANDBOX
# =============================================================================
@app.route("/api/checkout/stripe/start", methods=["POST"])
@terminal_required
def api_stripe_start():
    data = request.get_json(silent=True) or {}
    cpf = normalize_cpf(data.get("cpf"))
    payment_method = (data.get("payment_method") or "").strip().lower()

    if len(cpf) != 11:
        return jsonify({"status": "error", "message": "Informe um CPF válido"}), 400
    if payment_method not in {"pix", "credito", "debito"}:
        return jsonify({"status": "error", "message": "Método não disponível no Stripe"}), 400

    conn = get_db()
    if not checkout_available(conn):
        conn.close()
        return jsonify({"status": "error", "message": "Checkout em modo de manutenção"}), 423
    settings = get_payment_settings(conn)
    if settings["simulation_mode"]:
        conn.close()
        return jsonify({"status": "error", "message": "O modo de simulação está ativo"}), 409
    if not settings["stripe_enabled"]:
        conn.close()
        return jsonify({"status": "error", "message": "Stripe está desativado no painel"}), 409
    if not stripe_is_ready():
        conn.close()
        return jsonify({"status": "error", "message": "Configure STRIPE_SECRET_KEY antes de usar o Stripe"}), 503
    if not ensure_customer_exists(conn, cpf):
        conn.close()
        return jsonify({"status": "error", "message": "Cadastre o nome do cliente antes do pagamento"}), 400

    items, total = get_cart_with_totals(conn)
    if not items:
        conn.close()
        return jsonify({"status": "error", "message": "Carrinho vazio"}), 400

    line_items = []
    for item in items:
        line_items.append({
            "price_data": {
                "currency": "brl",
                "product_data": {"name": item["name"]},
                "unit_amount": int(round(float(item["price"]) * 100)),
            },
            "quantity": int(item["quantity"]),
        })

    method_types = ["pix"] if payment_method == "pix" else ["card"]
    success_url = url_for("stripe_success", _external=True) + "?session_id={CHECKOUT_SESSION_ID}"
    cancel_url = url_for("checkout_page", _external=True) + "?pagamento=cancelado"

    try:
        checkout_session = stripe.checkout.Session.create(
            mode="payment",
            payment_method_types=method_types,
            line_items=line_items,
            success_url=success_url,
            cancel_url=cancel_url,
            metadata={"cpf": cpf, "payment_method": payment_method},
        )
    except Exception:
        app.logger.exception("Falha ao criar sessão no Stripe")
        conn.close()
        return jsonify({"status": "error", "message": "Não foi possível iniciar o pagamento"}), 502

    conn.execute(
        """INSERT OR REPLACE INTO stripe_pending
           (session_id, cpf, payment_method, total, status)
           VALUES (?, ?, ?, ?, 'pending')""",
        (checkout_session.id, cpf, payment_method, total),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok", "url": checkout_session.url})


REFUNDED = "A venda não pôde ser concluída e o pagamento foi estornado"
REFUND_FAILED = "A venda não pôde ser concluída e o estorno está pendente. Chame um atendente."


def finalize_stripe_session(session_id):
    """Registra a venda de um pagamento aprovado ou, se ela não puder ser feita, estorna."""
    if not stripe_is_ready():
        return None, "Stripe não configurado"

    try:
        checkout_session = stripe.checkout.Session.retrieve(session_id)
    except Exception:
        app.logger.exception("Falha ao consultar o Stripe")
        return None, "Não foi possível consultar o Stripe"

    if checkout_session.payment_status != "paid":
        return None, "O pagamento ainda não foi confirmado pelo Stripe"

    conn = get_db()
    # Serializa a finalização no SQLite para impedir venda duplicada caso
    # webhook e página de sucesso cheguem quase ao mesmo tempo.
    conn.execute("BEGIN IMMEDIATE")
    pending = conn.execute(
        "SELECT * FROM stripe_pending WHERE session_id = ?", (session_id,)
    ).fetchone()
    if pending is None:
        conn.rollback(); conn.close()
        return None, "Sessão de pagamento não encontrada no sistema"
    if pending["status"] == "done":
        sale_id = pending["sale_id"]
        conn.rollback(); conn.close()
        return sale_id, None

    if pending["status"] == "pending":
        if get_cart_with_totals(conn)[1] != pending["total"]:
            error = "O carrinho foi alterado durante o pagamento"
        else:
            sale_id, _, error = finalizar_venda(conn, pending["cpf"], pending["payment_method"])
        if not error:
            conn.execute(
                "UPDATE stripe_pending SET status='done', sale_id=? WHERE session_id=?",
                (sale_id, session_id),
            )
            conn.commit()
            conn.close()
            return sale_id, None
        app.logger.warning("Venda paga no Stripe não registrada: %s", error)
        # Marca antes de estornar: daqui em diante este pagamento não vira mais venda.
        conn.execute("UPDATE stripe_pending SET status='refunding' WHERE session_id=?", (session_id,))
    conn.commit()

    if pending["status"] != "refunded":
        try:
            stripe.Refund.create(
                payment_intent=checkout_session.payment_intent,
                idempotency_key=f"estorno-{session_id}",
            )
        except Exception:
            app.logger.exception("Falha ao estornar no Stripe")
            conn.close()
            return None, REFUND_FAILED
        conn.execute("UPDATE stripe_pending SET status='refunded' WHERE session_id=?", (session_id,))
        conn.commit()
    conn.close()
    return None, REFUNDED


@app.route("/stripe/success")
def stripe_success():
    # O webhook é a confirmação principal. Esta consulta server-to-server é apenas fallback
    # caso o webhook ainda não tenha sido processado quando o navegador retornar.
    session_id = request.args.get("session_id", "")
    sale_id, error = finalize_stripe_session(session_id)
    if error:
        result = {REFUNDED: "estornado", REFUND_FAILED: "estorno_pendente"}.get(error, "pendente")
        return redirect(url_for("checkout_page", pagamento=result))
    return redirect(url_for("sale_receipt", sale_id=sale_id))


@app.route("/api/stripe/webhook", methods=["POST"])
def stripe_webhook():
    if stripe is None or not STRIPE_WEBHOOK_SECRET:
        return "Webhook não configurado", 503

    payload = request.get_data()
    signature = request.headers.get("Stripe-Signature", "")
    try:
        event = stripe.Webhook.construct_event(payload, signature, STRIPE_WEBHOOK_SECRET)
    except Exception:
        return "Assinatura inválida", 400

    if event["type"] in {"checkout.session.completed", "checkout.session.async_payment_succeeded"}:
        checkout_session = event["data"]["object"]
        _, error = finalize_stripe_session(checkout_session["id"])
        if error == REFUND_FAILED:
            return error, 500  # O Stripe reenvia o aviso e o estorno é tentado de novo.

    return "ok", 200


# =============================================================================
# LOGIN ADMIN
# =============================================================================
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        ip = _client_ip()
        if _login_rate_limited(ip):
            flash("Muitas tentativas. Aguarde alguns minutos e tente novamente.")
            return render_template("admin_login.html"), 429
        username = request.form.get("username", "")[:80]
        password = request.form.get("password", "")
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM admin_users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            _clear_failed_logins(ip)
            reset_session(terminal=request.form.get("terminal") == "on")
            session["admin_logged_in"] = True
            session["admin_username"] = username
            session["_csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("admin_dashboard"))
        _record_failed_login(ip)
        flash("Usuário ou senha inválidos.")

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    reset_session(terminal=session.get("terminal"))
    return redirect(url_for("admin_login"))


@app.route("/admin/change-password", methods=["GET", "POST"])
@login_required
def admin_change_password():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        username = session.get("admin_username", "")

        # Login feito por RFID não corresponde a um admin_users.
        if username.startswith("RFID:"):
            flash("Entre com usuário e senha para alterar a senha administrativa.")
            return redirect(url_for("admin_dashboard"))

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM admin_users WHERE username = ?", (username,)
        ).fetchone()
        if not user or not check_password_hash(user["password_hash"], current):
            conn.close()
            flash("Senha atual incorreta.")
            return render_template("admin_change_password.html")
        if len(new) < 12:
            conn.close()
            flash("A nova senha precisa ter pelo menos 12 caracteres.")
            return render_template("admin_change_password.html")
        if new != confirm:
            conn.close()
            flash("A confirmação não confere com a nova senha.")
            return render_template("admin_change_password.html")

        conn.execute(
            "UPDATE admin_users SET password_hash=? WHERE username=?",
            (generate_password_hash(new), username),
        )
        conn.commit()
        conn.close()
        flash("Senha atualizada com sucesso!")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin_change_password.html")


# =============================================================================
# DASHBOARD: PRODUTOS / CLIENTES / HISTÓRICO
# =============================================================================
@app.route("/admin")
@login_required
def admin_dashboard():
    tab = request.args.get("tab", "overview")
    allowed = {"overview", "products", "customers", "sales", "reports", "payments", "system"}
    if tab not in allowed:
        tab = "overview"
    query = request.args.get("q", "").strip()

    conn = get_db()
    products = customers = sales = []
    app_settings = get_app_settings(conn)
    payment_settings = get_payment_settings(conn)
    admin_cards = conn.execute("SELECT * FROM admin_cards ORDER BY id").fetchall()

    totals = conn.execute("""SELECT
        (SELECT COUNT(*) FROM products) AS products,
        (SELECT COUNT(*) FROM customers) AS customers,
        (SELECT COUNT(*) FROM sales WHERE COALESCE(status,'completed')='completed') AS sales,
        (SELECT COALESCE(SUM(total),0) FROM sales WHERE COALESCE(status,'completed')='completed') AS revenue,
        (SELECT COUNT(*) FROM products WHERE stock <= ?) AS low_stock
    """, (app_settings["low_stock_threshold"],)).fetchone()

    overview = {
        "sales_today": conn.execute("SELECT COUNT(*) n FROM sales WHERE date(created_at)=date('now','localtime') AND COALESCE(status,'completed')='completed'").fetchone()["n"],
        "revenue_today": conn.execute("SELECT COALESCE(SUM(total),0) v FROM sales WHERE date(created_at)=date('now','localtime') AND COALESCE(status,'completed')='completed'").fetchone()["v"],
        "top_products": conn.execute("""SELECT product_name, SUM(quantity) qty, SUM(quantity*unit_price) revenue
            FROM sale_items si JOIN sales s ON s.id=si.sale_id WHERE COALESCE(s.status,'completed')='completed' GROUP BY product_name ORDER BY qty DESC LIMIT 5""").fetchall(),
        "recent_sales": conn.execute("""SELECT s.*, COALESCE(c.name,'Cliente') customer_name FROM sales s
            LEFT JOIN customers c ON c.cpf=s.cpf ORDER BY s.id DESC LIMIT 6""").fetchall(),
        "payment_mix": conn.execute("SELECT payment_method, COUNT(*) qty, COALESCE(SUM(total),0) total FROM sales GROUP BY payment_method ORDER BY qty DESC").fetchall(),
        "low_stock_products": conn.execute("SELECT * FROM products WHERE stock <= ? ORDER BY stock ASC, name LIMIT 8", (app_settings["low_stock_threshold"],)).fetchall(),
    }

    if tab == "products":
        if query:
            like=f"%{query}%"
            products=conn.execute("SELECT * FROM products WHERE name LIKE ? OR category LIKE ? OR tag_uid LIKE ? ORDER BY name",(like,like,like.upper())).fetchall()
        else:
            products=conn.execute("SELECT * FROM products ORDER BY name").fetchall()
    elif tab == "customers":
        like=f"%{query}%"; digits=normalize_cpf(query); cpf_like=f"%{digits}%" if digits else "%__none__%"
        where="WHERE c.name LIKE ? OR c.cpf LIKE ?" if query else ""
        params=(like,cpf_like) if query else ()
        customers=conn.execute(f"""SELECT c.*, COUNT(s.id) sale_count, COALESCE(SUM(s.total),0) total_spent, MAX(s.created_at) last_purchase
            FROM customers c LEFT JOIN sales s ON s.cpf=c.cpf AND COALESCE(s.status,'completed')='completed' {where} GROUP BY c.id ORDER BY c.name""",params).fetchall()
    elif tab == "reports":
        pass
    elif tab == "sales":
        like=f"%{query}%"; digits=normalize_cpf(query); cpf_like=f"%{digits}%" if digits else "%__none__%"
        where="WHERE c.name LIKE ? OR s.cpf LIKE ? OR CAST(s.id AS TEXT) LIKE ?" if query else ""
        params=(like,cpf_like,like) if query else ()
        sales=conn.execute(f"""SELECT s.*, COALESCE(c.name,'Cliente não cadastrado') customer_name
            FROM sales s LEFT JOIN customers c ON c.cpf=s.cpf {where} ORDER BY s.created_at DESC LIMIT 200""",params).fetchall()

    # Relatórios: período escolhido ou últimos 30 dias.
    date_from = request.args.get("from", "").strip()
    date_to = request.args.get("to", "").strip()
    if not date_from:
        date_from = (datetime.now() - timedelta(days=29)).strftime("%Y-%m-%d")
    if not date_to:
        date_to = datetime.now().strftime("%Y-%m-%d")
    report_rows = conn.execute(
        """SELECT date(created_at) day, COUNT(*) sales_count, COALESCE(SUM(total),0) revenue
           FROM sales WHERE date(created_at) BETWEEN ? AND ?
           AND COALESCE(status,'completed')='completed'
           GROUP BY date(created_at) ORDER BY day""",
        (date_from, date_to),
    ).fetchall()
    payment_report = conn.execute(
        """SELECT payment_method, COUNT(*) sales_count, COALESCE(SUM(total),0) revenue
           FROM sales WHERE date(created_at) BETWEEN ? AND ?
           AND COALESCE(status,'completed')='completed'
           GROUP BY payment_method ORDER BY revenue DESC""",
        (date_from, date_to),
    ).fetchall()
    report_total = sum(float(r["revenue"]) for r in report_rows)
    report_count = sum(int(r["sales_count"]) for r in report_rows)
    max_day_revenue = max([float(r["revenue"]) for r in report_rows] or [1.0])
    report_data = {
        "date_from": date_from, "date_to": date_to, "days": report_rows,
        "payments": payment_report, "total": report_total, "count": report_count,
        "ticket": (report_total / report_count if report_count else 0),
        "max_day_revenue": max_day_revenue,
    }

    device_status = get_device_status(conn)
    system_data = {
        "last_scans": conn.execute("SELECT * FROM scan_events ORDER BY id DESC LIMIT 12").fetchall(),
        "audit": conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 20").fetchall(),
        "movements": conn.execute("""SELECT im.*, p.name product_name FROM inventory_movements im
            LEFT JOIN products p ON p.id=im.product_id ORDER BY im.id DESC LIMIT 20""").fetchall(),
        "state": conn.execute("SELECT * FROM system_state WHERE id=1").fetchone(),
    }
    conn.close()
    return render_template("admin_dashboard.html", tab=tab, query=query, products=products, customers=customers,
        sales=sales, totals=totals, overview=overview, system_data=system_data, admin_cards=admin_cards,
        payment_settings=payment_settings, app_settings=app_settings, stripe_ready=stripe_is_ready(),
        stripe_package_installed=stripe is not None, app_version=APP_VERSION, report_data=report_data,
        device_status=device_status)


@app.route("/admin/payments", methods=["POST"])
@login_required
def admin_payment_settings_save():
    def checked(name):
        return 1 if request.form.get(name) == "on" else 0

    conn = get_db()
    conn.execute(
        """UPDATE payment_settings
           SET simulation_mode=?, stripe_enabled=?, pix_enabled=?,
               credit_enabled=?, debit_enabled=?, cash_enabled=?
           WHERE id=1""",
        (
            checked("simulation_mode"),
            checked("stripe_enabled"),
            checked("pix_enabled"),
            checked("credit_enabled"),
            checked("debit_enabled"),
            checked("cash_enabled"),
        ),
    )
    audit(conn, "update_payment_settings", "settings", 1, "Configurações de pagamento atualizadas")
    conn.commit()
    conn.close()
    flash("Configurações de pagamento salvas.")
    return redirect(url_for("admin_dashboard", tab="payments"))


@app.route("/admin/products/new", methods=["GET", "POST"])
@login_required
def admin_new_product():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        price = request.form.get("price", "0").replace(",", ".")
        stock = request.form.get("stock", "0")
        category = request.form.get("category", "").strip()
        tag_uid = request.form.get("tag_uid", "").strip().upper() or None
        conn = get_db()
        try:
            cur = conn.execute(
                """INSERT INTO products (name, price, stock, category, tag_uid)
                   VALUES (?, ?, ?, ?, ?)""",
                (name, float(price), int(stock), category, tag_uid),
            )
            product_id = cur.lastrowid
            stock_movement(conn, product_id, "create", int(stock), int(stock), "Cadastro inicial")
            audit(conn, "create_product", "product", product_id, name)
            conn.commit()
        except Exception as exc:
            flash(f"Erro ao salvar produto: {exc}")
        finally:
            conn.close()
        return redirect(url_for("admin_dashboard", tab="products"))
    return render_template("admin_product_form.html", product=None)


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@login_required
def admin_edit_product(product_id):
    conn = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        price = request.form.get("price", "0").replace(",", ".")
        stock = request.form.get("stock", "0")
        category = request.form.get("category", "").strip()
        tag_uid = request.form.get("tag_uid", "").strip().upper() or None
        old_product = conn.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
        conn.execute(
            """UPDATE products SET name=?, price=?, stock=?, category=?, tag_uid=? WHERE id=?""",
            (name, float(price), int(stock), category, tag_uid, product_id),
        )
        if old_product and int(stock) != int(old_product["stock"]):
            stock_movement(conn, product_id, "manual", int(stock)-int(old_product["stock"]), int(stock), "Edição administrativa")
        audit(conn, "edit_product", "product", product_id, name)
        conn.commit()
        conn.close()
        return redirect(url_for("admin_dashboard", tab="products"))

    product = conn.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
    conn.close()
    return render_template("admin_product_form.html", product=product)


@app.route("/admin/products/<int:product_id>/delete", methods=["POST"])
@login_required
def admin_delete_product(product_id):
    conn = get_db()
    product = conn.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
    if product:
        audit(conn, "delete_product", "product", product_id, product["name"])
    conn.execute("DELETE FROM products WHERE id=?", (product_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_dashboard", tab="products"))


# Pareamento de tag de produto
@app.route("/admin/api/pairing/start", methods=["POST"])
@login_required
def admin_pairing_start():
    conn = get_db()
    conn.execute(
        "UPDATE system_state SET mode='pairing', last_scanned_uid=NULL, last_scan_status=NULL WHERE id=1"
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/admin/api/pairing/status")
@login_required
def admin_pairing_status():
    conn = get_db()
    state = conn.execute("SELECT * FROM system_state WHERE id=1").fetchone()
    conn.close()
    return jsonify({"uid": state["last_scanned_uid"], "status": state["last_scan_status"]})


@app.route("/admin/api/pairing/stop", methods=["POST"])
@login_required
def admin_pairing_stop():
    conn = get_db()
    conn.execute("UPDATE system_state SET mode='cart' WHERE id=1")
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


# Pareamento do cartão de gerente
@app.route("/admin/api/card/start", methods=["POST"])
@login_required
def admin_card_pairing_start():
    conn = get_db()
    conn.execute(
        "UPDATE system_state SET mode='admin_pairing', last_scanned_uid=NULL, last_scan_status=NULL WHERE id=1"
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/admin/api/card/status")
@login_required
def admin_card_pairing_status():
    conn = get_db()
    state = conn.execute("SELECT * FROM system_state WHERE id=1").fetchone()
    conn.close()
    return jsonify({"uid": state["last_scanned_uid"], "status": state["last_scan_status"]})


@app.route("/admin/api/card/save", methods=["POST"])
@login_required
def admin_card_save():
    data = request.get_json(silent=True) or {}
    uid = (data.get("uid") or "").strip().upper()
    label = (data.get("label") or "Cartão gerente").strip() or "Cartão gerente"
    if not uid:
        return jsonify({"status": "error", "message": "Nenhum UID informado"}), 400

    conn = get_db()
    conn.execute(
        """INSERT INTO admin_cards (uid, label, active)
           VALUES (?, ?, 1)
           ON CONFLICT(uid) DO UPDATE SET label=excluded.label, active=1""",
        (uid, label),
    )
    conn.execute("UPDATE system_state SET mode='cart' WHERE id=1")
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})


@app.route("/admin/cards/<int:card_id>/delete", methods=["POST"])
@login_required
def admin_card_delete(card_id):
    conn = get_db()
    conn.execute("DELETE FROM admin_cards WHERE id=?", (card_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin_dashboard", tab="products"))


@app.route("/admin/settings", methods=["POST"])
@login_required
def admin_app_settings_save():
    store_name=(request.form.get("store_name") or "Smart Checkout RFID").strip()[:80]
    terminal_name=(request.form.get("terminal_name") or "Terminal 01").strip()[:50]
    try: threshold=max(0,min(999,int(request.form.get("low_stock_threshold","3"))))
    except ValueError: threshold=3
    maintenance = 1 if request.form.get("maintenance_mode") == "on" else 0
    conn=get_db()
    conn.execute("UPDATE app_settings SET store_name=?, terminal_name=?, low_stock_threshold=?, maintenance_mode=? WHERE id=1",(store_name,terminal_name,threshold,maintenance))
    audit(conn,"update_app_settings","settings",1,f"{store_name} / {terminal_name} / estoque baixo <= {threshold} / manutenção={maintenance}")
    conn.commit(); conn.close()
    flash("Configurações gerais salvas.")
    return redirect(url_for("admin_dashboard",tab="system"))

@app.route("/admin/products/<int:product_id>/stock", methods=["POST"])
@login_required
def admin_adjust_stock(product_id):
    try: delta=int(request.form.get("delta","0"))
    except ValueError: delta=0
    if delta == 0: return redirect(url_for("admin_dashboard",tab="products"))
    conn=get_db(); p=conn.execute("SELECT * FROM products WHERE id=?",(product_id,)).fetchone()
    if not p: conn.close(); return "Produto não encontrado",404
    new_stock=max(0,int(p["stock"])+delta); actual_delta=new_stock-int(p["stock"])
    conn.execute("UPDATE products SET stock=? WHERE id=?",(new_stock,product_id))
    stock_movement(conn,product_id,"manual",actual_delta,new_stock,"Ajuste rápido no painel")
    audit(conn,"adjust_stock","product",product_id,f"{actual_delta:+d} => {new_stock}")
    conn.commit(); conn.close()
    return redirect(url_for("admin_dashboard",tab="products"))

@app.route("/admin/customer/<int:customer_id>")
@login_required
def admin_customer_detail(customer_id):
    conn=get_db(); customer=conn.execute("SELECT * FROM customers WHERE id=?",(customer_id,)).fetchone()
    if not customer: conn.close(); return "Cliente não encontrado",404
    sales=conn.execute("SELECT * FROM sales WHERE cpf=? ORDER BY id DESC",(customer["cpf"],)).fetchall()
    conn.close(); return render_template("admin_customer_detail.html",customer=customer,sales=sales)

@app.route("/admin/customer/<int:customer_id>/edit", methods=["GET", "POST"])
@login_required
def admin_customer_edit(customer_id):
    conn = get_db()
    customer = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    if not customer:
        conn.close(); return "Cliente não encontrado", 404
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()[:80]
        cpf = normalize_cpf(request.form.get("cpf"))
        if len(name) < 2 or (cpf != customer["cpf"] and not cpf_is_valid(cpf)):
            conn.close(); flash("Informe nome e CPF válidos.")
            return render_template("admin_customer_form.html", customer=customer)
        try:
            old_cpf = customer["cpf"]
            conn.execute("UPDATE customers SET name=?, cpf=? WHERE id=?", (name, cpf, customer_id))
            # As vendas usam CPF como vínculo histórico; atualiza para não quebrar o relacionamento lógico.
            if old_cpf != cpf:
                conn.execute("UPDATE sales SET cpf=? WHERE cpf=?", (cpf, old_cpf))
            audit(conn, "edit_customer", "customer", customer_id, name)
            conn.commit()
        except Exception as exc:
            conn.rollback(); conn.close(); flash(f"Não foi possível atualizar: {exc}")
            return redirect(url_for("admin_customer_edit", customer_id=customer_id))
        conn.close(); flash("Cliente atualizado.")
        return redirect(url_for("admin_customer_detail", customer_id=customer_id))
    conn.close()
    return render_template("admin_customer_form.html", customer=customer)


@app.route("/admin/sales/<int:sale_id>")
@login_required
def admin_sale_detail(sale_id):
    conn=get_db(); sale=conn.execute("""SELECT s.*, COALESCE(c.name,'Cliente') customer_name FROM sales s LEFT JOIN customers c ON c.cpf=s.cpf WHERE s.id=?""",(sale_id,)).fetchone()
    if not sale: conn.close(); return "Venda não encontrada",404
    items=conn.execute("SELECT * FROM sale_items WHERE sale_id=? ORDER BY id",(sale_id,)).fetchall(); conn.close()
    return render_template("admin_sale_detail.html",sale=sale,items=items)

@app.route("/receipt/<int:sale_id>")
def sale_receipt(sale_id):
    if not is_terminal():
        return redirect(url_for("checkout_page"))
    conn = get_db()
    sale = conn.execute(
        """SELECT s.*, COALESCE(c.name,'Cliente') customer_name
           FROM sales s LEFT JOIN customers c ON c.cpf=s.cpf WHERE s.id=?""",
        (sale_id,),
    ).fetchone()
    if not sale:
        conn.close(); return "Venda não encontrada", 404
    items = conn.execute("SELECT * FROM sale_items WHERE sale_id=? ORDER BY id", (sale_id,)).fetchall()
    settings = get_app_settings(conn); conn.close()
    return render_template("receipt.html", sale=sale, items=items, app_settings=settings)


@app.route("/admin/sales/<int:sale_id>/cancel", methods=["POST"])
@login_required
def admin_sale_cancel(sale_id):
    reason = (request.form.get("reason") or "Cancelamento administrativo").strip()[:160]
    conn = get_db()
    sale = conn.execute("SELECT * FROM sales WHERE id=?", (sale_id,)).fetchone()
    if not sale:
        conn.close(); return "Venda não encontrada", 404
    if (sale["status"] or "completed") == "canceled":
        conn.close(); flash("Essa venda já foi cancelada.")
        return redirect(url_for("admin_sale_detail", sale_id=sale_id))
    items = conn.execute("SELECT * FROM sale_items WHERE sale_id=?", (sale_id,)).fetchall()
    for item in items:
        if item["product_id"] is None:
            continue
        product = conn.execute("SELECT stock FROM products WHERE id=?", (item["product_id"],)).fetchone()
        if product:
            new_stock = int(product["stock"]) + int(item["quantity"])
            conn.execute("UPDATE products SET stock=? WHERE id=?", (new_stock, item["product_id"]))
            stock_movement(conn, item["product_id"], "return", int(item["quantity"]), new_stock, f"Cancelamento venda #{sale_id}")
    conn.execute(
        "UPDATE sales SET status='canceled', canceled_at=CURRENT_TIMESTAMP, cancellation_reason=? WHERE id=?",
        (reason, sale_id),
    )
    audit(conn, "cancel_sale", "sale", sale_id, reason)
    conn.commit(); conn.close(); flash(f"Venda #{sale_id} cancelada e estoque devolvido.")
    return redirect(url_for("admin_sale_detail", sale_id=sale_id))


@app.route("/admin/export/<kind>.csv")
@login_required
def admin_export_csv(kind):
    conn=get_db(); output=StringIO(); w=csv.writer(output,delimiter=';')
    if kind=="sales":
        w.writerow(["venda","cpf","cliente","pagamento","total","data"])
        rows=conn.execute("""SELECT s.*, COALESCE(c.name,'') customer_name FROM sales s LEFT JOIN customers c ON c.cpf=s.cpf ORDER BY s.id DESC""").fetchall()
        for r in rows:w.writerow([r["id"],r["cpf"],r["customer_name"],r["payment_method"],f'{r["total"]:.2f}',r["created_at"]])
    elif kind=="products":
        w.writerow(["id","produto","categoria","preco","estoque","uid_rfid"])
        for r in conn.execute("SELECT * FROM products ORDER BY name"):w.writerow([r["id"],r["name"],r["category"] or '',f'{r["price"]:.2f}',r["stock"],r["tag_uid"] or ''])
    elif kind=="customers":
        w.writerow(["id","cpf","nome","cadastro"])
        for r in conn.execute("SELECT * FROM customers ORDER BY name"):w.writerow([r["id"],r["cpf"],r["name"],r["created_at"]])
    else: conn.close(); return "Exportação inválida",404
    audit(conn,"export_csv",kind,None,f"Exportação {kind}"); conn.commit(); conn.close()
    resp=make_response('\ufeff'+output.getvalue()); resp.headers["Content-Type"]="text/csv; charset=utf-8"; resp.headers["Content-Disposition"]=f"attachment; filename=smartcheckout_{kind}.csv"; return resp

@app.route("/api/device/heartbeat", methods=["POST"])
def api_device_heartbeat():
    if not _device_authorized():
        return jsonify({"status": "error", "message": "Terminal não autorizado"}), 401
    data = request.get_json(silent=True) or {}
    terminal_id = str(data.get("terminal_id") or "esp32-01")[:50]
    firmware = str(data.get("firmware_version") or "")[:40]
    ip_address = str(data.get("ip_address") or request.remote_addr or "")[:45]
    rc522_version = str(data.get("rc522_version") or "")[:20]
    try: wifi_rssi = int(data.get("wifi_rssi", 0))
    except (TypeError, ValueError): wifi_rssi = 0
    try: uptime_ms = int(data.get("uptime_ms", 0))
    except (TypeError, ValueError): uptime_ms = 0
    reader_ok = 1 if data.get("reader_ok") else 0
    conn = get_db()
    conn.execute(
        """UPDATE device_status SET terminal_id=?, firmware_version=?, ip_address=?, wifi_rssi=?,
           rc522_version=?, reader_ok=?, uptime_ms=?, last_seen=CURRENT_TIMESTAMP WHERE id=1""",
        (terminal_id, firmware, ip_address, wifi_rssi, rc522_version, reader_ok, uptime_ms),
    )
    conn.commit(); conn.close()
    return jsonify({"status": "ok", "server_version": APP_VERSION})


@app.route("/api/device/status")
@login_required
def api_device_status():
    conn = get_db(); status = get_device_status(conn); conn.close()
    return jsonify(status)


@app.route("/api/health")
def api_health():
    # Endpoint público mínimo: não expõe dados internos, IP, estoque ou contagens.
    return jsonify({"status": "ok", "version": APP_VERSION})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
