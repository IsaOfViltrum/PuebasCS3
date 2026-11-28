import os
import re
import json
import base64
import socket
import sqlite3
import logging
import platform
import ipaddress
import subprocess
from urllib.parse import urlparse
from functools import wraps
from flask import (
    Flask, request, session, redirect, url_for,
    render_template_string, g, jsonify, abort, make_response
)
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import requests

app = Flask(__name__)

# V08 & V10: Secretos cargados desde variables de entorno y configuracion segura
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)
app.config["DEBUG"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("HTTPS_ENABLED", "0") == "1"

DB_PATH = os.environ.get("DB_PATH", "tienda.db")
FACTURAS_DIR = os.path.abspath("facturas")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "Admin1234!")
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "sk_test_masked_key_env")

# Dominios permitidos para vista previa (prevencion SSRF)
DOMINIOS_PERMITIDOS = {"example.com", "www.example.com", "httpbin.org"}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tiendasegura")

# Metricas Prometheus para observabilidad
if os.environ.get("DEBUG_METRICS") == "1":
    try:
        from prometheus_flask_exporter import PrometheusMetrics
        PrometheusMetrics(app)
    except Exception:
        pass


# Cabeceras de seguridad HTTP (Mitigacion alertas OWASP ZAP)
@app.after_request
def aplicar_cabeceras_seguridad(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none';"
    )
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Server"] = "TiendaSegura"
    return response


# Proteccion CSRF simple basada en sesion
def generar_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = base64.urlsafe_b64encode(os.urandom(24)).decode("utf-8")
    return session["_csrf_token"]


def validar_csrf():
    token_sesion = session.get("_csrf_token")
    token_form = request.form.get("csrf_token")
    if not token_sesion or not token_form or token_sesion != token_form:
        abort(403, description="Token CSRF invalido o ausente.")


app.jinja_env.globals["csrf_token"] = generar_csrf_token


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("rol") != "admin":
            abort(403, description="Acceso denegado: se requieren privilegios de administrador.")
        return f(*args, **kwargs)
    return decorated


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    with open(os.path.join(FACTURAS_DIR, "F-1001.txt"), "w", encoding="utf-8") as f:
        f.write("Factura F-1001 - Cliente: Juan Perez - Total: $49.990 CLP\n")

    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE,
            password TEXT,
            email TEXT,
            rut TEXT,
            tarjeta TEXT,
            rol TEXT
        );
        CREATE TABLE IF NOT EXISTS productos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT,
            precio INTEGER,
            stock INTEGER
        );
        CREATE TABLE IF NOT EXISTS comentarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            autor TEXT,
            texto TEXT
        );
    """)

    # V09: Contrasenas almacenadas con hash fuerte y salt (PBKDF2/scrypt)
    usuarios_demo = [
        (ADMIN_USER, generate_password_hash(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "****-****-****-1111", "admin"),
        ("jperez", generate_password_hash("123456"), "jperez@correo.cl", "15.234.567-8", "****-****-****-4444", "cliente"),
        ("mgonzalez", generate_password_hash("qwerty"), "mgonzalez@correo.cl", "18.765.432-K", "****-****-****-1881", "cliente"),
    ]
    for u in usuarios_demo:
        cur.execute(
            "INSERT OR IGNORE INTO usuarios (usuario, password, email, rut, tarjeta, rol) VALUES (?, ?, ?, ?, ?, ?)",
            u
        )

    if cur.execute("SELECT COUNT(*) FROM productos").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO productos (nombre, precio, stock) VALUES (?, ?, ?)",
            [
                ("Notebook Pro 14", 899990, 5),
                ("Mouse Inalambrico", 19990, 30),
                ("Teclado Mecanico", 59990, 12),
                ("Monitor 27 4K", 329990, 7),
            ],
        )
    con.commit()
    con.close()


BASE = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>TiendaSegura</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 900px; margin: 24px auto; padding: 0 16px; }
    nav a { margin-right: 12px; }
    .card { border: 1px solid #ccc; padding: 12px; margin: 10px 0; border-radius: 6px; }
    .warn { background: #fff3cd; padding: 8px; border: 1px solid #ffeeba; }
  </style>
</head>
<body>
  <h1>TiendaSegura</h1>
  <nav>
    <a href="/">Inicio</a>
    <a href="/buscar">Buscar</a>
    <a href="/comentarios">Comentarios</a>
    <a href="/factura?archivo=F-1001.txt">Factura</a>
    <a href="/diagnostico">Diagnostico</a>
    <a href="/preferencias">Preferencias</a>
    <a href="/vista-previa">Vista previa</a>
    <a href="/login">Login</a>
    <a href="/logout">Salir</a>
  </nav>
  <hr>
  {{ contenido | safe }}
</body>
</html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


@app.route("/")
def index():
    productos = get_db().execute("SELECT id, nombre, precio, stock FROM productos").fetchall()
    items = "".join(
        f"<div class='card'><b>{escape(p['nombre'])}</b> - ${int(p['precio'])} (stock: {int(p['stock'])})</div>"
        for p in productos
    )
    usuario = escape(session.get("usuario", "invitado"))
    return pagina(f"<p>Sesion actual: <b>{usuario}</b></p>{items}")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        token = generar_csrf_token()
        return pagina(f"""
        <h2>Iniciar sesion</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="{token}">
          Usuario: <input name="usuario" required><br><br>
          Contrasena: <input name="password" type="password" required><br><br>
          <button type="submit">Ingresar</button>
        </form>
        """)

    validar_csrf()
    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")

    # V11: No registrar contrasenas en los logs
    log.info("Intento de autenticacion para el usuario=%s", usuario)

    # V01: Consulta SQL parametrizada
    fila = get_db().execute(
        "SELECT * FROM usuarios WHERE usuario = ?",
        (usuario,)
    ).fetchone()

    # V09: Verificacion segura de hash con salt
    if fila and check_password_hash(fila["password"], password):
        session.clear()
        session["id"] = fila["id"]
        session["usuario"] = fila["usuario"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(url_for("perfil", user_id=fila["id"])))
        # V10: Cookie protegida con HttpOnly y SameSite
        resp.set_cookie(
            "recordar_usuario",
            fila["usuario"],
            httponly=True,
            samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"]
        )
        return resp

    # V02: Escape HTML de entrada de usuario
    return pagina(f"<p class='warn'>Credenciales invalidas para {escape(usuario)}</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/perfil/<int:user_id>")
@login_required
def perfil(user_id):
    # V07: Control de acceso para evitar IDOR (solo propio perfil o admin)
    if session.get("id") != user_id and session.get("rol") != "admin":
        abort(403, description="No autorizado para ver este perfil.")

    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>Usuario no encontrado</p>"), 404

    return pagina(f"""
    <h2>Perfil de {escape(fila['usuario'])}</h2>
    <ul>
      <li>Email: {escape(fila['email'])}</li>
      <li>RUT: {escape(fila['rut'])}</li>
      <li>Tarjeta registrada: {escape(fila['tarjeta'])}</li>
      <li>Rol: {escape(fila['rol'])}</li>
    </ul>
    """)


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "").strip()
    # V01: Consulta SQL parametrizada con LIKE
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        (f"%{q}%",)
    ).fetchall()
    resultados = "".join(f"<li>{escape(f['nombre'])} - ${int(f['precio'])}</li>" for f in filas)
    return pagina(f"""
    <h2>Buscar productos</h2>
    <form>
      <input name="q" value="{escape(q)}">
      <button type="submit">Buscar</button>
    </form>
    <p>Resultados para: <b>{escape(q)}</b></p>
    <ul>{resultados}</ul>
    """)


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        validar_csrf()
        autor = request.form.get("autor", "anonimo").strip()[:50]
        texto = request.form.get("texto", "").strip()[:500]
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios ORDER BY id DESC").fetchall()
    # V02: Escape HTML en comentarios almacenados (previene Stored XSS)
    lista = "".join(f"<div class='card'><b>{escape(f['autor'])}:</b> {escape(f['texto'])}</div>" for f in filas)
    token = generar_csrf_token()
    return pagina(f"""
    <h2>Comentarios de clientes</h2>
    <form method="post">
      <input type="hidden" name="csrf_token" value="{token}">
      Autor: <input name="autor" maxlength="50" required><br><br>
      Comentario: <textarea name="texto" maxlength="500" required></textarea><br><br>
      <button type="submit">Publicar</button>
    </form>
    {lista}
    """)


@app.route("/diagnostico")
@login_required
def diagnostico():
    host = request.args.get("host", "8.8.8.8").strip()
    # V03: Validacion estricta de IP/hostname (solo caracteres alfanumericos, puntos y guiones)
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,64}", host) or host.startswith("-"):
        return pagina("<p class='warn'>Formato de host invalido.</p>"), 400

    opcion = "-n" if platform.system().lower().startswith("win") else "-c"
    try:
        # V03: Ejecucion sin shell=True y con lista de argumentos
        salida = subprocess.check_output(
            ["ping", opcion, "1", host],
            shell=False,
            stderr=subprocess.STDOUT,
            timeout=5
        ).decode(errors="ignore")
    except subprocess.TimeoutExpired:
        salida = "Tiempo de espera agotado al ejecutar ping."
    except subprocess.CalledProcessError as e:
        salida = e.output.decode(errors="ignore")
    except Exception:
        salida = "No fue posible ejecutar la prueba de conectividad."

    return pagina(f"<pre>{escape(salida)}</pre>")


@app.route("/factura")
@login_required
def factura():
    archivo = request.args.get("archivo", "F-1001.txt")
    # V05: Sanitizacion contra Path Traversal
    nombre_seguro = secure_filename(os.path.basename(archivo))
    if not nombre_seguro:
        return pagina("<p>Nombre de archivo invalido</p>"), 400

    ruta = os.path.abspath(os.path.join(FACTURAS_DIR, nombre_seguro))
    if not ruta.startswith(FACTURAS_DIR + os.sep) or not os.path.isfile(ruta):
        return pagina("<p>Factura no encontrada</p>"), 404

    with open(ruta, "r", encoding="utf-8", errors="ignore") as f:
        contenido = f.read()
    return pagina(f"<pre>{escape(contenido)}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        validar_csrf()
        datos = request.form.get("datos", "").strip()
        try:
            # V04: Deserializacion segura con JSON en lugar de pickle
            decodificado = base64.b64decode(datos).decode("utf-8")
            prefs = json.loads(decodificado)
            if not isinstance(prefs, dict):
                raise ValueError("Formato invalido")
            prefs_seguras = {str(k)[:30]: str(v)[:50] for k, v in prefs.items()}
            return pagina(f"<p>Preferencias importadas: {escape(json.dumps(prefs_seguras))}</p>")
        except Exception as e:
            return pagina(f"<p class='warn'>Datos de preferencias invalidos: {escape(str(e))}</p>"), 400

    ejemplo = base64.b64encode(json.dumps({"tema": "oscuro"}).encode("utf-8")).decode("utf-8")
    token = generar_csrf_token()
    return pagina(f"""
    <h2>Importar preferencias (JSON Base64)</h2>
    <form method="post">
      <input type="hidden" name="csrf_token" value="{token}">
      <input name="datos" size="60" value="{ejemplo}">
      <button type="submit">Importar</button>
    </form>
    """)


def es_url_segura(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    hostname = parsed.hostname.lower()
    if hostname not in DOMINIOS_PERMITIDOS:
        return False
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(hostname))
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
    except Exception:
        return False
    return True


@app.route("/vista-previa")
@login_required
def vista_previa():
    url = request.args.get("url", "https://example.com").strip()
    # V06: Validacion anti-SSRF (lista blanca de dominios y bloqueo de IPs privadas)
    if not es_url_segura(url):
        return pagina("<p class='warn'>URL no permitida por politicas de seguridad (SSRF).</p>"), 400
    try:
        r = requests.get(url, timeout=3, allow_redirects=False)
        return pagina(f"<p>Status: {r.status_code}</p><pre>{escape(r.text[:500])}</pre>")
    except Exception as e:
        return pagina(f"<p class='warn'>No se pudo obtener la vista previa: {escape(str(e))}</p>"), 502


@app.route("/admin/usuarios")
@admin_required
def admin_usuarios():
    # V07: Validacion de rol basada unicamente en la sesion del servidor
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    items = "".join(f"<li>{int(f['id'])} - {escape(f['usuario'])} ({escape(f['rol'])})</li>" for f in filas)
    return pagina(f"<h2>Panel de administracion</h2><ul>{items}</ul>")


@app.route("/api/pagos/config")
@admin_required
def pagos_config():
    # V08: Protegido solo para administradores y clave enmascarada
    clave_enmascarada = API_KEY_PAGOS[:6] + "****" if len(API_KEY_PAGOS) > 6 else "****"
    return jsonify({"gateway": "pagos-cl", "api_key": clave_enmascarada})


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    init_db()
    # V10: Modo debug desactivado en ejecucion
    host_bind = os.environ.get("FLASK_HOST", "0.0.0.0")  # nosec B104
    app.run(host=host_bind, port=5000, debug=False)