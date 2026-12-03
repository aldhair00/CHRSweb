#!/usr/bin/env python3
"""
Mini-SIEM del SSDC (laboratorio de Seguridad Informática, UTEQ).

Flujo:  backend (Spring Boot) --JSON Lines--> este módulo --> reglas de correlación
        --> SQLite (eventos y alertas) --> dashboard web en el puerto 8081.

Solo usa la biblioteca estándar de Python (sin dependencias).
Reglas R1-R6: las del simulador SIEM mostrado en clase. R7 y R8 son adicionales.
"""
import json
import os
import re
import sqlite3
import threading
import time
import ipaddress
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

# ───────────────────────── Configuración (variables de entorno) ─────────────────────────
LOG_PATH = os.environ.get("SIEM_LOG_PATH", "/var/log/ssdc/security-events.jsonl")
DB_PATH = os.environ.get("SIEM_DB_PATH", "/data/siem.db")
IOC_FILE = os.environ.get("SIEM_IOC_FILE", "/app/ioc.txt")
PORT = int(os.environ.get("SIEM_PORT", "8081"))
PRIVILEGED = {u.strip() for u in os.environ.get("SIEM_PRIVILEGED_USERS", "admin").split(",") if u.strip()}
ALLOWED_NETS = [ipaddress.ip_network(n.strip(), strict=False)
                for n in os.environ.get("SIEM_ALLOWED_NETS",
                                        "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16").split(",")
                if n.strip()]
R1_MIN_FAILS = int(os.environ.get("R1_MIN_FAILS", "5"))      # fallos de una cuenta en 5 min
R2_PRIOR_FAILS = int(os.environ.get("R2_PRIOR_FAILS", "3"))  # fallos previos al éxito (10 min)
R4_MIN_EXPORTS = int(os.environ.get("R4_MIN_EXPORTS", "5"))  # descargas de reportes en 5 min
R7_MIN_USERS = int(os.environ.get("R7_MIN_USERS", "5"))      # cuentas distintas fallando desde una IP
R8_MAX_REQ_10S = int(os.environ.get("R8_MAX_REQ_10S", "100"))  # peticiones por IP en 10 s
COOLDOWN = int(os.environ.get("SIEM_COOLDOWN_S", "300"))     # no repetir la misma alerta durante X s
EXPORT_RE = re.compile(r"(acta-pdf|informe-pdf|reporte|excel|export|descargar)", re.I)

RULES = {
    "R1": dict(nombre="Fuerza bruta contra una cuenta", sev="alta", origen="Simulador SIEM de clase",
               desc=f"{R1_MIN_FAILS} o más inicios de sesión fallidos de la misma cuenta en 5 minutos."),
    "R2": dict(nombre="Inicio exitoso tras fallos repetidos", sev="alta", origen="Simulador SIEM de clase",
               desc=f"Inicio exitoso de una cuenta con {R2_PRIOR_FAILS} o más fallos en los 10 minutos previos (crítica si la cuenta es privilegiada)."),
    "R3": dict(nombre="Cuenta privilegiada desde red no permitida", sev="critica", origen="Simulador SIEM de clase (adaptada)",
               desc="Inicio exitoso de una cuenta privilegiada desde una IP fuera de las redes permitidas (sin GeoIP: en local todo es red privada)."),
    "R4": dict(nombre="Exportación masiva de reportes", sev="alta", origen="Simulador SIEM de clase (adaptada)",
               desc=f"{R4_MIN_EXPORTS} o más descargas de reportes/actas (HTTP < 400) del mismo usuario o IP en 5 minutos."),
    "R5": dict(nombre="Coincidencia con un indicador de compromiso", sev="critica", origen="Simulador SIEM de clase",
               desc="Cualquier evento cuya IP de origen figure en la lista de IoC (ioc.txt)."),
    "R6": dict(nombre="Cuenta deshabilitada intenta acceder", sev="media", origen="Simulador SIEM de clase",
               desc="Intento de inicio de sesión con una cuenta inactiva (motivo USER_DISABLED)."),
    "R7": dict(nombre="Pulverización de contraseñas desde una IP", sev="alta", origen="Tema 4 (monitoreo agregado por origen)",
               desc=f"Fallos de inicio de sesión de {R7_MIN_USERS} o más cuentas distintas desde la misma IP en 5 minutos."),
    "R8": dict(nombre="Ráfaga de peticiones desde una IP", sev="alta", origen="Propia (base para detectar DoS de capa 7)",
               desc=f"{R8_MAX_REQ_10S} o más peticiones a /api desde la misma IP en 10 segundos."),
}
SEV_ORDER = {"critica": 0, "alta": 1, "media": 2}
ESTADOS = {"nueva", "en_revision", "falso_positivo", "incidente"}

# ───────────────────────── Base de datos ─────────────────────────
_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_db.row_factory = sqlite3.Row
_lock = threading.Lock()
with _lock:
    _db.executescript("""
    CREATE TABLE IF NOT EXISTS events(
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, source TEXT, event TEXT, result TEXT, reason TEXT,
      usuario TEXT, ip TEXT, method TEXT, path TEXT, status INTEGER, raw TEXT);
    CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
    CREATE TABLE IF NOT EXISTS alerts(
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, rule TEXT, name TEXT, sev TEXT, key TEXT, detail TEXT,
      estado TEXT DEFAULT 'nueva', nota TEXT DEFAULT '', event_id INTEGER, creada TEXT);
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
    """)
    try:  # bases creadas antes de añadir la columna
        _db.execute("ALTER TABLE alerts ADD COLUMN creada TEXT")
    except sqlite3.OperationalError:
        pass
    _db.commit()


def meta_get(k, default=None):
    with _lock:
        r = _db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r["v"] if r else default


def meta_set(k, v):
    with _lock:
        _db.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
        _db.commit()


# ───────────────────────── Motor de correlación ─────────────────────────
ioc = {}
ioc_mtime = 0.0
fails_by_user = defaultdict(deque)      # usuario -> instantes de fallo (10 min)
fails_by_ip = defaultdict(deque)        # ip -> (instante, usuario) de fallos (5 min)
exports_by_key = defaultdict(deque)     # usuario|ip -> instantes de descargas (5 min)
reqs_by_ip = defaultdict(deque)         # ip -> instantes de peticiones (10 s)
last_alert = {}                         # (regla, clave) -> instante de la última alerta
malformed = 0


def load_ioc():
    global ioc, ioc_mtime
    try:
        m = os.path.getmtime(IOC_FILE)
    except OSError:
        return
    if m == ioc_mtime:
        return
    nuevo = {}
    with open(IOC_FILE, encoding="utf-8") as f:
        for line in f:
            texto, _, comentario = line.partition("#")
            texto = texto.strip()
            if texto:
                nuevo[texto] = comentario.strip() or "sin comentario"
    ioc, ioc_mtime = nuevo, m
    print(f"[siem] IoC cargados: {len(ioc)}", flush=True)


def prune(dq, limite, key=lambda x: x):
    while dq and key(dq[0]) < limite:
        dq.popleft()


def ip_permitida(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(a in n for n in ALLOWED_NETS)


def alerta(regla, clave, t, ts, detalle, event_id, sev=None):
    """Registra una alerta salvo que la misma (regla, clave) ya se haya emitido hace menos de COOLDOWN."""
    if t - last_alert.get((regla, clave), -1e18) < COOLDOWN:
        return
    last_alert[(regla, clave)] = t
    info = RULES[regla]
    with _lock:
        _db.execute("INSERT INTO alerts(ts,rule,name,sev,key,detail,event_id,creada) VALUES(?,?,?,?,?,?,?,?)",
                    (ts, regla, info["nombre"], sev or info["sev"], clave, detalle, event_id,
                     datetime.now(timezone.utc).isoformat(timespec="milliseconds")))
    print(f"[siem] ALERTA {regla} ({sev or info['sev']}) clave={clave}: {detalle}", flush=True)


def evaluar(ev, t, event_id):
    ts, ip, user = ev.get("ts"), ev.get("ip"), ev.get("usuario")
    source, event, result, reason = ev.get("source"), ev.get("event"), ev.get("result"), ev.get("reason")

    # R5: IoC (cualquier fuente)
    if ip and ip in ioc:
        alerta("R5", ip, t, ts, f"Evento '{event}' desde la IP {ip}, listada como IoC ({ioc[ip]}).", event_id)

    if source == "auth" and event == "login":
        if result == "fail":
            # R6: cuenta deshabilitada
            if reason == "USER_DISABLED":
                alerta("R6", user or "?", t, ts, f"Intento de acceso con la cuenta deshabilitada '{user}' desde {ip}.", event_id)
            # R1: fallos por cuenta
            dq = fails_by_user[user or "?"]
            dq.append(t)
            prune(dq, t - 600)
            n5 = sum(1 for x in dq if x >= t - 300)
            if n5 >= R1_MIN_FAILS:
                alerta("R1", user or "?", t, ts, f"{n5} inicios de sesión fallidos de '{user}' en 5 minutos (último desde {ip}).", event_id)
            # R7: pulverización por IP
            dq2 = fails_by_ip[ip or "?"]
            dq2.append((t, user))
            prune(dq2, t - 300, key=lambda x: x[0])
            cuentas = {u for _, u in dq2}
            if len(cuentas) >= R7_MIN_USERS:
                alerta("R7", ip or "?", t, ts, f"Fallos de {len(cuentas)} cuentas distintas desde {ip} en 5 minutos.", event_id)
        elif result == "success":
            dq = fails_by_user.get(user or "?")
            previos = sum(1 for x in dq if x >= t - 600) if dq else 0
            privilegiada = user in PRIVILEGED
            # R2: éxito tras fallos
            if previos >= R2_PRIOR_FAILS:
                alerta("R2", user or "?", t, ts,
                       f"Inicio exitoso de '{user}' desde {ip} tras {previos} fallos en 10 minutos"
                       f"{' (cuenta privilegiada)' if privilegiada else ''}.",
                       event_id, sev="critica" if privilegiada else None)
                dq.clear()
            # R3: privilegiada desde red no permitida
            if privilegiada and not ip_permitida(ip):
                alerta("R3", f"{user}|{ip}", t, ts, f"Cuenta privilegiada '{user}' inició sesión desde {ip}, fuera de las redes permitidas.", event_id)

    elif source == "web":
        status = ev.get("status") or 0
        path = ev.get("path") or ""
        # R8: ráfaga por IP
        dq = reqs_by_ip[ip or "?"]
        dq.append(t)
        prune(dq, t - 10)
        if len(dq) >= R8_MAX_REQ_10S:
            alerta("R8", ip or "?", t, ts, f"{len(dq)} peticiones a /api desde {ip} en 10 segundos.", event_id)
        # R4: descargas de reportes
        if EXPORT_RE.search(path) and 200 <= status < 400:
            clave = user or ip or "?"
            dq = exports_by_key[clave]
            dq.append(t)
            prune(dq, t - 300)
            if len(dq) >= R4_MIN_EXPORTS:
                alerta("R4", clave, t, ts, f"{len(dq)} descargas de reportes en 5 minutos por '{clave}' (última: {path}).", event_id)


def procesar_linea(raw_bytes):
    global malformed
    try:
        ev = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        if not isinstance(ev, dict) or "ts" not in ev:
            raise ValueError("sin ts")
        t = datetime.fromisoformat(str(ev["ts"]).replace("Z", "+00:00")).timestamp()
    except Exception:
        malformed += 1
        return
    ev["usuario"] = ev.pop("user", None)
    with _lock:
        cur = _db.execute(
            "INSERT INTO events(ts,source,event,result,reason,usuario,ip,method,path,status,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (ev.get("ts"), ev.get("source"), ev.get("event"), ev.get("result"), ev.get("reason"),
             ev.get("usuario"), ev.get("ip"), ev.get("method"), ev.get("path"), ev.get("status"),
             raw_bytes.decode("utf-8", errors="replace").strip()))
        event_id = cur.lastrowid
    evaluar(ev, t, event_id)


def tail_loop():
    """Lee el archivo de eventos de forma continua (como 'tail -f'), recordando la posición."""
    offset = int(meta_get("offset", "0"))
    while True:
        try:
            load_ioc()
            try:
                size = os.path.getsize(LOG_PATH)
            except FileNotFoundError:
                time.sleep(1)
                continue
            if size < offset:      # archivo recreado o truncado
                offset = 0
            if size > offset:
                with open(LOG_PATH, "rb") as f:
                    f.seek(offset)
                    while True:
                        linea = f.readline()
                        if not linea or not linea.endswith(b"\n"):
                            break  # fin del archivo o línea a medio escribir: esperar
                        offset += len(linea)
                        if linea.strip():
                            procesar_linea(linea)
                with _lock:
                    _db.commit()
                meta_set("offset", offset)
        except Exception as e:  # el lector nunca debe morir
            print(f"[siem] error en lector: {e}", flush=True)
        time.sleep(0.5)


# ───────────────────────── API web y dashboard ─────────────────────────
def rows(sql, args=()):
    with _lock:
        return [dict(r) for r in _db.execute(sql, args).fetchall()]


def estado():
    with _lock:
        total_ev = _db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        total_al = _db.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        por_sev = {r["sev"]: r["c"] for r in _db.execute("SELECT sev, COUNT(*) c FROM alerts GROUP BY sev")}
        sin_triar = _db.execute("SELECT COUNT(*) c FROM alerts WHERE estado='nueva'").fetchone()["c"]
    desde = (datetime.now(timezone.utc) - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M")
    serie_ev = rows("SELECT substr(ts,1,16) m, COUNT(*) c FROM events WHERE ts >= ? GROUP BY m", (desde,))
    serie_al = rows("SELECT substr(ts,1,16) m, COUNT(*) c FROM alerts WHERE ts >= ? GROUP BY m", (desde,))
    return {
        "ahora": datetime.now(timezone.utc).isoformat(),
        "stats": {"eventos": total_ev, "alertas": total_al, "criticas": por_sev.get("critica", 0),
                  "altas": por_sev.get("alta", 0), "medias": por_sev.get("media", 0),
                  "sin_triar": sin_triar, "malformados": malformed},
        "alertas": rows("SELECT * FROM alerts ORDER BY id DESC LIMIT 100"),
        "eventos": rows("SELECT id,ts,source,event,result,reason,usuario,ip,method,path,status,raw FROM events ORDER BY id DESC LIMIT 80"),
        "serie_eventos": serie_ev, "serie_alertas": serie_al,
        "reglas": [dict(id=k, **v) for k, v in RULES.items()],
        "config": {"usuarios_privilegiados": sorted(PRIVILEGED), "redes_permitidas": [str(n) for n in ALLOWED_NETS],
                   "ioc": sorted(ioc)},
    }


HERE = os.path.dirname(os.path.abspath(__file__))
ORIGENES_OK = {f"http://localhost:{PORT}", f"http://127.0.0.1:{PORT}"}
RE_TRIAJE = re.compile(r"^/api/alerts/(\d+)/triage$")


class Handler(BaseHTTPRequestHandler):
    server_version = "ssdc-siem"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif self.path == "/api/state":
            self._send(200, json.dumps(estado()))
        elif self.path == "/healthz":
            self._send(200, '{"ok":true}')
        else:
            self._send(404, '{"error":"no encontrado"}')

    def do_POST(self):
        m = RE_TRIAJE.match(self.path)
        origen = self.headers.get("Origin")
        if not m or (origen and origen not in ORIGENES_OK):
            self._send(403 if m else 404, '{"error":"no permitido"}')
            return
        try:
            n = min(int(self.headers.get("Content-Length", "0")), 4096)
            cuerpo = json.loads(self.rfile.read(n) or b"{}")
            nuevo = cuerpo.get("estado")
            if nuevo not in ESTADOS:
                raise ValueError("estado inválido")
            nota = str(cuerpo.get("nota", ""))[:300]
        except Exception:
            self._send(400, '{"error":"solicitud inválida"}')
            return
        with _lock:
            _db.execute("UPDATE alerts SET estado=?, nota=? WHERE id=?", (nuevo, nota, int(m.group(1))))
            _db.commit()
        self._send(200, '{"ok":true}')


if __name__ == "__main__":
    load_ioc()
    threading.Thread(target=tail_loop, daemon=True).start()
    print(f"[siem] leyendo {LOG_PATH}; dashboard en http://localhost:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
