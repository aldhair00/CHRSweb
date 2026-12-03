#!/usr/bin/env python3
"""
Generador de tráfico para el LABORATORIO LOCAL del SSDC (Seguridad Informática, UTEQ).

Solo apunta a hosts de red privada o loopback (ver comprobar_destino): sirve para
producir, contra tu propia instancia en Docker, los eventos que el SIEM debe detectar.

Uso (desde la raíz del repo, con 'docker compose up' en marcha):
    docker compose exec siem python /app/lab.py <escenario> [opciones]

Escenarios: fuerza-bruta | admin-externo | ioc | pulverizacion | deshabilitada | exportaciones | rafaga | olvido (control) | todo
"""
import argparse
import ipaddress
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from urllib.parse import urlparse

BASE_POR_DEFECTO = "http://backend:8080"


def comprobar_destino(base):
    host = urlparse(base).hostname
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except Exception:
        sys.exit(f"No se pudo resolver el destino '{host}'.")
    if not (ip.is_private or ip.is_loopback):
        sys.exit(f"Destino no permitido ({host} -> {ip}): este script solo opera en redes privadas del laboratorio.")


def peticion(url, metodo="GET", cuerpo=None, cabeceras=None):
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
    h = {"Content-Type": "application/json", "User-Agent": "ssdc-lab/1.0"}
    h.update(cabeceras or {})
    req = urllib.request.Request(url, data=datos, method=metodo, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return f"error: {e}"


def login(base, usuario, clave, xff=None):
    return peticion(f"{base}/api/auth/login", "POST", {"usuarioApp": usuario, "claveApp": clave},
                    {"X-Forwarded-For": xff} if xff else None)


def resumen(titulo, estados):
    print(f"  {titulo}: {dict(Counter(str(e) for e in estados))}")


def fuerza_bruta(a):
    print(f"[R1/R2] {a.intentos} intentos fallidos contra '{a.usuario}', luego un acceso correcto")
    resumen("fallos", [login(a.base, a.usuario, f"clave-incorrecta-{i}") for i in range(a.intentos)])
    if not a.sin_exito:
        resumen("acceso final", [login(a.base, a.usuario, a.clave)])


def admin_externo(a):
    print(f"[R3] Acceso de '{a.usuario}' declarando origen {a.desde_ip} (el backend confía en X-Forwarded-For)")
    resumen("login", [login(a.base, a.usuario, a.clave, xff=a.desde_ip)])


def ioc(a):
    print(f"[R5] Petición con origen {a.ip} (IP de la lista ioc.txt)")
    resumen("GET /api/carreras", [peticion(f"{a.base}/api/carreras", cabeceras={"X-Forwarded-For": a.ip})])


def pulverizacion(a):
    print(f"[R7] 1 intento fallido por cada una de {a.cuentas} cuentas distintas, desde una misma IP")
    resumen("fallos", [login(a.base, f"lab_usuario_{i}", "clave-incorrecta") for i in range(a.cuentas)])


def olvido(a):
    print(f"[control] {a.fallos} fallos y luego acceso correcto de '{a.usuario}': NO debe generar alertas")
    resumen("fallos", [login(a.base, a.usuario, f"error-{i}") for i in range(a.fallos)])
    resumen("acceso", [login(a.base, a.usuario, a.clave)])


def deshabilitada(a):
    print(f"[R6] Intento de acceso con '{a.usuario}' (debe estar DESACTIVADA en el módulo de administración)")
    resumen("login", [login(a.base, a.usuario, "cualquier-clave")])


def obtener_token(base, usuario, clave):
    """Inicia sesion y devuelve el JWT (las descargas de reportes exigen sesion)."""
    req = urllib.request.Request(f"{base}/api/auth/login", method="POST",
                                 data=json.dumps({"usuarioApp": usuario, "claveApp": clave}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "ssdc-lab/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read()).get("token")
    except Exception as e:
        sys.exit(f"No se pudo obtener el token de '{usuario}': {e}")


def exportaciones(a):
    token = obtener_token(a.base, getattr(a, "usuario", "admin"), getattr(a, "clave", "admin"))
    if not token:
        sys.exit("El login no devolvio token; no se puede probar R4.")
    print(f"[R4] {a.cantidad} descargas de {a.ruta} con sesion de '{getattr(a, 'usuario', 'admin')}'")
    cab = {"Authorization": f"Bearer {token}"}
    estados = [peticion(f"{a.base}{a.ruta}", cabeceras=cab) for _ in range(a.cantidad)]
    resumen("estados", estados)
    if not all(isinstance(e, int) and 200 <= e < 400 for e in estados):
        print("  aviso: R4 solo cuenta descargas con HTTP < 400. Con la base vacia este endpoint falla "
              "('No hay procesos disponibles'); R4 queda verificada solo con eventos sinteticos "
              "(tests/prueba_reglas.py) hasta cargar datos.")


def probar(a):
    """Diagnostico: muestra estado, cabeceras y cuerpo de UNA peticion GET."""
    cab = {"User-Agent": "ssdc-lab/1.0"}
    if a.sesion:
        cab["Authorization"] = "Bearer " + (obtener_token(a.base, "admin", "admin") or "")
    req = urllib.request.Request(f"{a.base}{a.ruta}", headers=cab)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            print("estado:", r.status); cuerpo = r.read()
            print("cabeceras:", dict(r.headers)); print("cuerpo (inicio):", cuerpo[:200])
    except urllib.error.HTTPError as e:
        print("estado:", e.code); print("cabeceras:", dict(e.headers)); print("cuerpo (inicio):", e.read()[:400])


def rafaga(a):
    print(f"[R8] {a.peticiones} peticiones GET /api/carreras con {a.hilos} hilos")
    estados, lock = [], threading.Lock()
    por_hilo = a.peticiones // a.hilos

    def trabajo():
        for _ in range(por_hilo):
            e = peticion(f"{a.base}/api/carreras")
            with lock:
                estados.append(e)

    t0 = time.time()
    hilos = [threading.Thread(target=trabajo) for _ in range(a.hilos)]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    print(f"  duración: {time.time() - t0:.1f} s")
    resumen("estados", estados)


def todo(a):
    for f, ns in ((fuerza_bruta, dict(intentos=8, sin_exito=False)),
                  (admin_externo, dict(desde_ip="203.0.113.45")),
                  (ioc, dict(ip="198.51.100.250")),
                  (pulverizacion, dict(cuentas=6)),
                  (exportaciones, dict(cantidad=6, ruta="/api/instituciones/preview/acta-pdf")),
                  (rafaga, dict(peticiones=150, hilos=10))):
        vars(a).update(dict(usuario="admin", clave="admin"))
        vars(a).update(ns)
        f(a)
        time.sleep(2)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base", default=BASE_POR_DEFECTO, help=f"URL del backend (por defecto {BASE_POR_DEFECTO})")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("fuerza-bruta"); s.set_defaults(f=fuerza_bruta)
    s.add_argument("--usuario", default="admin"); s.add_argument("--intentos", type=int, default=8)
    s.add_argument("--clave", default="admin", help="clave del acceso final (por defecto la del admin creado al arrancar)")
    s.add_argument("--sin-exito", action="store_true", help="no intentar el acceso correcto final")

    s = sub.add_parser("admin-externo"); s.set_defaults(f=admin_externo)
    s.add_argument("--usuario", default="admin"); s.add_argument("--clave", default="admin")
    s.add_argument("--desde-ip", default="203.0.113.45")

    s = sub.add_parser("ioc"); s.set_defaults(f=ioc); s.add_argument("--ip", default="198.51.100.250")
    s = sub.add_parser("pulverizacion"); s.set_defaults(f=pulverizacion); s.add_argument("--cuentas", type=int, default=6)
    s = sub.add_parser("olvido"); s.set_defaults(f=olvido)
    s.add_argument("--usuario", default="admin"); s.add_argument("--clave", default="admin"); s.add_argument("--fallos", type=int, default=2)
    s = sub.add_parser("deshabilitada"); s.set_defaults(f=deshabilitada); s.add_argument("--usuario", required=True)
    s = sub.add_parser("exportaciones"); s.set_defaults(f=exportaciones)
    s.add_argument("--cantidad", type=int, default=6); s.add_argument("--ruta", default="/api/instituciones/preview/acta-pdf")
    s = sub.add_parser("probar"); s.set_defaults(f=probar)
    s.add_argument("--ruta", default="/api/instituciones/preview/acta-pdf"); s.add_argument("--sesion", action="store_true")
    s = sub.add_parser("rafaga"); s.set_defaults(f=rafaga)
    s.add_argument("--peticiones", type=int, default=150); s.add_argument("--hilos", type=int, default=10)
    s = sub.add_parser("todo"); s.set_defaults(f=todo)

    a = p.parse_args()
    comprobar_destino(a.base)
    a.f(a)


if __name__ == "__main__":
    main()
