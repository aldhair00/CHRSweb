#!/usr/bin/env python3
"""
Prueba del motor de reglas con eventos SINTÉTICOS (no toca el SSDC).

Arranca siem.py con rutas temporales, escribe eventos que deben disparar cada regla R1-R8
y un caso normal (olvido de contraseña) que NO debe alertar, y comprueba el resultado.

Uso:  docker compose exec siem python /app/tests/prueba_reglas.py
      (o localmente:  python siem/tests/prueba_reglas.py)
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone

AQUI = os.path.dirname(os.path.abspath(__file__))
SIEM = os.path.join(os.path.dirname(AQUI), "siem.py")
PUERTO = 18081
ESPERADAS = {"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"}


def main():
    tmp = tempfile.mkdtemp(prefix="siem-prueba-")
    log, db, ioc = (os.path.join(tmp, n) for n in ("eventos.jsonl", "siem.db", "ioc.txt"))
    open(ioc, "w").write("198.51.100.250  # ejemplo\n")
    ahora = datetime.now(timezone.utc)
    lineas = []

    def ts(seg):
        return (ahora + timedelta(seconds=seg)).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def auth(seg, ev, res, motivo, user, ip):
        d = {"ts": ts(seg), "source": "auth", "event": ev, "result": res}
        if motivo:
            d["reason"] = motivo
        d.update(user=user, ip=ip)
        lineas.append(json.dumps(d))

    def web(seg, path, status, ip):
        lineas.append(json.dumps({"ts": ts(seg), "source": "web", "event": "http", "method": "GET",
                                  "path": path, "status": status, "ms": 5, "ip": ip}))

    # Caso normal: 2 fallos y éxito desde la red del campus (no debe alertar)
    auth(0, "login", "fail", "BAD_CREDENTIALS", "e.perez", "10.20.30.15")
    auth(1, "login", "fail", "BAD_CREDENTIALS", "e.perez", "10.20.30.15")
    auth(3, "login", "success", None, "e.perez", "10.20.30.15")
    for i in range(8):                                   # R1 y R2 (cuenta privilegiada)
        auth(10 + i, "login", "fail", "BAD_CREDENTIALS", "admin", "172.18.0.5")
    auth(20, "login", "success", None, "admin", "172.18.0.5")
    auth(30, "login", "success", None, "admin", "203.0.113.45")      # R3
    web(31, "/api/carreras", 200, "198.51.100.250")                   # R5
    for i in range(6):                                                # R7
        auth(40 + i, "login", "fail", "USER_NOT_FOUND", f"lab_usuario_{i}", "172.18.0.9")
    for i in range(6):                                                # R4
        web(50 + i, "/api/instituciones/preview/acta-pdf", 200, "172.18.0.9")
    for i in range(120):                                              # R8
        web(60 + i * 0.04, "/api/carreras", 200, "172.18.0.77")
    auth(70, "login", "fail", "USER_DISABLED", "bob", "10.20.30.40")  # R6
    open(log, "w").write("\n".join(lineas) + "\n")

    env = dict(os.environ, SIEM_LOG_PATH=log, SIEM_DB_PATH=db, SIEM_IOC_FILE=ioc, SIEM_PORT=str(PUERTO),
               SIEM_PRIVILEGED_USERS="admin")
    proc = subprocess.Popen([sys.executable, SIEM], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        estado = None
        for _ in range(30):
            time.sleep(0.5)
            try:
                estado = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PUERTO}/api/state", timeout=2))
                if estado["stats"]["eventos"] >= len(lineas):
                    break
            except Exception:
                pass
        if not estado:
            print("FALLO: el SIEM no respondió")
            return 1
        obtenidas = {a["rule"] for a in estado["alertas"]}
        alertas_normal = [a for a in estado["alertas"] if "e.perez" in a["key"] or "10.20.30.15" in a["key"]]
        print(f"eventos procesados: {estado['stats']['eventos']} de {len(lineas)}")
        print(f"reglas disparadas : {sorted(obtenidas)}")
        print(f"alertas del caso normal (esperado 0): {len(alertas_normal)}")
        ok = obtenidas == ESPERADAS and not alertas_normal and estado["stats"]["eventos"] == len(lineas)
        print("RESULTADO:", "OK" if ok else "FALLO")
        return 0 if ok else 1
    finally:
        proc.terminate()


if __name__ == "__main__":
    sys.exit(main())
