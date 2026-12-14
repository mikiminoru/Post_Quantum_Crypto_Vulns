#!/usr/bin/env python3
"""
webui.py — interfaz web local para Post_Quantum_Crypto_Vulns.py.

Arranca un pequeño servidor HTTP en el equipo del usuario y abre el navegador en él. Desde la
interfaz se introducen los activos, se eligen las opciones, se lanza el escaneo, se sigue su
progreso en directo y se abren o descargan los informes. Los escaneos se ejecutan en este equipo
con nmap, testssl.sh y sslscan: el navegador solo es la interfaz.

Uso:   python3 webui.py [--port 8765] [--scans-dir escaneos] [--no-browser]

Seguridad
  · Escucha sólo en 127.0.0.1 salvo que se indique --host (no recomendado: cualquiera con acceso a
    ese puerto podría lanzar escaneos desde este equipo).
  · Rechaza peticiones con una cabecera Host distinta de la esperada (protección frente a DNS rebinding).
  · La API exige una cookie de sesión SameSite=Strict y una cabecera propia, de modo que otras webs
    abiertas en el navegador no pueden lanzar escaneos (CSRF).
  · La clave de NVD se pasa al escáner por variable de entorno; no se guarda en disco ni aparece en
    la línea de comandos.

Sólo usa la biblioteca estándar de Python (además de las dependencias del propio escáner).
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE = Path(__file__).resolve().parent
ENGINE_PATH = BASE / "Post_Quantum_Crypto_Vulns.py"
WEB_DIR = BASE / "web"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SCAN_ID = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}-[0-9a-f]{4}$")
MAX_BODY = 4 * 1024 * 1024
LOG_CHUNK = 128 * 1024


# --------------------------------------------------------------------------- #
# Motor de escaneo (se importa sólo para reutilizar la validación de activos)
# --------------------------------------------------------------------------- #


def load_engine():
    """Importa Post_Quantum_Crypto_Vulns.py como módulo."""
    if not ENGINE_PATH.is_file():
        sys.exit(f"No se encuentra el escáner: {ENGINE_PATH}")
    spec = importlib.util.spec_from_file_location("pqcv_engine", ENGINE_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pqcv_engine"] = mod
    try:
        spec.loader.exec_module(mod)
    except SystemExit as e:  # dependencias de Python ausentes
        sys.exit(str(e))
    return mod


ENGINE = load_engine()


def validate_assets(text: str) -> dict:
    """Valida el texto de activos línea a línea con las mismas reglas que el escáner."""
    lines, seen = [], set()
    counts = {"ok": 0, "error": 0, "duplicate": 0, "dns": 0, "ip": 0, "cidr": 0, "with_port": 0}
    for n, raw in enumerate(text.splitlines(), 1):
        a = ENGINE.parse_asset_line(raw)
        if a is None:
            continue
        if "error" in a:
            counts["error"] += 1
            lines.append({"line": n, "raw": raw.strip()[:300], "status": "error", "error": a["error"]})
            continue
        key = (a["host"].lower(), tuple(a["ports"]))
        if key in seen:
            counts["duplicate"] += 1
            lines.append({"line": n, "raw": a["raw"], "status": "duplicate"})
            continue
        seen.add(key)
        counts["ok"] += 1
        counts[a["kind"]] += 1
        counts["with_port"] += bool(a["ports"])
        lines.append({"line": n, "raw": a["raw"], "status": "ok", "kind": a["kind"], "ports": a["ports"]})
    return {"counts": counts, "lines": lines}


# --------------------------------------------------------------------------- #
# Opciones -> línea de comandos del escáner
# --------------------------------------------------------------------------- #

PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


class OptionError(ValueError):
    pass


def _int(opts, key, lo, hi, default):
    v = opts.get(key, default)
    if v in (None, ""):
        return default
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise OptionError(f"'{key}' debe ser un número entero") from None
    if not lo <= v <= hi:
        raise OptionError(f"'{key}' debe estar entre {lo} y {hi}")
    return v


def _text(opts, key, maxlen=300):
    v = str(opts.get(key) or "").strip()
    if len(v) > maxlen or "\n" in v or "\x00" in v:
        raise OptionError(f"'{key}' no es válido")
    return v


def build_args(opts: dict) -> list[str]:
    """Traduce las opciones de la interfaz a argumentos del escáner (lista blanca y validación)."""
    a: list[str] = []
    mode = opts.get("ports_mode", "default")
    if mode == "top":
        a += ["--top-ports", str(_int(opts, "top_ports", 1, 65535, 1000))]
    elif mode == "custom":
        ports = _text(opts, "ports", 2000).replace(" ", "")
        if not PORTS_RE.match(ports):
            raise OptionError("La lista de puertos debe tener el formato 443,8443,9000-9010")
        a += ["-p", ports]
    elif mode != "default":
        raise OptionError("Modo de puertos no válido")
    if opts.get("testssl_mode", "full") not in ("full", "fast"):
        raise OptionError("Modo de testssl no válido")
    if opts.get("testssl_mode") == "fast":
        a += ["--testssl-mode", "fast"]
    for key, flag in (
        ("skip_testssl", "--skip-testssl"),
        ("skip_sslscan", "--skip-sslscan"),
        ("skip_pqc_probe", "--skip-pqc-probe"),
        ("offline", "--offline"),
        ("crtsh_subdomains", "--crtsh-subdomains"),
        ("no_cache", "--no-cache"),
    ):
        if opts.get(key):
            a.append(flag)
    if not opts.get("crtsh", True):
        a.append("--skip-crtsh")
    if not opts.get("cve", True):
        a.append("--skip-cve")
    if not opts.get("cpe_cves", True):
        a.append("--skip-cpe-cves")
    deep = _int(opts, "crtsh_deep", 0, 50, 5)
    if deep != 5:
        a += ["--crtsh-deep", str(deep)]
    for key, flag, lo, hi, default in (
        ("workers", "-w", 0, 64, 0),
        ("tls_workers", "--tls-workers", 0, 64, 0),
        ("max_per_host", "--max-per-host", 1, 32, 4),
        ("host_timeout", "--host-timeout", 60, 86400, 1800),
        ("script_timeout", "--script-timeout", 10, 3600, 180),
        ("tool_timeout", "--tool-timeout", 60, 7200, 900),
    ):
        v = _int(opts, key, lo, hi, default)
        if v != default:
            a += [flag, str(v)]
    for key, flag in (("testssl_path", "--testssl-path"), ("openssl_path", "--openssl"), ("nmap_args", "--nmap-args")):
        v = _text(opts, key)
        if v:
            a += [flag, v]
    return a


def display_command(args: list[str], nvd_key: bool) -> str:
    cmd = "python3 Post_Quantum_Crypto_Vulns.py -i activos.txt -o <carpeta del escaneo> " + shlex.join(args)
    return ("NVD_API_KEY=•••• " if nvd_key else "") + cmd.strip()


# --------------------------------------------------------------------------- #
# Herramientas disponibles
# --------------------------------------------------------------------------- #

_health_cache: dict = {}


def _version(cmd: list[str], pattern: str = r"(\S.*)") -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15, errors="replace")
        text = ANSI.sub("", (out.stdout or "") + (out.stderr or "")).strip()
        m = re.search(pattern, text)
        return m.group(1).strip() if m else text.splitlines()[0] if text else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def find_testssl() -> str | None:
    found = shutil.which("testssl.sh") or shutil.which("testssl")
    for cand in ("/opt/testssl/testssl.sh", "/usr/local/bin/testssl.sh", str(Path.home() / "testssl.sh/testssl.sh")):
        if not found and Path(cand).is_file():
            found = cand
    return found


def health(force: bool = False) -> dict:
    """Comprueba qué herramientas hay instaladas (resultado en caché 60 s)."""
    if not force and _health_cache and time.time() - _health_cache["t"] < 60:
        return _health_cache["data"]
    tools = []
    nmap = shutil.which("nmap")
    tools.append(
        {
            "id": "nmap",
            "name": "nmap",
            "required": True,
            "found": bool(nmap),
            "path": nmap,
            "version": _version([nmap, "--version"], r"Nmap version (\S+)") if nmap else "",
            "hint": "Obligatorio. Instálelo con «apt install nmap» o «brew install nmap».",
        }
    )
    ts = find_testssl()
    ts_ver = ""
    if ts:
        try:
            m = re.search(r'VERSION="([^"]+)"', Path(ts).read_text(errors="ignore"))
            ts_ver = m.group(1) if m else ""
        except OSError:
            pass
    tools.append(
        {
            "id": "testssl",
            "name": "testssl.sh",
            "required": False,
            "found": bool(ts),
            "path": ts,
            "version": ts_ver,
            "hint": "Recomendado (3.3dev o posterior para detectar KEM post-cuánticos): "
            "git clone https://github.com/testssl/testssl.sh /opt/testssl",
        }
    )
    ss = shutil.which("sslscan")
    tools.append(
        {
            "id": "sslscan",
            "name": "sslscan",
            "required": False,
            "found": bool(ss),
            "path": ss,
            "version": _version([ss, "--version"], r"(\d+\.\d+\.\d+\S*)") if ss else "",
            "hint": "Recomendado: «apt install sslscan» o «brew install sslscan».",
        }
    )
    ossl = shutil.which("openssl")
    ov = _version([ossl, "version"], r"OpenSSL (\S+)") if ossl else ""
    m = re.match(r"(\d+)\.(\d+)", ov)
    pq = bool(m and (int(m.group(1)), int(m.group(2))) >= (3, 5))
    tools.append(
        {
            "id": "openssl",
            "name": "OpenSSL (sonda ML-KEM)",
            "required": False,
            "found": pq,
            "path": ossl,
            "version": ov or "no encontrado",
            "hint": "La sonda directa de grupos ML-KEM necesita OpenSSL 3.5 o posterior; sin ella, "
            "testssl.sh sigue detectando los KEM.",
        }
    )
    if ts and not shutil.which("hexdump"):
        tools.append(
            {
                "id": "hexdump",
                "name": "hexdump",
                "required": False,
                "found": False,
                "path": None,
                "version": "",
                "hint": "testssl.sh lo necesita: «apt install bsdextrautils».",
            }
        )
    data = {
        "engine_version": ENGINE.__version__,
        "cores": ENGINE.cpu_cores(),
        "tools": tools,
        "default_ports": ENGINE.DEFAULT_PORTS,
        "phases": [{"name": n, "weight": w} for n, w in ENGINE.Progress.PHASES],
        "nvd_key_in_env": bool(os.environ.get("NVD_API_KEY")),
    }
    _health_cache.update(t=time.time(), data=data)
    return data


# --------------------------------------------------------------------------- #
# Gestión de escaneos
# --------------------------------------------------------------------------- #


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    os.replace(tmp, path)


class ScanManager:
    """Lanza el escáner como proceso independiente (uno a la vez) y expone su estado."""

    def __init__(self, scans_dir: Path):
        self.dir = scans_dir
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.current: str | None = None

    def _scan_dir(self, scan_id: str) -> Path:
        if not SCAN_ID.match(scan_id or ""):
            raise KeyError(scan_id)
        d = self.dir / scan_id
        if not (d / "scan.json").is_file():
            raise KeyError(scan_id)
        return d

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, assets_text: str, options: dict, nvd_key: str) -> dict:
        val = validate_assets(assets_text)
        if not val["counts"]["ok"]:
            raise OptionError("No hay ningún activo válido que escanear")
        args = build_args(options)
        nvd_key = nvd_key.strip()
        if nvd_key and not re.fullmatch(r"[A-Za-z0-9-]{20,64}", nvd_key):
            raise OptionError("La clave de NVD no tiene un formato válido")
        with self.lock:
            if self.running():
                raise RuntimeError("Ya hay un escaneo en curso. Espere a que termine o deténgalo.")
            scan_id = dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S") + "-" + secrets.token_hex(2)
            d = self.dir / scan_id
            d.mkdir(parents=True)
            assets = [ln["raw"] for ln in val["lines"] if ln["status"] == "ok"]
            (d / "activos.txt").write_text("\n".join(assets) + "\n", encoding="utf-8")
            meta = {
                "id": scan_id,
                "created": dt.datetime.now().isoformat(timespec="seconds"),
                "assets": assets,
                "n_assets": len(assets),
                "options": {k: v for k, v in options.items()},
                "nvd_key": bool(nvd_key),
                "command": display_command(args, bool(nvd_key)),
                "returncode": None,
                "finished": None,
                "stop_requested": False,
            }
            _write_json(d / "scan.json", meta)
            env = dict(os.environ, PYTHONUNBUFFERED="1")
            if nvd_key:
                env["NVD_API_KEY"] = nvd_key
            cmd = [
                sys.executable,
                str(ENGINE_PATH),
                "-i",
                str(d / "activos.txt"),
                "-o",
                str(d),
                "--no-progress",
                "--status-file",
                str(d / "status.json"),
                *args,
            ]
            log = open(d / "scan.log", "wb")  # noqa: SIM115 - lo cierra el hilo de seguimiento
            popen_kw = (
                {"start_new_session": True}
                if os.name == "posix"
                else {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
            )
            self.proc = subprocess.Popen(
                cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=str(d), env=env, **popen_kw
            )
            self.current = scan_id
            threading.Thread(target=self._watch, args=(self.proc, d, log), daemon=True).start()
        return {"id": scan_id}

    def _watch(self, proc: subprocess.Popen, d: Path, log) -> None:
        rc = proc.wait()
        log.close()
        meta = _read_json(d / "scan.json")
        meta.update(returncode=rc, finished=dt.datetime.now().isoformat(timespec="seconds"))
        _write_json(d / "scan.json", meta)

    def stop(self, scan_id: str, force: bool = False) -> None:
        d = self._scan_dir(scan_id)
        with self.lock:
            if scan_id != self.current or not self.running():
                raise RuntimeError("Ese escaneo no está en curso")
            meta = _read_json(d / "scan.json")
            meta["stop_requested"] = True
            _write_json(d / "scan.json", meta)
            if os.name == "posix":
                # SIGINT: el escáner detiene las pruebas y genera el informe con lo recogido
                os.killpg(self.proc.pid, signal.SIGKILL if force else signal.SIGINT)
            else:
                self.proc.kill() if force else self.proc.send_signal(signal.CTRL_BREAK_EVENT)

    def delete(self, scan_id: str) -> None:
        d = self._scan_dir(scan_id)
        if scan_id == self.current and self.running():
            raise RuntimeError("No se puede eliminar un escaneo en curso")
        shutil.rmtree(d)

    def info(self, scan_id: str, log_from: int | None = None) -> dict:
        d = self._scan_dir(scan_id)
        meta = _read_json(d / "scan.json")
        st = _read_json(d / "status.json")
        alive = scan_id == self.current and self.running()
        if st.get("state") == "completed":
            state = "stopped" if st.get("interrupted") else "completed"
        elif alive:
            state = "stopping" if meta.get("stop_requested") else "running"
        elif meta.get("returncode") is None:
            state = "lost"  # el servidor se reinició mientras se ejecutaba
        else:
            state = "error"
        out = {"id": scan_id, "state": state, "meta": meta, "status": st, "files": []}
        for name in sorted(p.name for p in d.iterdir() if p.is_file()):
            if name.endswith((".html", ".xlsx")):
                out["files"].append(name)
        if log_from is not None:
            out["log"], out["log_next"] = self._log_tail(d / "scan.log", log_from)
        return out

    @staticmethod
    def _log_tail(path: Path, start: int) -> tuple[str, int]:
        try:
            size = path.stat().st_size
        except OSError:
            return "", 0
        start = max(0, min(start, size))
        if size - start > LOG_CHUNK:  # primera lectura de un log grande: sólo el final
            start = size - LOG_CHUNK
        with open(path, "rb") as fh:
            fh.seek(start)
            data = fh.read(size - start)
        return ANSI.sub("", data.decode("utf-8", errors="replace")), size

    def list(self) -> list[dict]:
        items = []
        for d in sorted(self.dir.iterdir(), reverse=True):
            if d.is_dir() and SCAN_ID.match(d.name) and (d / "scan.json").is_file():
                try:
                    i = self.info(d.name)
                except KeyError:
                    continue
                st = i["status"]
                items.append(
                    {
                        "id": d.name,
                        "state": i["state"],
                        "created": i["meta"].get("created"),
                        "n_assets": i["meta"].get("n_assets"),
                        "elapsed": st.get("elapsed"),
                        "percent": st.get("percent"),
                        "kpis": st.get("kpis"),
                        "files": i["files"],
                    }
                )
        return items


# --------------------------------------------------------------------------- #
# Servidor HTTP
# --------------------------------------------------------------------------- #


class Handler(BaseHTTPRequestHandler):
    server_version = "PQCV-WebUI"
    sys_version = ""
    app: App  # asignado al arrancar

    # -- utilidades --------------------------------------------------------------------------
    def log_message(self, fmt, *args):  # registro compacto en consola
        if self.app.verbose:
            sys.stderr.write(f"{self.log_date_time_string()} {fmt % args}\n")

    def _headers(self, status: int, ctype: str, length: int, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _json(self, data, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False, default=str).encode()
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _error(self, status: int, message: str) -> None:
        self._json({"error": message}, status)

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in self.app.allowed_hosts

    def _session_ok(self) -> bool:
        c = SimpleCookie(self.headers.get("Cookie") or "")
        tok = c.get("pqcv_session")
        return bool(tok) and secrets.compare_digest(tok.value, self.app.token)

    def _api_ok(self) -> bool:
        return self._session_ok() and self.headers.get("X-PQCV") == "1"

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise OptionError("Petición demasiado grande")
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            raise OptionError("Se esperaba JSON")
        return json.loads(self.rfile.read(n) or b"{}")

    # -- rutas -------------------------------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._error(HTTPStatus.MISDIRECTED_REQUEST, "Host no permitido")
        url = urlparse(self.path)
        path = unquote(url.path)
        if path in ("/", "/index.html"):
            return self._static("index.html", set_cookie=True)
        if path.startswith("/static/"):
            return self._static(path[len("/static/") :])
        if path.startswith("/scans/"):
            if not self._session_ok():
                return self._error(HTTPStatus.FORBIDDEN, "Sesión no válida: recargue la interfaz")
            return self._scan_file(path)
        if not path.startswith("/api/"):
            return self._error(HTTPStatus.NOT_FOUND, "No encontrado")
        if not self._api_ok():
            return self._error(HTTPStatus.FORBIDDEN, "Sesión no válida: recargue la interfaz")
        q = parse_qs(url.query)
        try:
            if path == "/api/health":
                return self._json(health(force="refresh" in q))
            if path == "/api/scans":
                return self._json(
                    {
                        "scans": self.app.scans.list(),
                        "running": self.app.scans.current if self.app.scans.running() else None,
                    }
                )
            m = re.fullmatch(r"/api/scans/([^/]+)", path)
            if m:
                log_from = int(q["log_from"][0]) if "log_from" in q else None
                return self._json(self.app.scans.info(m.group(1), log_from))
        except KeyError:
            return self._error(HTTPStatus.NOT_FOUND, "Escaneo no encontrado")
        return self._error(HTTPStatus.NOT_FOUND, "No encontrado")

    def do_POST(self):
        if not self._host_ok():
            return self._error(HTTPStatus.MISDIRECTED_REQUEST, "Host no permitido")
        if not self._api_ok():
            return self._error(HTTPStatus.FORBIDDEN, "Sesión no válida: recargue la interfaz")
        path = urlparse(self.path).path
        try:
            body = self._body()
            if path == "/api/validate":
                return self._json(validate_assets(str(body.get("assets", ""))[:MAX_BODY]))
            if path == "/api/preview":
                return self._json(
                    {"command": display_command(build_args(body.get("options") or {}), bool(body.get("nvd_key")))}
                )
            if path == "/api/scans":
                res = self.app.scans.start(
                    str(body.get("assets", "")), body.get("options") or {}, str(body.get("nvd_key") or "")
                )
                return self._json(res, HTTPStatus.CREATED)
            m = re.fullmatch(r"/api/scans/([^/]+)/stop", path)
            if m:
                self.app.scans.stop(m.group(1), force=bool(body.get("force")))
                return self._json({"ok": True})
        except OptionError as e:
            return self._error(HTTPStatus.BAD_REQUEST, str(e))
        except RuntimeError as e:
            return self._error(HTTPStatus.CONFLICT, str(e))
        except KeyError:
            return self._error(HTTPStatus.NOT_FOUND, "Escaneo no encontrado")
        except (ValueError, json.JSONDecodeError):
            return self._error(HTTPStatus.BAD_REQUEST, "Petición no válida")
        return self._error(HTTPStatus.NOT_FOUND, "No encontrado")

    def do_DELETE(self):
        if not self._host_ok():
            return self._error(HTTPStatus.MISDIRECTED_REQUEST, "Host no permitido")
        if not self._api_ok():
            return self._error(HTTPStatus.FORBIDDEN, "Sesión no válida: recargue la interfaz")
        m = re.fullmatch(r"/api/scans/([^/]+)", urlparse(self.path).path)
        if not m:
            return self._error(HTTPStatus.NOT_FOUND, "No encontrado")
        try:
            self.app.scans.delete(m.group(1))
            return self._json({"ok": True})
        except KeyError:
            return self._error(HTTPStatus.NOT_FOUND, "Escaneo no encontrado")
        except RuntimeError as e:
            return self._error(HTTPStatus.CONFLICT, str(e))

    # -- ficheros ------------------------------------------------------------------------------
    TYPES = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".ico": "image/x-icon",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".log": "text/plain; charset=utf-8",
    }

    def _static(self, name: str, set_cookie: bool = False):
        f = (WEB_DIR / name).resolve()
        if WEB_DIR.resolve() not in f.parents or not f.is_file():
            return self._error(HTTPStatus.NOT_FOUND, "No encontrado")
        body = f.read_bytes()
        extra = {
            "Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'",
            "X-Frame-Options": "DENY",
        }
        if set_cookie:
            extra["Set-Cookie"] = f"pqcv_session={self.app.token}; Path=/; HttpOnly; SameSite=Strict"
        self._headers(200, self.TYPES.get(f.suffix, "application/octet-stream"), len(body), extra)
        self.wfile.write(body)

    def _scan_file(self, path: str):
        m = re.fullmatch(r"/scans/([^/]+)/([^/]+)", path)
        if not m:
            return self._error(HTTPStatus.NOT_FOUND, "No encontrado")
        try:
            d = self.app.scans._scan_dir(m.group(1))
        except KeyError:
            return self._error(HTTPStatus.NOT_FOUND, "Escaneo no encontrado")
        f = (d / m.group(2)).resolve()
        if f.parent != d.resolve() or not f.is_file() or f.suffix not in (".html", ".xlsx", ".log"):
            return self._error(HTTPStatus.NOT_FOUND, "No encontrado")
        body = f.read_bytes()
        extra = {"X-Frame-Options": "DENY"}
        if f.suffix == ".xlsx" or "download" in self.path:
            extra["Content-Disposition"] = f'attachment; filename="{f.name}"'
        self._headers(200, self.TYPES[f.suffix], len(body), extra)
        self.wfile.write(body)


class App:
    def __init__(self, scans_dir: Path, host: str, port: int, verbose: bool):
        self.scans = ScanManager(scans_dir)
        self.token = secrets.token_urlsafe(32)
        self.verbose = verbose
        hosts = {"127.0.0.1", "localhost", "[::1]", host}
        self.allowed_hosts = {f"{h}:{port}".lower() for h in hosts}


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="webui.py", description="Interfaz web local de Post_Quantum_Crypto_Vulns.")
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="dirección en la que escuchar (por defecto sólo este equipo; cambiarla expone la "
        "capacidad de lanzar escaneos a otros equipos)",
    )
    p.add_argument("--port", type=int, default=8765, help="puerto (por defecto 8765)")
    p.add_argument(
        "--scans-dir", type=Path, default=Path("escaneos"), help="carpeta donde se guardan los escaneos y sus informes"
    )
    p.add_argument("--no-browser", action="store_true", help="no abrir el navegador automáticamente")
    p.add_argument("-v", "--verbose", action="store_true", help="mostrar cada petición HTTP")
    args = p.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"  ⚠ Escuchando en {args.host}: cualquiera que alcance este puerto podrá lanzar escaneos "
            "desde este equipo si obtiene la sesión. Úselo sólo en redes de confianza."
        )
    app = App(args.scans_dir.resolve(), args.host, args.port, args.verbose)
    Handler.app = app
    try:
        httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as e:
        sys.exit(f"No se puede escuchar en {args.host}:{args.port} ({e}). Pruebe con otro puerto: --port 8766")
    httpd.daemon_threads = True
    url = f"http://{'127.0.0.1' if args.host in ('127.0.0.1', '0.0.0.0') else args.host}:{args.port}/"
    print(
        f"\n  Post_Quantum_Crypto_Vulns {ENGINE.__version__} · interfaz web\n"
        f"  Abra {url} en su navegador (Ctrl+C para salir)\n"
        f"  Escaneos guardados en: {app.scans.dir}\n"
    )
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  Cerrando la interfaz.")
        if app.scans.running():
            print("  Hay un escaneo en curso: se detiene y se genera su informe parcial.")
            try:
                app.scans.stop(app.scans.current)
                app.scans.proc.wait(timeout=120)
            except Exception:  # noqa: BLE001 - salida best-effort
                pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
