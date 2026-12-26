#!/usr/bin/env python3
"""Panel web y API HTTP para WireGuard Key Manager."""

from __future__ import annotations

import json
import logging
import re
import secrets
import signal
import socket
import time
from html import escape
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from threading import Event, Lock, RLock, Thread, current_thread, main_thread
from typing import Any, Callable, Optional, Union
from urllib.parse import parse_qs, urlparse

from config import AppConfig
from storage import StorageError
from wireguard import WireGuardError, WireGuardSystem


COOKIE_NAME = "wgadmin_session"
MAX_BODY_SIZE = 64 * 1024
SESSION_LIFETIME_SECONDS = 12 * 60 * 60
LOGGER = logging.getLogger("wireguard-keymanager.web")


# Servidor HTTP, sesiones y rutas de la API

def run_web_server(manager_factory: Callable[[], Any], safe_filename_func: Callable[[str], str], config: AppConfig) -> None:
    """Inicia el servidor HTTP; las operaciones del gestor se serializan."""
    if config.web_admin_password == "cambia-esta-contrasena":
        raise ValueError("WEB_ADMIN_PASSWORD no puede ser el placeholder")
    if config.web_api_secret == "cambia-este-secreto-api":
        raise ValueError("WEB_API_SECRET no puede ser el placeholder")
    web_dir = config.base_dir / "web"
    templates = {
        "login": _read_asset(web_dir / "login.html"),
        "admin": _read_asset(web_dir / "admin.html"),
        "style": _read_asset(web_dir / "style.css"),
        "app": _read_asset(web_dir / "app.js"),
        "icon": _read_asset(web_dir / "wireguard-icon.svg"),
    }
    sessions: dict[str, dict[str, Any]] = {}
    sessions_lock = RLock()
    manager_lock = RLock()
    write_lock = Lock()
    ping_lock = Lock()
    closing = Event()
    listen_port = config.web_port
    last_seen = None

    def monitor_peers():
        nonlocal last_seen
        system = WireGuardSystem(config)
        counters = {}
        failed = False
        while not closing.is_set():
            try:
                counters, last_seen = system.sample_activity(counters, last_seen or {})
                failed = False
            except (WireGuardError, ValueError) as exc:
                if not failed:
                    LOGGER.error("Error al consultar WireGuard: %s", exc)
                failed = True
                counters, last_seen = {}, None
            closing.wait(1)

    class Handler(BaseHTTPRequestHandler):
        """Atiende las solicitudes HTTP del panel web y de la API."""

        server_version = "WireGuardKeyManagerWeb/2.0"

        # Enrutamiento HTTP

        def setup(self) -> None:
            """Configura la conexion y su tiempo limite."""
            super().setup()
            self.connection.settimeout(max(config.command_timeout + 5.0, 20.0))

        def do_GET(self) -> None:
            """Procesa una solicitud HTTP GET."""
            parsed = urlparse(self.path)
            path = parsed.path

            if path in ("/style.css", "/app.js", "/wireguard-icon.svg"):
                if path == "/style.css":
                    self._send(200, templates["style"], "text/css; charset=utf-8")
                elif path == "/app.js":
                    self._send(200, templates["app"], "application/javascript; charset=utf-8")
                else:
                    self._send(200, templates["icon"], "image/svg+xml; charset=utf-8")
                return
            if path in ("/", "/index.html"):
                token = self._session_token()
                with sessions_lock:
                    csrf_token = sessions.get(token or "", {}).get("csrf")
                if csrf_token:
                    self._html(200, _render_admin(templates["admin"], config.web_app_name, str(csrf_token), config.max_name_length))
                else:
                    self._html(200, _render_login(templates["login"], config.web_app_name))
                return
            if path == "/logout":
                token = self._session_token()
                if token:
                    with sessions_lock:
                        sessions.pop(token, None)
                self._redirect("/", {"Set-Cookie": self._clear_cookie()})
                return
            if path == "/health" or path.startswith("/api/"):
                if not self._ensure_auth():
                    return
                if path == "/api/ping":
                    self._ping_subnet(parsed.query)
                    return
                with manager_lock:
                    self._api_get(path, parsed.query)
                return
            self.send_error(404)

        def do_POST(self) -> None:
            """Procesa una solicitud HTTP POST."""
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/login":
                self._login(api_response=False)
                return
            if path == "/api/login":
                self._login(api_response=True)
                return
            if path.startswith("/api/"):
                if not self._ensure_auth():
                    return
                if not self._valid_csrf():
                    self._json(403, {"error": "Token CSRF no valido", "code": "csrf_invalid"})
                    return
                try:
                    data = self._read_body()
                except Exception as exc:
                    self._api_error(exc)
                    return
                with manager_lock, write_lock:
                    if closing.is_set():
                        self._json(503, {"error": "El servicio se esta deteniendo"})
                        return
                    self._api_post(path, data)
                return
            self.send_error(404)

        # Operaciones de la API

        def _api_get(self, path: str, query: str) -> None:
            """Resuelve una consulta GET de la API."""
            try:
                manager = manager_factory()
                if path == "/health":
                    snapshot = last_seen
                    if snapshot is None:
                        self._json(503, {"error": "Estado de WireGuard no disponible"})
                    else:
                        self._json(200, manager.health(snapshot))
                    return
                if path == "/api/subnets":
                    self._json(200, manager.list_subnets())
                    return
                if path == "/api/peers":
                    subnet_id = self._query_param(query, "subnet_id", required=False)
                    self._json(200, manager.list_peers(subnet_id or None))
                    return
                if path == "/api/peers/private":
                    name = self._query_param(query, "name")
                    self._text(200, manager.get_peer_private_key(name))
                    return
                if path == "/api/export/text":
                    name = self._query_param(query, "name")
                    self._text(200, manager.export_peer_text(name))
                    return
                if path == "/api/export/qr":
                    import qrcode
                    from qrcode.image.svg import SvgPathImage

                    text = manager.export_peer_text(self._query_param(query, "name"))
                    image = BytesIO()
                    try:
                        qrcode.make(text, image_factory=SvgPathImage).save(image)
                    except (qrcode.exceptions.DataOverflowError, ValueError) as exc:
                        raise ValueError("El perfil es demasiado grande para un QR. Descarga el archivo.") from exc
                    self._send(200, image.getvalue(), "image/svg+xml")
                    return
                if path == "/api/export/file":
                    name = self._query_param(query, "name")
                    filename = safe_filename_func(name)
                    self._send(200, manager.export_peer_text(name), "application/octet-stream", {"Content-Disposition": f'attachment; filename="{filename}"'})
                    return
                if path == "/api/export/modbase64":
                    name = self._query_param(query, "name")
                    self._text(200, manager.export_peer_mod_base64(name))
                    return
                self._json(404, {"error": "Endpoint no encontrado"})
            except Exception as exc:
                self._api_error(exc)

        def _ping_subnet(self, query: str) -> None:
            """Toma una copia de lectura y libera el gestor antes de hacer ping."""
            if not ping_lock.acquire(blocking=False):
                self._json(409, {"error": "Ya se esta comprobando otra subred"})
                return
            try:
                subnet_id = self._query_param(query, "subnet_id")
                with manager_lock:
                    manager = manager_factory()
                result = manager.ping_subnet(subnet_id)
            except Exception as exc:
                self._api_error(exc)
                return
            finally:
                ping_lock.release()
            self._json(200, result)

        def _api_post(self, path: str, data: dict[str, Any]) -> None:
            """Resuelve una solicitud POST de la API."""
            try:
                manager = manager_factory()
                if path == "/api/subnets/create":
                    result = manager.create_subnet(data.get("name", ""), data.get("cidr", ""), data.get("endpoint_host", ""), data.get("dns", ""), data.get("allowed_subnet_ids", []), data.get("extra_allowed_ips", []))
                    self._json(201, result)
                    return
                if path == "/api/subnets/update":
                    kwargs = {
                        key: data[key]
                        for key in (
                            "name",
                            "endpoint_host",
                            "dns",
                            "allowed_subnet_ids",
                            "extra_allowed_ips",
                        )
                        if key in data
                    }
                    self._json(200, manager.update_subnet(data.get("subnet_id", ""), **kwargs))
                    return
                if path == "/api/subnets/delete":
                    manager.delete_subnet(data.get("subnet_id", ""))
                    self._json(200, {"status": "ok"})
                    return
                if path == "/api/subnets/start":
                    manager.start_subnet(data.get("subnet_id", ""))
                    self._json(200, {"status": "ok"})
                    return
                if path == "/api/subnets/stop":
                    manager.stop_subnet(data.get("subnet_id", ""))
                    self._json(200, {"status": "ok"})
                    return
                if path == "/api/peers/create":
                    result = manager.create_peer(data.get("name", ""), data.get("subnet_id", ""), data.get("ip") or None, data.get("localip") or None, data.get("mac"))
                    self._json(201, result)
                    return
                if path == "/api/peers/delete":
                    manager.delete_peer(data.get("name", ""))
                    self._json(200, {"status": "ok"})
                    return
                if path == "/api/peers/wake":
                    manager.wake_peer(data.get("name", ""))
                    self._json(200, {"status": "ok"})
                    return
                if path == "/api/peers/update":
                    result = manager.update_peer(
                        data.get("name", ""),
                        new_name=data.get("new_name"),
                        subnet_id=data.get("subnet_id"),
                        ip=data.get("ip"),
                        localip=data.get("localip"),
                        mac=data.get("mac"),
                    )
                    self._json(200, result)
                    return
                self._json(404, {"error": "Endpoint no encontrado"})
            except Exception as exc:
                self._api_error(exc)

        # Autenticacion y sesiones

        def _login(self, api_response: bool) -> None:
            """Valida el acceso y crea una sesion autenticada."""
            if not config.web_admin_password:
                message = "WEB_ADMIN_PASSWORD no esta configurado"
                if api_response:
                    self._json(503, {"error": message})
                else:
                    self._html(503, _render_login(templates["login"], config.web_app_name, message))
                return
            try:
                data = self._read_body()
            except ValueError as exc:
                if api_response:
                    self._json(400, {"error": str(exc)})
                else:
                    self._html(400, _render_login(templates["login"], config.web_app_name, str(exc)))
                return

            password = data.get("password")
            try:
                valid_password = isinstance(password, str) and secrets.compare_digest(
                    password.encode("utf-8"), config.web_admin_password.encode("utf-8"),
                )
            except UnicodeEncodeError:
                valid_password = False
            if not valid_password:
                if api_response:
                    self._json(401, {"error": "Contrasena incorrecta"})
                else:
                    self._html(401, _render_login(templates["login"], config.web_app_name, "Contrasena incorrecta"))
                return

            session_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(32)
            previous = self._session_token()
            with sessions_lock:
                now = time.monotonic()
                for token, session in list(sessions.items()):
                    if session["expires"] <= now or token == previous:
                        sessions.pop(token, None)
                sessions[session_token] = {
                    "csrf": csrf_token,
                    "expires": now + SESSION_LIFETIME_SECONDS,
                }
            cookie = self._session_cookie(session_token)
            if api_response:
                self._json(200, {"status": "ok", "csrf_token": csrf_token}, {"Set-Cookie": cookie})
            else:
                self._redirect("/", {"Set-Cookie": cookie})

        # Lectura de entradas y traduccion de errores

        def _api_error(self, exc: Exception) -> None:
            """Convierte una excepcion en una respuesta de API."""
            if isinstance(exc, KeyError):
                self._json(404, {"error": str(exc.args[0])})
            elif isinstance(exc, FileExistsError):
                self._json(409, {"error": str(exc)})
            elif isinstance(exc, ValueError):
                self._json(400, {"error": str(exc)})
            elif isinstance(exc, (StorageError, WireGuardError)):
                LOGGER.error("Operacion no disponible: %s", exc)
                self._json(503, {"error": "La operacion no pudo completarse"})
            else:
                LOGGER.exception("Error no controlado en la API")
                self._json(500, {"error": "Error interno del servidor"})

        def _read_body(self) -> dict[str, Any]:
            """Lee y decodifica el cuerpo de la solicitud."""
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Content-Length no valido") from exc
            if length < 0:
                raise ValueError("Content-Length no puede ser negativo")
            if length > MAX_BODY_SIZE:
                raise ValueError("Solicitud demasiado grande")
            if length == 0:
                return {}
            try:
                raw = self.rfile.read(length).decode("utf-8")
            except socket.timeout as exc:
                raise ValueError("La solicitud excedio el tiempo limite") from exc
            except UnicodeDecodeError as exc:
                raise ValueError("El cuerpo debe utilizar UTF-8") from exc
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].lower()
            if content_type == "application/json":
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ValueError("El cuerpo JSON no es valido") from exc
                if not isinstance(payload, dict):
                    raise ValueError("El cuerpo JSON debe ser un objeto")
                return payload
            if content_type in ("", "application/x-www-form-urlencoded"):
                return {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}
            raise ValueError("Content-Type no soportado")

        def _query_param(self, query: str, name: str, required: bool = True) -> str:
            """Obtiene un parametro de la cadena de consulta."""
            value = parse_qs(query, keep_blank_values=True).get(name, [""])[0]
            if required and not value:
                raise ValueError(f"Falta el parametro '{name}'")
            return value

        def _ensure_auth(self) -> bool:
            """Comprueba que la solicitud este autenticada."""
            if self._valid_api_secret() or self._session_token():
                return True
            self._json(401, {"error": "Sesion no iniciada"})
            return False

        def _session_token(self) -> Optional[str]:
            """Obtiene un token de sesion vigente de la cookie."""
            now = time.monotonic()
            header = self.headers.get("Cookie")
            if not header:
                return None
            try:
                cookie = SimpleCookie(header)
            except CookieError:
                return None
            morsel = cookie.get(COOKIE_NAME)
            with sessions_lock:
                if not morsel:
                    return None
                session = sessions.get(morsel.value)
                if not session:
                    return None
                if session["expires"] <= now:
                    sessions.pop(morsel.value, None)
                    return None
                return morsel.value

        def _valid_api_secret(self) -> bool:
            """Valida el secreto Bearer recibido por la API."""
            if not config.web_api_secret:
                return False
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            return (
                scheme.casefold() == "bearer"
                and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token) is not None
                and secrets.compare_digest(token, config.web_api_secret)
            )

        def _valid_csrf(self) -> bool:
            """Valida el token CSRF o la autenticacion de API."""
            if self._valid_api_secret():
                return True
            token = self._session_token()
            provided = self.headers.get("X-CSRF-Token", "")
            with sessions_lock:
                expected = sessions.get(token or "", {}).get("csrf", "")
            return bool(
                expected
                and re.fullmatch(r"[A-Za-z0-9_-]{43}", provided)
                and secrets.compare_digest(expected, provided)
            )

        def _session_cookie(self, token: str) -> str:
            """Genera la cookie para una sesion activa."""
            secure = "; Secure" if config.web_cookie_secure else ""
            return f"{COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Strict; Max-Age={SESSION_LIFETIME_SECONDS}{secure}"

        def _clear_cookie(self) -> str:
            """Genera una cookie que elimina la sesion."""
            secure = "; Secure" if config.web_cookie_secure else ""
            return f"{COOKIE_NAME}=; Max-Age=0; HttpOnly; Path=/; SameSite=Strict{secure}"

        # Construccion de respuestas HTTP

        def _html(self, code: int, body: str) -> None:
            """Envia una respuesta HTML."""
            self._send(code, body, "text/html; charset=utf-8")

        def _text(self, code: int, body: str) -> None:
            """Envia una respuesta de texto plano."""
            self._send(code, body, "text/plain; charset=utf-8")

        def _json(self, code: int, payload: Any, headers: Optional[dict[str, str]] = None) -> None:
            """Serializa y envia una respuesta JSON."""
            self._send(
                code,
                json.dumps(payload, ensure_ascii=False),
                "application/json; charset=utf-8",
                headers,
            )

        def _redirect(self, location: str, headers: Optional[dict[str, str]] = None) -> None:
            """Redirige al cliente a otra ubicacion."""
            self.send_response(303)
            self._security_headers()
            self.send_header("Location", location)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _send(self, code: int, body: Union[str, bytes], content_type: str, headers: Optional[dict[str, str]] = None) -> None:
            """Envia una respuesta HTTP con cabeceras comunes."""
            body_bytes = body if isinstance(body, bytes) else body.encode("utf-8")
            self.send_response(code)
            self._security_headers()
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body_bytes)

        def _security_headers(self) -> None:
            """Agrega las cabeceras de seguridad HTTP."""
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
            )

        def log_request(self, code="-", size="-"):
            if getattr(self, "path", "") != "/health" or code != 200:
                super().log_request(code, size)

        def log_message(self, format_string: str, *args: Any) -> None:
            """Registra un mensaje de acceso HTTP."""
            LOGGER.info("%s - %s", self.address_string(), format_string % args)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if config.web_host not in {"localhost", "127.0.0.1", "::1"} and not config.web_cookie_secure:
        LOGGER.warning("El panel escucha fuera de loopback mediante HTTP. Use un proxy HTTPS y WEB_COOKIE_SECURE=true para acceso remoto.")
    LOGGER.info("Iniciando servidor web en http://%s:%s", config.web_host, listen_port)
    try:
        server = ThreadingHTTPServer((config.web_host, listen_port), Handler)
    except OSError as exc:
        raise RuntimeError(f"No se pudo abrir {config.web_host}:{listen_port}: {exc}") from exc
    def stop_server(signum, frame):
        if closing.is_set():
            return
        closing.set()
        raise KeyboardInterrupt

    previous_sigterm = signal.signal(signal.SIGTERM, stop_server) if current_thread() is main_thread() else None
    try:
        Thread(target=monitor_peers, daemon=True).start()
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("Servidor detenido")
    finally:
        closing.set()
        server.server_close()
        # Espera cualquier escritura ya iniciada, sin esperar conexiones o pings.
        with write_lock:
            pass
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)


# Carga y renderizado minimo de recursos web

def _read_asset(path: Path) -> str:
    """Lee un recurso web como texto UTF-8."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"No se pudo cargar {path}: {exc}") from exc


def _render_login(template: str, app_name: str, error: str = "") -> str:
    """Renderiza la pagina de acceso con un error opcional."""
    result = template.replace("__APP_NAME__", escape(app_name))
    if error:
        error_block = f'<p class="login-error" role="alert">{escape(error)}</p>'
        result = result.replace('<form class="login-form"', error_block + '<form class="login-form"')
    return result


def _render_admin(template: str, app_name: str, csrf_token: str, max_name_length: int) -> str:
    """Renderiza el panel administrativo con su configuracion."""
    return template.replace("__APP_NAME__", escape(app_name)).replace("__CSRF_TOKEN__", json.dumps(csrf_token)).replace("__MAX_NAME_LENGTH__", str(max_name_length))
