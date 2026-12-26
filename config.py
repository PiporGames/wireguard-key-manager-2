#!/usr/bin/env python3
"""Carga y validacion de la configuracion global de la aplicacion."""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from typing import Optional


BASE_DIR = Path(__file__).resolve().parent


# Lectura y conversion de valores de configuracion

def load_env_file(env_path: Optional[Path] = None) -> None:
    """Carga un archivo .env sencillo sin sobrescribir el entorno existente."""
    path = env_path or BASE_DIR / ".env"
    if not path.exists():
        return

    with path.open("r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if not key:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            os.environ.setdefault(key, value)


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Obtiene y valida una variable de entorno entera."""
    raw_value = os.getenv(name, str(default))
    try:
        value = int(raw_value)
    except ValueError as exc:
        raise ValueError(f"{name} debe ser un numero entero") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} debe estar entre {minimum} y {maximum}")
    return value


def _env_float(name: str, default: float, minimum: float) -> float:
    """Obtiene y valida una variable de entorno decimal."""
    raw_value = os.getenv(name, str(default))
    try:
        value = float(raw_value)
    except ValueError as exc:
        raise ValueError(f"{name} debe ser un numero") from exc
    if not math.isfinite(value) or value < minimum:
        raise ValueError(f"{name} debe ser mayor o igual que {minimum}")
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    """Obtiene y valida una variable de entorno booleana."""
    value = os.getenv(name, "true" if default else "false").strip().casefold()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} debe ser true o false")


def _resolve_path(value: str, base_dir: Path = BASE_DIR) -> Path:
    """Resuelve una ruta absoluta o relativa al directorio base."""
    path = Path(value).expanduser()
    return path if path.is_absolute() else base_dir / path


def validate_endpoint_host(host: str, variable: str) -> str:
    """Valida el host configurado para un endpoint."""
    if not isinstance(host, str):
        raise ValueError(f"{variable} debe contener solo un dominio o direccion IPv4")
    host = host.strip()
    if not host or "://" in host or ":" in host:
        raise ValueError(f"{variable} debe contener solo un dominio o direccion IPv4")
    try:
        address = ip_address(host)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError(f"{variable} no es una direccion IPv4 valida")
        if len(host) > 253:
            raise ValueError(f"{variable} es demasiado largo")
        labels = host.split(".")
        if any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in labels):
            raise ValueError(f"{variable} no es un dominio valido")
    else:
        if address.version != 4:
            raise ValueError(f"{variable} debe ser un dominio o direccion IPv4")
    return host


def _validate_optional_dns(value: str) -> str:
    """Valida una direccion DNS IPv4 opcional."""
    value = value.strip()
    if not value:
        return ""
    try:
        address = ip_address(value)
    except ValueError as exc:
        raise ValueError("WG_DEFAULT_DNS debe ser una direccion IPv4") from exc
    if address.version != 4:
        raise ValueError("WG_DEFAULT_DNS debe ser una direccion IPv4")
    return str(address)


# Modelo y ensamblado de la configuracion final

@dataclass(frozen=True)
class AppConfig:
    """Configuracion global; los ajustes propios de cada red viven en el JSON."""

    base_dir: Path
    db_path: Path
    wg_config_dir: Path
    wg_interface_prefix: str
    wg_base_port: int
    wg_persistent_keepalive: int
    wg_health_timeout: int
    default_endpoint_host: str
    default_dns: str
    command_timeout: float
    ping_timeout: float
    max_name_length: int
    web_host: str
    web_port: int
    web_admin_password: str
    web_api_secret: str
    web_app_name: str
    web_cookie_secure: bool


def load_config(env_path: Optional[Path] = None) -> AppConfig:
    """Carga .env y devuelve una configuracion validada."""
    load_env_file(env_path)

    wg_config_dir = Path("/etc/wireguard")
    configured_dir = _resolve_path(os.getenv("WG_CONFIG_DIR", str(wg_config_dir)))
    if configured_dir.resolve() != wg_config_dir.resolve():
        raise ValueError("wg-quick@ requiere /etc/wireguard; retire WG_CONFIG_DIR de la configuracion")
    base_port = _env_int("WG_BASE_PORT", 51820, 1, 65535)
    interface_prefix = os.getenv("WG_INTERFACE_PREFIX", "wg").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,11}", interface_prefix):
        raise ValueError("WG_INTERFACE_PREFIX debe empezar por una letra y tener hasta 12 caracteres")

    endpoint_host = validate_endpoint_host(
        os.getenv("WG_DEFAULT_ENDPOINT_HOST", "vpn.example.com"),
        "WG_DEFAULT_ENDPOINT_HOST",
    )

    default_dns = _validate_optional_dns(os.getenv("WG_DEFAULT_DNS", ""))
    api_secret = os.getenv("WEB_API_SECRET", "")
    if api_secret and not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", api_secret):
        raise ValueError("WEB_API_SECRET debe ser un token Bearer ASCII valido")

    return AppConfig(
        base_dir=BASE_DIR,
        db_path=_resolve_path(os.getenv("KEYS_DB_FILE", "keys_database.json")),
        wg_config_dir=wg_config_dir,
        wg_interface_prefix=interface_prefix,
        wg_base_port=base_port,
        wg_persistent_keepalive=_env_int("WG_PERSISTENT_KEEPALIVE", 5, 1, 65535),
        wg_health_timeout=_env_int("WG_HEALTH_TIMEOUT", 11, 1, 65535),
        default_endpoint_host=endpoint_host,
        default_dns=default_dns,
        command_timeout=_env_float("COMMAND_TIMEOUT", 15.0, 0.1),
        ping_timeout=_env_float("PING_TIMEOUT", 0.5, 0.1),
        max_name_length=_env_int("MAX_NAME_LENGTH", 64, 1, 255),
        web_host=os.getenv("WEB_HOST", "localhost").strip() or "localhost",
        web_port=_env_int("WEB_PORT", 9999, 1, 65535),
        web_admin_password=os.getenv("WEB_ADMIN_PASSWORD", ""),
        web_api_secret=api_secret,
        web_app_name=os.getenv("WEB_APP_NAME", "Panel de WireGuard").strip() or "Panel de WireGuard",
        web_cookie_secure=_env_bool("WEB_COOKIE_SECURE"),
    )
