#!/usr/bin/env python3
"""Persistencia JSON sencilla para subredes y peers."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import tempfile
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Optional

from config import validate_endpoint_host


CURRENT_VERSION = 2
MAC = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")


# Errores y estructura base de la persistencia

class StorageError(RuntimeError):
    """Error al leer, validar o escribir la base de datos."""


def empty_database() -> dict[str, Any]:
    """Crea una base de datos vacia con la version actual."""
    return {"version": CURRENT_VERSION, "subnets": [], "keys": []}


# Lectura, escritura atomica y recuperacion

class JsonStorage:
    """Lee y guarda la base con reemplazo atomico."""

    def __init__(self, path: Path):
        """Inicializa el almacenamiento para la ruta indicada."""
        self.path = Path(path)

    def initialize(self) -> None:
        """Crea una base vacia solo si todavia no existe."""
        if self.pending_path.exists():
            raise StorageError(f"Revise la operacion pendiente en {self.pending_path}")
        self.save(empty_database(), create=True)

    def load(self) -> dict[str, Any]:
        """Carga y valida la base de datos actual."""
        try:
            with self.path.open("r", encoding="utf-8") as database_file:
                data = json.load(database_file)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise StorageError(f"No se pudo leer {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise StorageError("La raiz de la base de datos debe ser un objeto JSON")
        validate_database(data)
        return data

    def save(self, data: dict[str, Any], *, create: bool = False) -> None:
        """Valida y guarda la base de datos de forma atomica."""
        validate_database(data)
        temp_name: Optional[str] = None
        try:
            if create:
                self.path.parent.mkdir(parents=True, exist_ok=True)
            elif not self.path.is_file():
                raise FileNotFoundError(self.path)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as temp_file:
                temp_name = temp_file.name
                json.dump(data, temp_file, indent=2, ensure_ascii=False)
                temp_file.write("\n")
                temp_file.flush()
                os.fsync(temp_file.fileno())
            _restrict_permissions(Path(temp_name))
            if create:
                os.link(temp_name, self.path)
            else:
                os.replace(temp_name, self.path)
        except OSError as exc:
            raise StorageError(f"No se pudo guardar {self.path}: {exc}") from exc
        finally:
            if temp_name and os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    @property
    def pending_path(self) -> Path:
        """Ruta del aviso de una operacion entre dos archivos."""
        return self.path.with_name(f"{self.path.name}.pending")

    def mark_pending(self, interfaces: tuple[str, ...]) -> None:
        """Deja una marca persistente antes de modificar WireGuard."""
        with self.pending_path.open("x", encoding="utf-8") as marker:
            marker.write("\n".join(interfaces) + "\n")
            marker.flush()
            os.fsync(marker.fileno())
        sync_directory(self.path.parent)


def sync_directory(path: Path) -> None:
    """Persiste las altas, reemplazos y bajas del directorio en Linux."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _restrict_permissions(path: Path) -> None:
    """Restringe los permisos del archivo cuando es posible."""
    try:
        path.chmod(0o600)
    except OSError:
        # Algunas unidades compartidas no implementan permisos POSIX.
        pass


# Validacion completa del esquema actual

def validate_database(data: dict[str, Any]) -> None:
    """Valida la estructura y coherencia de la base de datos."""
    if type(data.get("version")) is not int or data.get("version") != CURRENT_VERSION:
        raise StorageError(f"Version de base de datos no soportada: {data.get('version')}")
    subnets = data.get("subnets")
    peers = data.get("keys")
    if not isinstance(subnets, list) or not isinstance(peers, list):
        raise StorageError("La base debe contener las listas 'subnets' y 'keys'")

    subnet_by_id: dict[str, dict[str, Any]] = {}
    names: set[str] = set()
    interfaces: set[str] = set()
    ports: set[int] = set()
    networks = []

    required_subnet_fields = {
        "id",
        "name",
        "cidr",
        "server_ip",
        "interface",
        "listen_port",
        "endpoint_host",
        "dns",
        "server_public_key",
        "allowed_subnet_ids",
        "extra_allowed_ips",
    }
    for index, subnet in enumerate(subnets):
        if not isinstance(subnet, dict):
            raise StorageError(f"La subred #{index + 1} debe ser un objeto")
        missing = required_subnet_fields - subnet.keys()
        if missing:
            raise StorageError(f"La subred #{index + 1} no contiene: {', '.join(sorted(missing))}")

        subnet_id = subnet["id"]
        name = subnet["name"]
        interface = subnet["interface"]
        port = subnet["listen_port"]
        if not all(isinstance(value, str) and value for value in (subnet_id, name, interface)):
            raise StorageError("ID, nombre e interfaz de subred deben ser texto no vacio")
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", subnet_id):
            raise StorageError(f"ID de subred invalido: {subnet_id}")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,13}[0-9]", interface):
            raise StorageError(f"Nombre de interfaz invalido: {interface}")
        if subnet_id in subnet_by_id:
            raise StorageError(f"ID de subred duplicado: {subnet_id}")
        if name.casefold() in names:
            raise StorageError(f"Nombre de subred duplicado: {name}")
        if interface in interfaces:
            raise StorageError(f"Interfaz duplicada: {interface}")
        if type(port) is not int or not 1 <= port <= 65535:
            raise StorageError(f"Puerto invalido en la subred {subnet_id}")
        if port in ports:
            raise StorageError(f"Puerto duplicado: {port}")

        if not isinstance(subnet["cidr"], str) or not isinstance(subnet["server_ip"], str):
            raise StorageError(f"CIDR o IP del servidor invalida en {subnet_id}")
        try:
            network = ip_network(subnet["cidr"], strict=True)
            server_ip = ip_address(subnet["server_ip"])
        except (ValueError, TypeError) as exc:
            raise StorageError(f"Red invalida en {subnet_id}: {exc}") from exc
        if subnet["cidr"] != str(network) or subnet["server_ip"] != str(server_ip):
            raise StorageError(f"Red no normalizada en la subred {subnet_id}")
        if network.version != 4 or server_ip.version != 4 or server_ip not in network:
            raise StorageError(f"La subred {subnet_id} debe ser una red IPv4 valida")
        if network.prefixlen > 30:
            raise StorageError(f"La subred {subnet_id} debe tener al menos dos IPs utiles")
        if server_ip != next(network.hosts()):
            raise StorageError(f"La IP del servidor de {subnet_id} debe ser la primera util")
        for existing_network in networks:
            if network.overlaps(existing_network):
                raise StorageError(f"La red {network} se solapa con {existing_network}")

        try:
            host = validate_endpoint_host(subnet["endpoint_host"], "Endpoint")
            if host != subnet["endpoint_host"]:
                raise ValueError("Endpoint no normalizado")
        except ValueError as exc:
            raise StorageError(f"Endpoint invalido en la subred {subnet_id}") from exc
        if not isinstance(subnet["dns"], str):
            raise StorageError(f"DNS invalido en la subred {subnet_id}")
        try:
            dns = ip_address(subnet["dns"])
        except (ValueError, TypeError) as exc:
            raise StorageError(f"DNS invalido en la subred {subnet_id}") from exc
        if dns.version != 4 or subnet["dns"] != str(dns):
            raise StorageError(f"DNS invalido en la subred {subnet_id}")
        if not _is_wireguard_key(subnet["server_public_key"]):
            raise StorageError(f"Clave publica del servidor invalida en {subnet_id}")
        if not isinstance(subnet["allowed_subnet_ids"], list):
            raise StorageError(f"allowed_subnet_ids invalido en {subnet_id}")
        if not isinstance(subnet["extra_allowed_ips"], list):
            raise StorageError(f"extra_allowed_ips invalido en {subnet_id}")
        if not all(isinstance(item, str) for item in subnet["allowed_subnet_ids"]):
            raise StorageError(f"allowed_subnet_ids invalido en {subnet_id}")
        if not all(isinstance(item, str) for item in subnet["extra_allowed_ips"]):
            raise StorageError(f"extra_allowed_ips invalido en {subnet_id}")
        for cidr in subnet["extra_allowed_ips"]:
            try:
                extra_network = ip_network(cidr, strict=True)
            except ValueError as exc:
                raise StorageError(f"AllowedIP invalida en {subnet_id}: {cidr}") from exc
            if extra_network.version != 4:
                raise StorageError("Solo se admiten AllowedIPs IPv4")
            if cidr != str(extra_network):
                raise StorageError(f"AllowedIP no normalizada en {subnet_id}: {cidr}")

        subnet_by_id[subnet_id] = subnet
        names.add(name.casefold())
        interfaces.add(interface)
        ports.add(port)
        networks.append(network)

    for subnet_id, subnet in subnet_by_id.items():
        allowed_ids = subnet["allowed_subnet_ids"]
        if subnet_id not in allowed_ids:
            raise StorageError(f"La subred {subnet_id} debe permitirse a si misma")
        if len(set(allowed_ids)) != len(allowed_ids):
            raise StorageError(f"Allowed subnets duplicadas en {subnet_id}")
        for allowed_id in allowed_ids:
            if allowed_id not in subnet_by_id:
                raise StorageError(f"La subred {subnet_id} referencia {allowed_id}, que no existe")

    peer_names: set[str] = set()
    peer_public_keys: set[str] = set()
    used_ips: set[str] = set()
    required_peer_fields = {"name", "private_key", "public_key", "ip", "subnet_id"}
    for index, peer in enumerate(peers):
        if not isinstance(peer, dict):
            raise StorageError(f"El peer #{index + 1} debe ser un objeto")
        missing = required_peer_fields - peer.keys()
        if missing:
            raise StorageError(f"El peer #{index + 1} no contiene: {', '.join(sorted(missing))}")
        if not all(isinstance(peer[field], str) and peer[field] for field in required_peer_fields):
            raise StorageError(f"El peer #{index + 1} contiene campos vacios")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", peer["name"]):
            raise StorageError(f"Nombre de peer invalido: {peer['name']}")
        if not _is_wireguard_key(peer["private_key"]) or not _is_wireguard_key(peer["public_key"]):
            raise StorageError(f"Claves WireGuard invalidas en {peer['name']}")
        if peer["name"] in peer_names:
            raise StorageError(f"Nombre de peer duplicado: {peer['name']}")
        if peer["public_key"] in peer_public_keys:
            raise StorageError(f"Clave publica de peer duplicada: {peer['name']}")
        if peer["subnet_id"] not in subnet_by_id:
            raise StorageError(f"El peer {peer['name']} pertenece a una subred que no existe")
        try:
            peer_ip = ip_address(peer["ip"])
        except ValueError as exc:
            raise StorageError(f"IP invalida en {peer['name']}: {peer['ip']}") from exc
        subnet = subnet_by_id[peer["subnet_id"]]
        network = ip_network(subnet["cidr"])
        if peer_ip.version != 4 or peer_ip not in network or peer["ip"] != str(peer_ip):
            raise StorageError(f"La IP de {peer['name']} no pertenece a su subred")
        if str(peer_ip) == subnet["server_ip"] or peer_ip in (
            network.network_address,
            network.broadcast_address,
        ):
            raise StorageError(f"La IP de {peer['name']} esta reservada")
        if str(peer_ip) in used_ips:
            raise StorageError(f"IP de peer duplicada: {peer_ip}")
        if "mac" in peer and (not isinstance(peer["mac"], str) or not MAC.fullmatch(peer["mac"])):
            raise StorageError(f"MAC invalida en {peer['name']}")
        if "localip" in peer:
            if not isinstance(peer["localip"], str) or not peer["localip"]:
                raise StorageError(f"localip invalida en {peer['name']}")
            try:
                local_ip = ip_address(peer["localip"])
            except ValueError as exc:
                raise StorageError(f"localip invalida en {peer['name']}") from exc
            if local_ip.version != 4 or peer["localip"] != str(local_ip):
                raise StorageError("Solo se admiten localip IPv4")

        peer_names.add(peer["name"])
        peer_public_keys.add(peer["public_key"])
        used_ips.add(str(peer_ip))


# Validadores de valores almacenados

def _is_wireguard_key(value: Any) -> bool:
    """Comprueba si un valor representa una clave WireGuard valida."""
    if not isinstance(value, str):
        return False
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(decoded) == 32


# Busquedas de entidades
def find_subnet(data: dict[str, Any], subnet_id: str) -> dict[str, Any]:
    """Busca una subred por su identificador."""
    for subnet in data["subnets"]:
        if subnet["id"] == subnet_id:
            return subnet
    raise KeyError(f"No se encontro la subred '{subnet_id}'")


def find_peer(data: dict[str, Any], name: str) -> dict[str, Any]:
    """Busca un peer por su nombre."""
    for peer in data["keys"]:
        if peer["name"] == name:
            return peer
    raise KeyError(f"No se encontro el peer '{name}'")
