#!/usr/bin/env python3
"""Gestor casero de subredes y peers WireGuard."""

from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import sys
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from ipaddress import IPv4Network, ip_address, ip_network
from pathlib import Path
from typing import Any, Iterable, Optional

from config import AppConfig, load_config, validate_endpoint_host
from storage import (
    JsonStorage,
    StorageError,
    find_peer,
    find_subnet,
    sync_directory,
)
from wireguard import WireGuardError, WireGuardSystem


FORBIDDEN_NAMES = {
    "con",
    "prn",
    "aux",
    "nul",
    "com1",
    "com2",
    "com3",
    "com4",
    "lpt1",
    "lpt2",
    "lpt3",
    "server",
    "localhost",
}


# Normalizacion y validacion de entradas publicas

def sanitize_peer_name(name: str, max_length: int = 64) -> str:
    """Valida un nombre que se utilizara en API, CLI y exportaciones."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("El nombre del peer no puede estar vacio")
    cleaned = name.strip()
    if len(cleaned) > max_length:
        raise ValueError(f"El nombre no puede exceder {max_length} caracteres")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", cleaned):
        raise ValueError("El nombre solo puede contener letras, numeros, - y _")
    if cleaned.casefold() in FORBIDDEN_NAMES:
        raise ValueError(f"El nombre '{cleaned}' esta reservado")
    return cleaned


def normalize_peer_lookup(name: str) -> str:
    """Normaliza un nombre persistido sin reaplicar el limite configurable."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("El nombre del peer no puede estar vacio")
    cleaned = name.strip()
    if len(cleaned) > 255 or not re.fullmatch(r"[A-Za-z0-9_-]+", cleaned):
        raise ValueError("El nombre del peer no es valido")
    return cleaned


def sanitize_subnet_name(name: str, max_length: int = 64) -> str:
    """Valida y normaliza el nombre visible de una subred."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("El nombre de la subred no puede estar vacio")
    cleaned = " ".join(name.strip().split())
    if len(cleaned) > max_length:
        raise ValueError(f"El nombre no puede exceder {max_length} caracteres")
    if not re.fullmatch(r"[A-Za-z0-9 _-]+", cleaned):
        raise ValueError("El nombre de subred solo puede contener letras, numeros, espacios, - y _")
    return cleaned


def slugify(value: str) -> str:
    """Genera un identificador ASCII apto para una subred."""
    ascii_value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_value.casefold()).strip("-")
    if not slug:
        raise ValueError("No se pudo generar un identificador para la subred")
    return slug


def safe_filename(name: str) -> str:
    """Genera un nombre seguro para un archivo de configuracion."""
    return f"{Path(name).name}.conf"


def _validate_ipv4(value: str, label: str) -> str:
    """Valida y normaliza una direccion IPv4."""
    try:
        address = ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError(f"{label} debe ser una direccion IPv4 valida") from exc
    if address.version != 4:
        raise ValueError(f"{label} debe ser una direccion IPv4")
    return str(address)


def _as_string_list(value: Any) -> list[str]:
    """Convierte un valor admitido en una lista de textos."""
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return [item.strip() for item in value if item.strip()]
    raise ValueError("Se esperaba una lista de textos")


def _raise_if_rollback_failed(original_error: BaseException, rollback_errors: Iterable[BaseException]) -> None:
    """Informa un fallo original cuando su rollback tambien falla."""
    errors = [str(error) for error in rollback_errors]
    if errors:
        raise RuntimeError(f"{original_error}; rollback incompleto: {'; '.join(errors)}") from original_error


# Operaciones principales del dominio

class WireGuardKeyManager:
    """Coordina subredes, peers, persistencia y comandos WireGuard."""

    def __init__(self, config: Optional[AppConfig] = None, storage: Optional[JsonStorage] = None, system: Optional[WireGuardSystem] = None):
        """Inicializa el gestor y carga los datos persistidos."""
        self.config = config or load_config()
        self.storage = storage or JsonStorage(self.config.db_path)
        self.system = system or WireGuardSystem(self.config)
        self.data = self.storage.load()

    # Gestion de subredes

    def list_subnets(self, include_status: bool = True) -> list[dict[str, Any]]:
        """Lista las subredes con sus peers y estado opcional."""
        result = copy.deepcopy(self.data["subnets"])
        peer_counts: dict[str, int] = {}
        for peer in self.data["keys"]:
            peer_counts[peer["subnet_id"]] = peer_counts.get(peer["subnet_id"], 0) + 1
        for subnet in result:
            subnet["peer_count"] = peer_counts.get(subnet["id"], 0)
            if include_status:
                subnet["active"] = self.system.interface_is_active(subnet["interface"])
        return result

    def start_subnet(self, subnet_id: str) -> None:
        """Habilita e inicia la interfaz de una subred registrada."""
        self._check_pending_change()
        subnet = find_subnet(self.data, subnet_id)
        self.system.start_interface(subnet["interface"])

    def stop_subnet(self, subnet_id: str) -> None:
        """Detiene y deshabilita la interfaz de una subred registrada."""
        self._check_pending_change()
        subnet = find_subnet(self.data, subnet_id)
        self.system.stop_interface(subnet["interface"])

    def create_subnet(self, name: str, cidr: str, endpoint_host: str = "", dns: str = "", allowed_subnet_ids: Any = None, extra_allowed_ips: Any = None) -> dict[str, Any]:
        """Crea y persiste una subred con su interfaz WireGuard."""
        self._check_pending_change()
        name = sanitize_subnet_name(name, self.config.max_name_length)
        subnet_id = self._unique_subnet_id(slugify(name))
        if any(subnet["name"].casefold() == name.casefold() for subnet in self.data["subnets"]):
            raise FileExistsError(f"Ya existe una subred llamada '{name}'")

        network = self._validate_new_network(cidr)
        server_ip = str(next(network.hosts()))
        endpoint_host = validate_endpoint_host(endpoint_host or self.config.default_endpoint_host, "El host publico")
        dns = _validate_ipv4(dns or self.config.default_dns or server_ip, "DNS")
        interface, listen_port = self._next_interface_and_port()
        allowed_ids = self._validate_allowed_subnets(allowed_subnet_ids, subnet_id)
        extra_networks = self._validate_extra_allowed_ips(extra_allowed_ips)
        private_key, public_key = self.system.generate_keypair()

        subnet = {
            "id": subnet_id,
            "name": name,
            "cidr": str(network),
            "server_ip": server_ip,
            "interface": interface,
            "listen_port": listen_port,
            "endpoint_host": endpoint_host,
            "dns": dns,
            "server_public_key": public_key,
            "allowed_subnet_ids": allowed_ids,
            "extra_allowed_ips": extra_networks,
        }

        with self._changing_interfaces(interface):
            self.system.create_interface(interface, server_ip, str(network), listen_port, private_key)
            self.data["subnets"].append(subnet)
            try:
                self.storage.save(self.data)
            except BaseException as exc:
                self.data["subnets"].remove(subnet)
                try:
                    self.system.delete_interface(interface)
                except BaseException as rollback_exc:
                    _raise_if_rollback_failed(exc, [rollback_exc])
                raise
        return self._subnet_result(subnet)

    def update_subnet(self, subnet_id: str, *, name: Optional[str] = None, endpoint_host: Optional[str] = None, dns: Optional[str] = None, allowed_subnet_ids: Any = None, extra_allowed_ips: Any = None) -> dict[str, Any]:
        """Actualiza los campos configurables de una subred."""
        self._check_pending_change()
        old_subnet = find_subnet(self.data, subnet_id)
        subnet = old_subnet.copy()
        profile_fields_changed = False

        if name is not None:
            clean_name = sanitize_subnet_name(name, self.config.max_name_length)
            if any(item["id"] != subnet_id and item["name"].casefold() == clean_name.casefold() for item in self.data["subnets"]):
                raise FileExistsError(f"Ya existe una subred llamada '{clean_name}'")
            subnet["name"] = clean_name
        if endpoint_host is not None:
            normalized_endpoint = validate_endpoint_host(endpoint_host or self.config.default_endpoint_host, "El host publico")
            profile_fields_changed |= normalized_endpoint != subnet["endpoint_host"]
            subnet["endpoint_host"] = normalized_endpoint
        if dns is not None:
            normalized_dns = _validate_ipv4(dns or self.config.default_dns or subnet["server_ip"], "DNS")
            profile_fields_changed |= normalized_dns != subnet["dns"]
            subnet["dns"] = normalized_dns
        if allowed_subnet_ids is not None:
            normalized_allowed = self._validate_allowed_subnets(allowed_subnet_ids, subnet_id)
            profile_fields_changed |= normalized_allowed != subnet["allowed_subnet_ids"]
            subnet["allowed_subnet_ids"] = normalized_allowed
        if extra_allowed_ips is not None:
            normalized_extras = self._validate_extra_allowed_ips(extra_allowed_ips)
            profile_fields_changed |= normalized_extras != subnet["extra_allowed_ips"]
            subnet["extra_allowed_ips"] = normalized_extras

        subnets = [subnet if item is old_subnet else item for item in self.data["subnets"]]
        self.storage.save({**self.data, "subnets": subnets})
        self.data["subnets"] = subnets

        result = self._subnet_result(subnet)
        result["profiles_require_reexport"] = sum(peer["subnet_id"] == subnet_id for peer in self.data["keys"]) if profile_fields_changed else 0
        return result

    def delete_subnet(self, subnet_id: str) -> None:
        """Elimina una subred vacia y su interfaz WireGuard."""
        self._check_pending_change()
        subnet = find_subnet(self.data, subnet_id)
        if any(peer["subnet_id"] == subnet_id for peer in self.data["keys"]):
            raise ValueError("La subred contiene peers; muevalos o eliminelos primero")
        references = [item["name"] for item in self.data["subnets"] if item["id"] != subnet_id and subnet_id in item["allowed_subnet_ids"]]
        if references:
            raise ValueError("La subred esta permitida por: " + ", ".join(sorted(references)))

        config_content = self.system.read_config(subnet["interface"])
        if config_content is None:
            raise WireGuardError(f"Falta la configuracion de {subnet['interface']}; no se eliminara la subred")
        service_state = self.system.service_state(subnet["interface"])
        subnets = [item for item in self.data["subnets"] if item is not subnet]
        with self._changing_interfaces(subnet["interface"]):
            self.system.delete_interface(subnet["interface"])
            try:
                self.storage.save({**self.data, "subnets": subnets})
            except BaseException as exc:
                try:
                    self.system.restore_interface_config(subnet["interface"], config_content)
                    self.system.restore_service_state(subnet["interface"], *service_state)
                except BaseException as rollback_exc:
                    _raise_if_rollback_failed(exc, [rollback_exc])
                raise
            self.data["subnets"] = subnets

    # Peers

    # Gestion de peers

    def list_peers(self, subnet_id: Optional[str] = None) -> list[dict[str, Any]]:
        """Lista los peers sin exponer sus claves privadas."""
        if subnet_id:
            find_subnet(self.data, subnet_id)
        subnet_names = {item["id"]: item["name"] for item in self.data["subnets"]}
        result = []
        for peer in self.data["keys"]:
            if subnet_id and peer["subnet_id"] != subnet_id:
                continue
            item = {key: value for key, value in peer.items() if key != "private_key"}
            item["subnet_name"] = subnet_names[peer["subnet_id"]]
            result.append(item)
        return copy.deepcopy(result)

    def get_peer_private_key(self, name: str) -> str:
        """Obtiene la clave privada de un peer."""
        name = normalize_peer_lookup(name)
        return str(find_peer(self.data, name)["private_key"])

    def create_peer(self, name: str, subnet_id: str, ip: Optional[str] = None, localip: Optional[str] = None) -> dict[str, Any]:
        """Crea y registra un peer en una subred."""
        self._check_pending_change()
        name = sanitize_peer_name(name, self.config.max_name_length)
        if any(peer["name"] == name for peer in self.data["keys"]):
            raise FileExistsError(f"Ya existe un peer llamado '{name}'")
        subnet = find_subnet(self.data, subnet_id)
        ip = self._validate_peer_ip(subnet, ip) if ip else self._next_available_ip(subnet)
        localip = _validate_ipv4(localip, "localip") if localip else None
        private_key, public_key = self.system.generate_keypair()
        peer = {
            "name": name,
            "private_key": private_key,
            "public_key": public_key,
            "ip": ip,
            "subnet_id": subnet_id,
        }
        if localip:
            peer["localip"] = localip

        peers = [*self.data["keys"], peer]
        with self._changing_peers(subnet["interface"]):
            self.system.set_peer(subnet["interface"], public_key, ip)
            self.storage.save({**self.data, "keys": peers})
            self.data["keys"] = peers
        return self._peer_result(peer)

    def delete_peer(self, name: str) -> None:
        """Elimina un peer del sistema y de la persistencia."""
        self._check_pending_change()
        name = normalize_peer_lookup(name)
        peer = find_peer(self.data, name)
        subnet = find_subnet(self.data, peer["subnet_id"])
        peers = [item for item in self.data["keys"] if item is not peer]
        with self._changing_peers(subnet["interface"]):
            self.system.remove_peer(subnet["interface"], peer["public_key"])
            self.storage.save({**self.data, "keys": peers})
            self.data["keys"] = peers

    def move_peer(self, name: str, destination_subnet_id: Optional[str] = None, new_ip: Optional[str] = None) -> dict[str, Any]:
        """Mueve un peer de subred o cambia su direccion IP."""
        return self.update_peer(name, subnet_id=destination_subnet_id, ip=new_ip)

    def update_peer(self, name: str, *, new_name: Optional[str] = None, subnet_id: Optional[str] = None, ip: Optional[str] = None, localip: Optional[str] = None) -> dict[str, Any]:
        """Edita un peer sin cambiar sus claves; localip vacia elimina esa IP."""
        self._check_pending_change()
        name = normalize_peer_lookup(name)
        peer = find_peer(self.data, name)
        if subnet_id is not None and not isinstance(subnet_id, str):
            raise ValueError("El ID de subred debe ser texto")
        if ip is not None and not isinstance(ip, str):
            raise ValueError("La IP del peer debe ser texto")
        source_subnet = find_subnet(self.data, peer["subnet_id"])
        destination = find_subnet(self.data, subnet_id or peer["subnet_id"])
        moved = destination is not source_subnet
        updated = {**peer, "subnet_id": destination["id"]}
        if ip:
            updated["ip"] = self._validate_peer_ip(destination, ip, exclude_name=name)
        elif moved:
            updated["ip"] = self._next_available_ip(destination)
        if new_name is not None and not isinstance(new_name, str):
            raise ValueError("El nombre del peer debe ser texto")
        if new_name is not None and new_name.strip() != name:
            updated["name"] = sanitize_peer_name(new_name, self.config.max_name_length)
            if any(item["name"] == updated["name"] for item in self.data["keys"]):
                raise FileExistsError(f"Ya existe un peer llamado '{updated['name']}'")
        if localip is not None:
            if not isinstance(localip, str):
                raise ValueError("localip debe ser texto")
            if localip.strip():
                updated["localip"] = _validate_ipv4(localip, "localip")
            else:
                updated.pop("localip", None)
        reexport = moved or updated["ip"] != peer["ip"]
        if updated != peer:
            peers = [updated if item is peer else item for item in self.data["keys"]]
            if reexport:
                interfaces = (source_subnet["interface"], destination["interface"]) if moved else (source_subnet["interface"],)
                with self._changing_peers(*interfaces):
                    self.system.set_peer(destination["interface"], peer["public_key"], updated["ip"])
                    if moved:
                        self.system.remove_peer(source_subnet["interface"], peer["public_key"])
                    self.storage.save({**self.data, "keys": peers})
                    self.data["keys"] = peers
            else:
                self.storage.save({**self.data, "keys": peers})
                self.data["keys"] = peers
        result = self._peer_result(updated)
        result["profiles_require_reexport"] = reexport
        return result

    # Exportacion y diagnostico

    def export_peer_text(self, name: str) -> str:
        """Genera la configuracion WireGuard de un peer."""
        name = normalize_peer_lookup(name)
        peer = find_peer(self.data, name)
        subnet = find_subnet(self.data, peer["subnet_id"])
        network = ip_network(subnet["cidr"])
        allowed_ips = self._allowed_ips_for(subnet)
        return f"[Interface]\nPrivateKey = {peer['private_key']}\nAddress = {peer['ip']}/{network.prefixlen}\nDNS = {subnet['dns']}\n\n[Peer]\nPublicKey = {subnet['server_public_key']}\nAllowedIPs = {', '.join(allowed_ips)}\nEndpoint = {subnet['endpoint_host']}:{subnet['listen_port']}\n"

    def export_peer_file(self, name: str, directory: Optional[Path] = None) -> Path:
        """Exporta la configuracion de un peer a un archivo nuevo."""
        name = normalize_peer_lookup(name)
        path = (directory or Path.cwd()) / safe_filename(name)
        content = self.export_peer_text(name)
        descriptor: Optional[int] = None
        created = False
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(descriptor, "w", encoding="utf-8") as output_file:
                descriptor = None
                output_file.write(content)
        except FileExistsError as exc:
            raise FileExistsError(f"El archivo {path} ya existe") from exc
        except BaseException:
            if descriptor is not None:
                os.close(descriptor)
            if created:
                path.unlink(missing_ok=True)
            raise
        return path

    def export_peer_mod_base64(self, name: str) -> str:
        """Exporta un perfil privado codificado en base64."""
        name = normalize_peer_lookup(name)
        lines = self.export_peer_text(name).splitlines()
        dns_index = next(
            (index for index, line in enumerate(lines) if line.startswith("DNS =")),
            None,
        )
        if dns_index is None:
            raise RuntimeError("No se encontro la seccion DNS en la configuracion")
        lines.insert(dns_index + 1, "NetworkPrivacy = Private")
        encoded = base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")
        return f"{name}@{encoded}"

    def ping_subnet(self, subnet_id: str) -> list[dict[str, Any]]:
        """Mide en paralelo la conectividad de los peers de una subred."""
        find_subnet(self.data, subnet_id)
        peers = [peer for peer in self.data["keys"] if peer["subnet_id"] == subnet_id]
        if not peers:
            return []

        results = []
        workers = min(20, len(peers))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_peer = {executor.submit(self._ping_peer, peer): peer for peer in peers}
            for future in as_completed(future_to_peer):
                peer = future_to_peer[future]
                try:
                    results.append(future.result())
                except Exception:
                    results.append(
                        {
                            "name": peer["name"],
                            "wireguard_ip": peer["ip"],
                            "wireguard_latency_ms": -1.0,
                            "local_ip": peer.get("localip"),
                            "local_latency_ms": -1.0 if peer.get("localip") else None,
                        }
                    )
        results.sort(key=lambda item: int(ip_address(item["wireguard_ip"])))
        return results

    def health(self) -> dict[str, Any]:
        """Resume el estado de la base y las interfaces gestionadas."""
        interfaces = [
            {
                "subnet_id": subnet["id"],
                "interface": subnet["interface"],
                "active": self.system.interface_is_active(subnet["interface"]),
            }
            for subnet in self.data["subnets"]
        ]
        return {
            "status": "ok" if all(item["active"] for item in interfaces) else "degraded",
            "database_version": self.data["version"],
            "interfaces": interfaces,
        }

    # Helpers internos

    # Conversion de resultados y reglas internas

    def _check_pending_change(self) -> None:
        try:
            interfaces = self.storage.pending_path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return
        data = self.storage.load()
        subnets = {subnet["interface"]: subnet for subnet in data["subnets"]}
        if not interfaces:
            raise StorageError(f"Revise el estado de WireGuard y {self.storage.pending_path}")
        for interface in interfaces:
            subnet = subnets.get(interface)
            if subnet:
                peers = {
                    peer["public_key"]: f"{peer['ip']}/32"
                    for peer in data["keys"] if peer["subnet_id"] == subnet["id"]
                }
                matches = self.system.matches_database(interface, subnet["server_public_key"], peers)
            else:
                matches = not self.system.config_exists(interface) and not self.system.interface_is_active(interface)
            if not matches:
                raise StorageError(f"Operacion pendiente: WireGuard y el JSON no coinciden para {interface}; revise {self.storage.pending_path}")
        self._clear_pending_change()

    def _clear_pending_change(self) -> None:
        sync_directory(self.storage.path.parent)
        if self.config.wg_config_dir.is_dir():
            sync_directory(self.config.wg_config_dir)
        self.storage.pending_path.unlink()

    @contextmanager
    def _changing_interfaces(self, *interfaces: str):
        self.storage.mark_pending(interfaces)
        yield
        self._clear_pending_change()

    @contextmanager
    def _changing_peers(self, *interfaces: str):
        snapshots = {interface: self.system.live_config(interface) for interface in interfaces}
        with self._changing_interfaces(*interfaces):
            try:
                yield
            except BaseException as exc:
                rollback_errors = []
                for interface in reversed(interfaces):
                    try:
                        self.system.restore_peers(interface, snapshots[interface])
                    except BaseException as rollback_exc:
                        rollback_errors.append(rollback_exc)
                _raise_if_rollback_failed(exc, rollback_errors)
                raise

    def _subnet_result(self, subnet: dict[str, Any]) -> dict[str, Any]:
        """Prepara una subred para devolverla al consumidor."""
        result = copy.deepcopy(subnet)
        result["peer_count"] = sum(peer["subnet_id"] == subnet["id"] for peer in self.data["keys"])
        result["active"] = self.system.interface_is_active(subnet["interface"])
        return result

    def _peer_result(self, peer: dict[str, Any]) -> dict[str, Any]:
        """Prepara los datos publicos de un peer para devolverlos."""
        subnet = find_subnet(self.data, peer["subnet_id"])
        result = {
            "name": peer["name"],
            "public_key": peer["public_key"],
            "ip": peer["ip"],
            "subnet_id": peer["subnet_id"],
            "subnet_name": subnet["name"],
        }
        if peer.get("localip"):
            result["localip"] = peer["localip"]
        return result

    def _unique_subnet_id(self, initial_id: str) -> str:
        """Obtiene un identificador de subred que no este en uso."""
        used = {subnet["id"] for subnet in self.data["subnets"]}
        if initial_id not in used:
            return initial_id
        suffix = 2
        while f"{initial_id}-{suffix}" in used:
            suffix += 1
        return f"{initial_id}-{suffix}"

    def _validate_new_network(self, cidr: str) -> IPv4Network:
        """Valida que una nueva red IPv4 sea util y no se solape."""
        try:
            network = ip_network(str(cidr).strip(), strict=True)
        except ValueError as exc:
            raise ValueError("El CIDR de la subred no es valido") from exc
        if network.version != 4:
            raise ValueError("Solo se admiten subredes IPv4")
        if network.prefixlen > 30:
            raise ValueError("La subred debe disponer de al menos dos IPs utiles")
        for subnet in self.data["subnets"]:
            existing = ip_network(subnet["cidr"])
            if network.overlaps(existing):
                raise FileExistsError(f"La red {network} se solapa con {existing}")
        return network

    def _next_interface_and_port(self) -> tuple[str, int]:
        """Busca la siguiente interfaz y puerto disponibles."""
        used_interfaces = {subnet["interface"] for subnet in self.data["subnets"]}
        used_ports = {subnet["listen_port"] for subnet in self.data["subnets"]}
        index = 0
        while True:
            interface = f"{self.config.wg_interface_prefix}{index}"
            port = self.config.wg_base_port + index
            if port > 65535:
                raise FileExistsError("No quedan puertos disponibles desde WG_BASE_PORT")
            if interface not in used_interfaces and not self.system.config_exists(interface) and not self.system.interface_is_active(interface) and port not in used_ports:
                return interface, port
            index += 1

    def _validate_allowed_subnets(self, values: Any, own_id: str) -> list[str]:
        """Valida y normaliza las subredes permitidas."""
        requested = _as_string_list(values)
        existing = {subnet["id"] for subnet in self.data["subnets"]}
        unknown = [item for item in requested if item != own_id and item not in existing]
        if unknown:
            raise KeyError("Subredes permitidas desconocidas: " + ", ".join(unknown))
        result = [own_id]
        for item in requested:
            if item not in result:
                result.append(item)
        return result

    def _validate_extra_allowed_ips(self, values: Any) -> list[str]:
        """Valida y normaliza redes IPv4 permitidas adicionales."""
        result = []
        for raw_value in _as_string_list(values):
            try:
                network = ip_network(raw_value, strict=False)
            except ValueError as exc:
                raise ValueError(f"AllowedIP invalida: {raw_value}") from exc
            if network.version != 4:
                raise ValueError("Solo se admiten AllowedIPs IPv4")
            normalized = str(network)
            if normalized not in result:
                result.append(normalized)
        return result

    def _next_available_ip(self, subnet: dict[str, Any]) -> str:
        """Obtiene la siguiente direccion IP libre de una subred."""
        network = ip_network(subnet["cidr"])
        used = {peer["ip"] for peer in self.data["keys"] if peer["subnet_id"] == subnet["id"]}
        server_ip = subnet["server_ip"]
        for candidate in network.hosts():
            value = str(candidate)
            if value != server_ip and value not in used:
                return value
        raise FileExistsError(f"No quedan IPs disponibles en {network}")

    def _validate_peer_ip(self, subnet: dict[str, Any], value: str, exclude_name: Optional[str] = None) -> str:
        """Valida que una IP de peer este libre y pertenezca a la subred."""
        normalized = _validate_ipv4(value, "La IP del peer")
        address = ip_address(normalized)
        network = ip_network(subnet["cidr"])
        if address not in network:
            raise ValueError(f"La IP debe pertenecer a {network}")
        if normalized == subnet["server_ip"] or address in (
            network.network_address,
            network.broadcast_address,
        ):
            raise ValueError("La IP indicada esta reservada")
        for peer in self.data["keys"]:
            if peer["name"] != exclude_name and peer["ip"] == normalized:
                raise FileExistsError(f"La IP {normalized} ya pertenece a '{peer['name']}'")
        return normalized

    def _allowed_ips_for(self, subnet: dict[str, Any]) -> list[str]:
        """Reune las redes permitidas para los peers de una subred."""
        result = []
        for allowed_id in subnet["allowed_subnet_ids"]:
            cidr = find_subnet(self.data, allowed_id)["cidr"]
            if cidr not in result:
                result.append(cidr)
        for cidr in subnet["extra_allowed_ips"]:
            if cidr not in result:
                result.append(cidr)
        return result

    def _ping_peer(self, peer: dict[str, Any]) -> dict[str, Any]:
        """Mide la latencia WireGuard y local de un peer."""
        local_ip = peer.get("localip")
        if local_ip:
            local_ip = _validate_ipv4(local_ip, "localip")
        wireguard_latency = self.system.ping_ip(peer["ip"])
        local_latency = None
        if local_ip:
            try:
                local_latency = self.system.ping_ip(local_ip)
            except Exception:
                local_latency = -1.0
        return {
            "name": peer["name"],
            "wireguard_ip": peer["ip"],
            "wireguard_latency_ms": wireguard_latency,
            "local_ip": local_ip,
            "local_latency_ms": local_latency,
        }


# Interfaz de terminal y puntos de entrada

def _print_subnets(manager: WireGuardKeyManager) -> None:
    """Muestra las subredes disponibles en la consola."""
    subnets = manager.list_subnets()
    if not subnets:
        print("No hay subredes registradas.")
        return
    for subnet in subnets:
        status = "activa" if subnet["active"] else "inactiva"
        print(f"- {subnet['id']}: {subnet['name']} | {subnet['cidr']} | {subnet['interface']}:{subnet['listen_port']} | {subnet['peer_count']} peers | {status}")


def _select_subnet(manager: WireGuardKeyManager, prompt: str = "ID de subred: ") -> str:
    """Solicita y valida una subred desde la consola."""
    _print_subnets(manager)
    subnet_id = input(prompt).strip()
    find_subnet(manager.data, subnet_id)
    return subnet_id


def interactive_menu(config: AppConfig) -> None:
    """Ejecuta el menu interactivo de administracion."""
    manager = WireGuardKeyManager(config)
    while True:
        print("\n=== Gestor WireGuard ===")
        print("1. Listar subredes")
        print("2. Crear subred")
        print("3. Editar subred")
        print("4. Eliminar subred")
        print("5. Listar peers")
        print("6. Crear peer")
        print("7. Exportar peer")
        print("8. Mover peer")
        print("9. Eliminar peer")
        print("10. Ping a subred")
        print("11. Salir")
        try:
            choice = input("Seleccione una opcion: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSaliendo...")
            return

        try:
            if choice == "1":
                _print_subnets(manager)
            elif choice == "2":
                name = input("Nombre visible: ").strip()
                cidr = input("CIDR IPv4 (ej. 10.20.0.0/24): ").strip()
                endpoint = input(f"Host publico [{config.default_endpoint_host}]: ").strip()
                dns = input("DNS [primera IP de la subred]: ").strip()
                _print_subnets(manager)
                allowed = input("IDs de otras subredes permitidas, separados por coma: ")
                extras = input("CIDRs adicionales, separados por coma: ")
                result = manager.create_subnet(name, cidr, endpoint, dns, allowed, extras)
                print(json.dumps(result, indent=2, ensure_ascii=False))
            elif choice == "3":
                subnet_id = _select_subnet(manager)
                subnet = find_subnet(manager.data, subnet_id)
                name = input(f"Nombre [{subnet['name']}]: ").strip() or None
                endpoint = input(f"Host publico [{subnet['endpoint_host']}]: ").strip() or None
                dns = input(f"DNS [{subnet['dns']}]: ").strip() or None
                allowed_input = input("IDs permitidos [Enter conserva, '-' solo la propia]: ").strip()
                extras_input = input("CIDRs adicionales [Enter conserva, '-' limpia]: ").strip()
                allowed = None if not allowed_input else ([] if allowed_input == "-" else allowed_input)
                extras = None if not extras_input else ([] if extras_input == "-" else extras_input)
                result = manager.update_subnet(
                    subnet_id,
                    name=name,
                    endpoint_host=endpoint,
                    dns=dns,
                    allowed_subnet_ids=allowed,
                    extra_allowed_ips=extras,
                )
                print(json.dumps(result, indent=2, ensure_ascii=False))
            elif choice == "4":
                subnet_id = _select_subnet(manager)
                if input(f"Escriba ELIMINAR para borrar {subnet_id}: ").strip() == "ELIMINAR":
                    manager.delete_subnet(subnet_id)
                    print("Subred eliminada.")
            elif choice == "5":
                _print_subnets(manager)
                subnet_id = input("Filtrar por ID [Enter muestra todos]: ").strip() or None
                peers = manager.list_peers(subnet_id)
                print(json.dumps(peers, indent=2, ensure_ascii=False))
            elif choice == "6":
                subnet_id = _select_subnet(manager)
                name = input("Nombre del peer: ").strip()
                print(json.dumps(manager.create_peer(name, subnet_id), indent=2, ensure_ascii=False))
            elif choice == "7":
                name = input("Nombre del peer: ").strip()
                mode = input("Formato: 1=texto, 2=archivo, 3=base64: ").strip()
                if mode == "1":
                    print(manager.export_peer_text(name))
                elif mode == "2":
                    print(f"Archivo creado: {manager.export_peer_file(name)}")
                elif mode == "3":
                    print(manager.export_peer_mod_base64(name))
                else:
                    print("Formato invalido.")
            elif choice == "8":
                name = input("Nombre del peer: ").strip()
                _print_subnets(manager)
                destination = input("ID destino [Enter conserva subred]: ").strip() or None
                new_ip = input("Nueva IP [Enter asignacion automatica]: ").strip() or None
                print(json.dumps(manager.move_peer(name, destination, new_ip), indent=2, ensure_ascii=False))
            elif choice == "9":
                name = input("Nombre del peer: ").strip()
                if input(f"Escriba ELIMINAR para borrar {name}: ").strip() == "ELIMINAR":
                    manager.delete_peer(name)
                    print("Peer eliminado.")
            elif choice == "10":
                subnet_id = _select_subnet(manager)
                print(json.dumps(manager.ping_subnet(subnet_id), indent=2, ensure_ascii=False))
            elif choice == "11":
                return
            else:
                print("Opcion invalida.")
        except KeyError as exc:
            print(f"Error: {exc.args[0]}")
        except (ValueError, FileExistsError, RuntimeError, StorageError, WireGuardError) as exc:
            print(f"Error: {exc}")


def run_server(config: AppConfig, port: Optional[int] = None) -> None:
    """Inicia el servidor web de administracion."""
    from webAdmin import run_web_server

    listen_port = config.web_port if port is None else port
    if not 1 <= listen_port <= 65535:
        raise ValueError("El puerto del servidor debe estar entre 1 y 65535")
    run_web_server(
        manager_factory=lambda: WireGuardKeyManager(config),
        safe_filename_func=safe_filename,
        config=config,
        port=listen_port,
    )


def main(argv: Optional[list[str]] = None) -> int:
    """Procesa la CLI y ejecuta el modo solicitado."""
    parser = argparse.ArgumentParser(description="Gestor de subredes WireGuard")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--server",
        nargs="?",
        default=argparse.SUPPRESS,
        type=int,
        metavar="PUERTO",
        help="inicia el panel web y la API",
    )
    mode.add_argument("--init", action="store_true", help="crea una base vacia sin sobrescribir la existente")
    args = parser.parse_args(argv)

    try:
        config = load_config()
    except ValueError as exc:
        print(f"Error de configuracion: {exc}", file=sys.stderr)
        return 2

    try:
        import fcntl

        with os.fdopen(os.open("/run/wireguard-keymanager.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)) as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("Cierre primero la otra instancia del gestor WireGuard") from None
            if args.init:
                storage = JsonStorage(config.db_path)
                if storage.pending_path.exists():
                    raise StorageError(f"Revise la operacion pendiente en {storage.pending_path}")
                storage.initialize()
            elif hasattr(args, "server"):
                run_server(config, args.server)
            else:
                interactive_menu(config)
        return 0
    except (StorageError, WireGuardError, ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
