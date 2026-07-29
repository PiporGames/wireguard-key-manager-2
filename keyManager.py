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
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_interface, ip_network
from pathlib import Path
from typing import Any, Iterable, Optional

from config import AppConfig, load_config
from storage import (
    JsonStorage,
    LegacyDatabaseError,
    StorageError,
    find_peer,
    find_subnet,
    is_legacy_database,
    validate_database,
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


def _validate_endpoint_host(value: str) -> str:
    """Valida un dominio o una direccion IPv4 para el endpoint."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("El host publico no puede estar vacio")
    host = value.strip()
    if "://" in host or ":" in host:
        raise ValueError("Indique solo el dominio o IP del endpoint, sin protocolo ni puerto")
    try:
        address = ip_address(host)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError("El endpoint no es una direccion IPv4 valida")
        if len(host) > 253 or any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in host.split(".")):
            raise ValueError("El endpoint no es un dominio valido")
    else:
        if address.version != 4:
            raise ValueError("El endpoint debe ser un dominio o direccion IPv4")
    return host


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


class WireGuardKeyManager:
    """Coordina subredes, peers, persistencia y comandos WireGuard."""

    def __init__(self, config: Optional[AppConfig] = None, storage: Optional[JsonStorage] = None, system: Optional[WireGuardSystem] = None):
        """Inicializa el gestor y carga los datos persistidos."""
        self.config = config or load_config()
        self.storage = storage or JsonStorage(self.config.db_path)
        self.system = system or WireGuardSystem(self.config)
        self.data = self.storage.load()

    # Subredes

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

    def create_subnet(self, name: str, cidr: str, endpoint_host: str = "", dns: str = "", allowed_subnet_ids: Any = None, extra_allowed_ips: Any = None) -> dict[str, Any]:
        """Crea y persiste una subred con su interfaz WireGuard."""
        name = sanitize_subnet_name(name, self.config.max_name_length)
        subnet_id = self._unique_subnet_id(slugify(name))
        if any(subnet["name"].casefold() == name.casefold() for subnet in self.data["subnets"]):
            raise FileExistsError(f"Ya existe una subred llamada '{name}'")

        network = self._validate_new_network(cidr)
        server_ip = str(next(network.hosts()))
        endpoint_host = _validate_endpoint_host(endpoint_host or self.config.default_endpoint_host)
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

        self.system.create_interface(interface, server_ip, str(network), listen_port, private_key)
        self.data["subnets"].append(subnet)
        try:
            self.storage.save(self.data)
        except BaseException as exc:
            self.data["subnets"].remove(subnet)
            rollback_errors = []
            try:
                self.system.delete_interface(interface)
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
            _raise_if_rollback_failed(exc, rollback_errors)
            raise
        return self._subnet_result(subnet)

    def update_subnet(self, subnet_id: str, *, name: Optional[str] = None, endpoint_host: Optional[str] = None, dns: Optional[str] = None, allowed_subnet_ids: Any = None, extra_allowed_ips: Any = None) -> dict[str, Any]:
        """Actualiza los campos configurables de una subred."""
        subnet = find_subnet(self.data, subnet_id)
        old_value = copy.deepcopy(subnet)
        profile_fields_changed = False

        if name is not None:
            clean_name = sanitize_subnet_name(name, self.config.max_name_length)
            if any(item["id"] != subnet_id and item["name"].casefold() == clean_name.casefold() for item in self.data["subnets"]):
                raise FileExistsError(f"Ya existe una subred llamada '{clean_name}'")
            subnet["name"] = clean_name
        if endpoint_host is not None:
            normalized_endpoint = _validate_endpoint_host(endpoint_host or self.config.default_endpoint_host)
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

        try:
            self.storage.save(self.data)
        except Exception:
            subnet.clear()
            subnet.update(old_value)
            raise

        result = self._subnet_result(subnet)
        result["profiles_require_reexport"] = sum(peer["subnet_id"] == subnet_id for peer in self.data["keys"]) if profile_fields_changed else 0
        return result

    def delete_subnet(self, subnet_id: str) -> None:
        """Elimina una subred vacia y su interfaz WireGuard."""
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
        self.system.delete_interface(subnet["interface"])
        self.data["subnets"].remove(subnet)
        try:
            self.storage.save(self.data)
        except BaseException as exc:
            self.data["subnets"].append(subnet)
            rollback_errors = []
            if config_content is not None:
                try:
                    self.system.restore_interface_config(subnet["interface"], config_content)
                    self.system.restore_service_state(subnet["interface"], *service_state)
                except BaseException as rollback_exc:
                    rollback_errors.append(rollback_exc)
            _raise_if_rollback_failed(exc, rollback_errors)
            raise

    # Peers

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

    def create_peer(self, name: str, subnet_id: str) -> dict[str, Any]:
        """Crea y registra un peer en una subred."""
        name = sanitize_peer_name(name, self.config.max_name_length)
        if any(peer["name"] == name for peer in self.data["keys"]):
            raise FileExistsError(f"Ya existe un peer llamado '{name}'")
        subnet = find_subnet(self.data, subnet_id)
        ip = self._next_available_ip(subnet)
        private_key, public_key = self.system.generate_keypair()
        peer = {
            "name": name,
            "private_key": private_key,
            "public_key": public_key,
            "ip": ip,
            "subnet_id": subnet_id,
        }

        self.system.set_peer(subnet["interface"], public_key, ip)
        self.data["keys"].append(peer)
        try:
            self.storage.save(self.data)
        except BaseException as exc:
            self.data["keys"].remove(peer)
            rollback_errors = []
            try:
                self.system.remove_peer(subnet["interface"], public_key)
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
            _raise_if_rollback_failed(exc, rollback_errors)
            raise
        return self._peer_result(peer)

    def delete_peer(self, name: str) -> None:
        """Elimina un peer del sistema y de la persistencia."""
        name = normalize_peer_lookup(name)
        peer = find_peer(self.data, name)
        subnet = find_subnet(self.data, peer["subnet_id"])
        self.system.remove_peer(subnet["interface"], peer["public_key"], rollback_ip=peer["ip"])
        self.data["keys"].remove(peer)
        try:
            self.storage.save(self.data)
        except BaseException as exc:
            self.data["keys"].append(peer)
            rollback_errors = []
            try:
                self.system.set_peer(subnet["interface"], peer["public_key"], peer["ip"])
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
            _raise_if_rollback_failed(exc, rollback_errors)
            raise

    def move_peer(self, name: str, destination_subnet_id: Optional[str] = None, new_ip: Optional[str] = None) -> dict[str, Any]:
        """Mueve un peer de subred o cambia su direccion IP."""
        name = normalize_peer_lookup(name)
        peer = find_peer(self.data, name)
        source_subnet = find_subnet(self.data, peer["subnet_id"])
        destination = find_subnet(self.data, destination_subnet_id or peer["subnet_id"])
        destination_ip = self._validate_peer_ip(destination, new_ip, exclude_name=name) if new_ip else (peer["ip"] if destination["id"] == source_subnet["id"] else self._next_available_ip(destination))
        if destination["id"] == source_subnet["id"] and destination_ip == peer["ip"]:
            result = self._peer_result(peer)
            result["profiles_require_reexport"] = False
            return result

        old_ip = peer["ip"]
        old_subnet_id = peer["subnet_id"]
        public_key = peer["public_key"]

        if destination["id"] == source_subnet["id"]:
            self.system.set_peer(
                source_subnet["interface"],
                public_key,
                destination_ip,
                rollback_ip=old_ip,
            )
        else:
            self.system.set_peer(destination["interface"], public_key, destination_ip)
            try:
                self.system.remove_peer(source_subnet["interface"], public_key, rollback_ip=old_ip)
            except BaseException as exc:
                rollback_errors = []
                try:
                    self.system.remove_peer(destination["interface"], public_key)
                except BaseException as rollback_exc:
                    rollback_errors.append(rollback_exc)
                _raise_if_rollback_failed(exc, rollback_errors)
                raise

        peer["ip"] = destination_ip
        peer["subnet_id"] = destination["id"]
        try:
            self.storage.save(self.data)
        except BaseException as exc:
            peer["ip"] = old_ip
            peer["subnet_id"] = old_subnet_id
            rollback_errors = []
            try:
                self.system.set_peer(source_subnet["interface"], public_key, old_ip)
                if destination["id"] != source_subnet["id"]:
                    self.system.remove_peer(destination["interface"], public_key)
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
            _raise_if_rollback_failed(exc, rollback_errors)
            raise

        result = self._peer_result(peer)
        result["profiles_require_reexport"] = True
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

    def _subnet_result(self, subnet: dict[str, Any]) -> dict[str, Any]:
        """Prepara una subred para devolverla al consumidor."""
        result = copy.deepcopy(subnet)
        result["peer_count"] = sum(peer["subnet_id"] == subnet["id"] for peer in self.data["keys"])
        result["active"] = self.system.interface_is_active(subnet["interface"])
        return result

    def _peer_result(self, peer: dict[str, Any]) -> dict[str, Any]:
        """Prepara los datos publicos de un peer para devolverlos."""
        subnet = find_subnet(self.data, peer["subnet_id"])
        return {
            "name": peer["name"],
            "public_key": peer["public_key"],
            "ip": peer["ip"],
            "subnet_id": peer["subnet_id"],
            "subnet_name": subnet["name"],
        }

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


def _normalize_peer_allowed_ips(peers: dict[str, Iterable[str]], source: str) -> dict[str, set[str]]:
    """Normaliza las redes permitidas de cada clave publica."""
    normalized = {}
    for public_key, allowed_ips in peers.items():
        values = set()
        for cidr in allowed_ips:
            try:
                values.add(str(ip_network(cidr, strict=False)))
            except ValueError as exc:
                raise StorageError(f"AllowedIP invalida para {public_key} en {source}: {cidr}") from exc
        normalized[public_key] = values
    return normalized


def _parse_config_peer_allowed_ips(content: str) -> dict[str, set[str]]:
    """Extrae peers y redes permitidas de una configuracion WireGuard."""
    peers: dict[str, set[str]] = {}
    current_public_key: Optional[str] = None
    in_peer = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_peer = line.casefold() == "[peer]"
            current_public_key = None
            continue
        if not in_peer or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key.casefold() == "publickey":
            current_public_key = value
            peers.setdefault(value, set())
        elif key.casefold() == "allowedips" and current_public_key:
            peers[current_public_key].update(item.strip() for item in value.split(",") if item.strip())
    return peers


def _parse_config_peer_endpoints(content: str) -> dict[str, str]:
    """Extrae los endpoints configurados para los peers de un archivo."""
    endpoints: dict[str, str] = {}
    current_public_key = None
    in_peer = False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if line.startswith("["):
            in_peer = line.casefold() == "[peer]"
            current_public_key = None
            continue
        if not in_peer or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key.casefold() == "publickey":
            current_public_key = value
        elif key.casefold() == "endpoint" and current_public_key:
            if not value or any(character.isspace() for character in value):
                raise StorageError(f"Endpoint invalido para el peer {current_public_key}")
            endpoints[current_public_key] = value
    return endpoints


def _assert_peer_map_matches(actual: dict[str, Iterable[str]], expected: dict[str, Iterable[str]], source: str) -> None:
    """Comprueba que dos mapas de peers y redes coincidan."""
    normalized_actual = _normalize_peer_allowed_ips(actual, source)
    normalized_expected = _normalize_peer_allowed_ips(expected, "base legacy")
    if normalized_actual != normalized_expected:
        raise StorageError(f"Los peers o AllowedIPs de {source} no coinciden con la base antigua")


def _create_backup_directory(root: Path) -> Path:
    """Crea un directorio unico para respaldar una migracion."""
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    for suffix in range(1000):
        name = f"wireguard-keymanager-backup-{timestamp}"
        if suffix:
            name = f"{name}-{suffix}"
        path = root / name
        try:
            path.mkdir(mode=0o700, parents=True, exist_ok=False)
        except FileExistsError:
            continue
        return path
    raise StorageError("No se pudo crear un directorio de backup unico")


def migrate_legacy_database(config: AppConfig, *, assume_yes: bool = False) -> dict[str, Any]:
    """Convierte la base antigua y recrea las interfaces del servidor."""
    storage = JsonStorage(config.db_path)
    raw = storage.load_raw()
    if raw.get("version") == 2:
        validate_database(raw)
        return {"status": "already_current", "message": "La base ya usa la version 2"}
    if "version" in raw:
        raise StorageError(f"Version de base de datos no soportada: {raw.get('version')}")
    if not is_legacy_database(raw):
        raise StorageError("La base sin version no coincide con el formato antiguo conocido")
    legacy_peers = raw.get("keys")
    if not isinstance(legacy_peers, list):
        raise StorageError("La base antigua no contiene una lista 'keys' valida")

    system = WireGuardSystem(config)
    if system.config_exists("wg1") or system.interface_is_active("wg1"):
        raise FileExistsError("wg1 ya existe o esta activa; retirela manualmente antes de migrar")
    if config.wg_base_port + 1 > 65535:
        raise ValueError("WG_BASE_PORT no deja espacio para el segundo puerto")

    network_specs = [
        ("red-privada", "Red privada", ip_network("10.1.1.0/24"), "wg0", config.wg_base_port),
        ("usuarios", "Usuarios", ip_network("10.1.2.0/24"), "wg1", config.wg_base_port + 1),
    ]
    server_keys = [system.generate_keypair(), system.generate_keypair()]
    subnets = []
    for spec, (_, public_key) in zip(network_specs, server_keys):
        subnet_id, name, network, interface, port = spec
        subnets.append(
            {
                "id": subnet_id,
                "name": name,
                "cidr": str(network),
                "server_ip": str(next(network.hosts())),
                "interface": interface,
                "listen_port": port,
                "endpoint_host": config.default_endpoint_host,
                "dns": _validate_ipv4(
                    config.default_dns or config.legacy_dns,
                    "WG_DEFAULT_DNS o DNS_SERVER",
                ),
                "server_public_key": public_key,
                "allowed_subnet_ids": ["red-privada", "usuarios"],
                "extra_allowed_ips": [],
            }
        )

    migrated_peers = []
    pending_reserved = []
    used_by_subnet = {"red-privada": set(), "usuarios": set()}
    ip_changes = []
    seen_names = set()
    seen_old_ips = set()
    for legacy in legacy_peers:
        if not isinstance(legacy, dict):
            raise StorageError("La base antigua contiene un peer que no es un objeto")
        name = normalize_peer_lookup(str(legacy.get("name", "")))
        if name in seen_names:
            raise StorageError(f"Nombre de peer duplicado: {name}")
        seen_names.add(name)
        raw_legacy_ip = str(legacy.get("ip", "")).strip()
        try:
            if "/" in raw_legacy_ip:
                address_text, prefix_text = raw_legacy_ip.rsplit("/", 1)
                if prefix_text != "24":
                    raise ValueError("la unica mascara legacy admitida es /24")
                legacy_interface = ip_interface(f"{address_text}/24")
                if legacy_interface.version != 4:
                    raise ValueError("la IP legacy debe ser IPv4")
                old_ip = legacy_interface.ip
            else:
                old_ip = ip_address(raw_legacy_ip)
        except ValueError as exc:
            raise StorageError(f"IP antigua invalida en '{name}'") from exc
        if old_ip in network_specs[0][2]:
            subnet_id = "red-privada"
            network = network_specs[0][2]
        elif old_ip in network_specs[1][2]:
            subnet_id = "usuarios"
            network = network_specs[1][2]
        else:
            raise StorageError(f"La IP de '{name}' no pertenece a una red antigua")
        if old_ip in (network.network_address, network.broadcast_address):
            raise StorageError(f"La IP de '{name}' es una direccion de red o broadcast")
        legacy_type = legacy.get("network_type")
        expected_type = 0 if subnet_id == "red-privada" else 1
        if legacy_type is not None and (type(legacy_type) is not int or legacy_type != expected_type):
            raise StorageError(f"network_type e IP se contradicen en el peer '{name}'")
        if not legacy.get("private_key") or not legacy.get("public_key"):
            raise StorageError(f"El peer '{name}' no contiene sus claves")
        if str(old_ip) in seen_old_ips:
            raise StorageError(f"IP duplicada en la base antigua: {old_ip}")
        seen_old_ips.add(str(old_ip))
        derived_public_key = system.derive_public_key(str(legacy["private_key"]))
        if derived_public_key != legacy["public_key"]:
            raise StorageError(f"Las claves del peer '{name}' no corresponden")

        peer = {
            "name": name,
            "private_key": legacy["private_key"],
            "public_key": legacy["public_key"],
            "ip": str(old_ip),
            "subnet_id": subnet_id,
        }
        if "localip" in legacy:
            if not isinstance(legacy["localip"], str) or not legacy["localip"]:
                raise StorageError(f"localip invalida en el peer '{name}'")
            peer["localip"] = _validate_ipv4(legacy["localip"], "localip")
        server_ip = str(next(network.hosts()))
        if str(old_ip) == server_ip:
            pending_reserved.append((peer, str(old_ip)))
        else:
            if str(old_ip) in used_by_subnet[subnet_id]:
                raise StorageError(f"IP duplicada en la base antigua: {old_ip}")
            used_by_subnet[subnet_id].add(str(old_ip))
        migrated_peers.append(peer)

    legacy_peer_map = {peer["public_key"]: {f"{peer['ip']}/32"} for peer in migrated_peers}
    subnet_lookup = {subnet["id"]: subnet for subnet in subnets}
    for peer, old_ip in pending_reserved:
        subnet = subnet_lookup[peer["subnet_id"]]
        network = ip_network(subnet["cidr"])
        replacement = next(
            (str(candidate) for candidate in network.hosts() if str(candidate) != subnet["server_ip"] and str(candidate) not in used_by_subnet[peer["subnet_id"]]),
            None,
        )
        if replacement is None:
            raise StorageError(f"No hay IP libre para migrar '{peer['name']}'")
        peer["ip"] = replacement
        used_by_subnet[peer["subnet_id"]].add(replacement)
        ip_changes.append({"name": peer["name"], "old_ip": old_ip, "new_ip": replacement})

    new_data = {"version": 2, "subnets": subnets, "keys": migrated_peers}
    validate_database(new_data)

    old_wg0 = system.read_config("wg0")
    legacy_peer_endpoints = _parse_config_peer_endpoints(old_wg0 or "")
    old_service_state = system.service_state("wg0")
    old_interface_active = system.interface_is_active("wg0")
    if old_wg0 is None and old_interface_active:
        raise WireGuardError("wg0 esta activa pero no tiene un archivo de configuracion")
    if old_interface_active and not re.search(r"^SaveConfig\s*=\s*true\s*$", old_wg0 or "", re.IGNORECASE | re.MULTILINE):
        raise StorageError("wg0 esta activa pero no usa SaveConfig = true; no se detendra automaticamente")
    if old_interface_active:
        _assert_peer_map_matches(system.peer_allowed_ips("wg0"), legacy_peer_map, "wg0 activa")
    elif old_wg0 is not None:
        _assert_peer_map_matches(
            _parse_config_peer_allowed_ips(old_wg0),
            legacy_peer_map,
            "wg0.conf",
        )
    elif legacy_peer_map:
        raise StorageError("La base contiene peers pero no existe wg0 ni wg0.conf")

    extra_directives = []
    unsupported_peer_directives = []
    current_section = ""
    for raw_line in (old_wg0 or "").splitlines():
        line = raw_line.strip()
        if line.startswith("["):
            current_section = line.casefold()
            continue
        if "=" in line:
            directive = line.split("=", 1)[0].strip()
            normalized_directive = directive.casefold()
            if current_section == "[interface]" and normalized_directive not in {
                "address",
                "privatekey",
                "listenport",
                "saveconfig",
            }:
                extra_directives.append(directive)
            if current_section == "[peer]" and normalized_directive not in {
                "publickey",
                "allowedips",
                "endpoint",
            }:
                unsupported_peer_directives.append(directive)
    if unsupported_peer_directives:
        raise StorageError("wg0.conf contiene directivas de peer no migrables: " + ", ".join(sorted(set(unsupported_peer_directives))))

    print("Esta operacion detendra wg0 y recreara wg0/wg1 con claves nuevas.")
    print("Todos los clientes tendran que importar de nuevo su perfil.")
    if ip_changes:
        print("Las siguientes IPs reservadas cambiaran:")
        for change in ip_changes:
            print(f"  {change['name']}: {change['old_ip']} -> {change['new_ip']}")
    if extra_directives:
        print("AVISO: wg0 contiene directivas de interfaz que no se migraran: " + ", ".join(sorted(set(extra_directives))))
    if not assume_yes:
        confirmation = input("Escriba MIGRAR para continuar: ").strip()
        if confirmation != "MIGRAR":
            raise RuntimeError("Migracion cancelada")

    backup_dir = _create_backup_directory(config.wg_config_dir)
    storage.backup_to(backup_dir / "database")
    system.backup_configs(["wg0"], backup_dir / "configs-initial")
    created_interfaces = []
    rollback_config = old_wg0
    old_config_removed = False
    try:
        if old_wg0 is not None:
            system.stop_interface("wg0")
            if system.interface_is_active("wg0"):
                raise WireGuardError("No se pudo detener wg0; no se eliminara su archivo")
            rollback_config = system.read_config("wg0")
            if rollback_config is None:
                raise WireGuardError("wg0.conf desaparecio al detener la interfaz")
            _assert_peer_map_matches(
                _parse_config_peer_allowed_ips(rollback_config),
                legacy_peer_map,
                "wg0.conf despues de detener la interfaz",
            )
            system.backup_configs(["wg0"], backup_dir / "configs-stopped")
        old_config_removed = True
        system.remove_config("wg0")
        for subnet, (private_key, _) in zip(subnets, server_keys):
            system.create_interface(subnet["interface"], subnet["server_ip"], subnet["cidr"], subnet["listen_port"], private_key)
            created_interfaces.append(subnet["interface"])
        for peer in migrated_peers:
            subnet = subnet_lookup[peer["subnet_id"]]
            system.set_peer(subnet["interface"], peer["public_key"], peer["ip"], save=False, endpoint=legacy_peer_endpoints.get(peer["public_key"]))
        for subnet in subnets:
            system.save_interface(subnet["interface"])
        storage.save(new_data)
    except BaseException as exc:
        rollback_errors = []
        for interface in reversed(created_interfaces):
            try:
                system.delete_interface(interface)
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
        if rollback_config is not None and old_config_removed:
            try:
                system.restore_interface_config("wg0", rollback_config)
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
        if old_wg0 is not None:
            try:
                system.restore_service_state("wg0", *old_service_state)
            except BaseException as rollback_exc:
                rollback_errors.append(rollback_exc)
        _raise_if_rollback_failed(exc, rollback_errors)
        raise

    return {
        "status": "migrated",
        "backup_directory": str(backup_dir),
        "profiles_to_reexport": [peer["name"] for peer in migrated_peers],
        "ip_changes": ip_changes,
        "dropped_interface_directives": sorted(set(extra_directives)),
    }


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
    try:
        config = load_config()
    except ValueError as exc:
        print(f"Error de configuracion: {exc}", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Gestor de subredes WireGuard")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--server",
        nargs="?",
        const=config.web_port,
        type=int,
        metavar="PUERTO",
        help="inicia el panel web y la API",
    )
    mode.add_argument("--migrate", action="store_true", help="migra la base antigua")
    parser.add_argument("--yes", action="store_true", help="confirma la migracion")
    args = parser.parse_args(argv)

    try:
        if args.migrate:
            result = migrate_legacy_database(config, assume_yes=args.yes)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.server is not None:
            run_server(config, args.server)
            return 0
        interactive_menu(config)
        return 0
    except LegacyDatabaseError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    except (StorageError, WireGuardError, ValueError, RuntimeError, FileExistsError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
