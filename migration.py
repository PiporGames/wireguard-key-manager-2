#!/usr/bin/env python3
"""Migracion de la base legacy y de la configuracion WireGuard asociada."""

from __future__ import annotations

import re
from datetime import datetime
from ipaddress import ip_address, ip_interface, ip_network
from pathlib import Path
from typing import Any, Iterable, Optional

from config import AppConfig
from keyManager import _raise_if_rollback_failed, _validate_ipv4, normalize_peer_lookup
from storage import (
    CURRENT_VERSION,
    JsonStorage,
    StorageError,
    is_legacy_database,
    validate_database,
)
from wireguard import WireGuardError, WireGuardSystem


# Lectura y comparacion de configuraciones legacy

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


def _parse_config_peer_sections(content: str) -> list[dict[str, list[str]]]:
    """Agrupa los campos de cada seccion Peer sin depender de su orden."""
    sections: list[dict[str, list[str]]] = []
    current: Optional[dict[str, list[str]]] = None
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if current is not None:
                sections.append(current)
            current = {} if line.casefold() == "[peer]" else None
            continue
        if current is None or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        current.setdefault(key.casefold(), []).append(value)
    if current is not None:
        sections.append(current)
    return sections


def _parse_config_peer_allowed_ips(content: str) -> dict[str, set[str]]:
    """Extrae peers y redes permitidas de una configuracion WireGuard."""
    peers: dict[str, set[str]] = {}
    for section in _parse_config_peer_sections(content):
        public_keys = section.get("publickey")
        if not public_keys:
            continue
        public_key = public_keys[-1]
        allowed_ips = peers.setdefault(public_key, set())
        for value in section.get("allowedips", []):
            allowed_ips.update(item.strip() for item in value.split(",") if item.strip())
    return peers


def _parse_config_peer_endpoints(content: str) -> dict[str, str]:
    """Extrae los endpoints configurados para los peers de un archivo."""
    endpoints: dict[str, str] = {}
    for section in _parse_config_peer_sections(content):
        public_keys = section.get("publickey")
        endpoint_values = section.get("endpoint")
        if not public_keys or not endpoint_values:
            continue
        public_key = public_keys[-1]
        endpoint = endpoint_values[-1]
        if not endpoint or any(character.isspace() for character in endpoint):
            raise StorageError(f"Endpoint invalido para el peer {public_key}")
        endpoints[public_key] = endpoint
    return endpoints


def _assert_peer_map_matches(actual: dict[str, Iterable[str]], expected: dict[str, Iterable[str]], source: str) -> None:
    """Comprueba que dos mapas de peers y redes coincidan."""
    normalized_actual = _normalize_peer_allowed_ips(actual, source)
    normalized_expected = _normalize_peer_allowed_ips(expected, "base legacy")
    if normalized_actual != normalized_expected:
        raise StorageError(f"Los peers o AllowedIPs de {source} no coinciden con la base antigua")


# Preparacion y ejecucion transaccional de la migracion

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
    if raw.get("version") == CURRENT_VERSION:
        validate_database(raw)
        return {
            "status": "already_current",
            "message": f"La base ya usa la version {CURRENT_VERSION}",
        }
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

    new_data = {"version": CURRENT_VERSION, "subnets": subnets, "keys": migrated_peers}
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
        if not line or line.startswith("#"):
            continue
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
