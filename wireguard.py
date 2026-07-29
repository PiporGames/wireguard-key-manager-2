#!/usr/bin/env python3
"""Integracion con WireGuard, systemd y ping."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from ipaddress import ip_network
from pathlib import Path
from typing import Iterable, Optional

from config import AppConfig


# Errores y adaptador de comandos del sistema

class WireGuardError(RuntimeError):
    """Error producido por una herramienta del sistema."""


class WireGuardSystem:
    """Encapsula los efectos sobre interfaces y configuraciones WireGuard."""

    def __init__(self, config: AppConfig):
        """Inicializa el acceso al sistema con la configuracion indicada."""
        self.config = config

    # Ejecucion de procesos y gestion de claves

    def _run(self, args: list[str], *, input_text: Optional[str] = None, check: bool = True, timeout: Optional[float] = None) -> subprocess.CompletedProcess[str]:
        """Ejecuta un comando del sistema y controla sus errores."""
        try:
            result = subprocess.run(
                args,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout or self.config.command_timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise WireGuardError(f"No se encontro el comando '{args[0]}'") from exc
        except subprocess.TimeoutExpired as exc:
            raise WireGuardError(f"El comando '{args[0]}' excedio el tiempo limite") from exc
        except OSError as exc:
            raise WireGuardError(f"No se pudo ejecutar '{args[0]}': {exc}") from exc

        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            message = f"Fallo al ejecutar {' '.join(args[:2])}"
            if detail:
                message = f"{message}: {detail}"
            raise WireGuardError(message)
        return result

    def generate_keypair(self) -> tuple[str, str]:
        """Genera un par de claves WireGuard."""
        private_key = self._run(["wg", "genkey"]).stdout.strip()
        public_key = self._run(["wg", "pubkey"], input_text=private_key).stdout.strip()
        if not private_key or not public_key:
            raise WireGuardError("WireGuard genero un par de claves vacio")
        return private_key, public_key

    def derive_public_key(self, private_key: str) -> str:
        """Deriva la clave publica de una clave privada."""
        return self._run(["wg", "pubkey"], input_text=private_key).stdout.strip()

    # Archivos de configuracion WireGuard

    def config_path(self, interface: str) -> Path:
        """Obtiene la ruta segura de configuracion de una interfaz."""
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,13}[0-9]", interface):
            raise WireGuardError(f"Nombre de interfaz no valido: {interface}")
        base = self.config.wg_config_dir.resolve()
        path = (base / f"{interface}.conf").resolve()
        try:
            path.relative_to(base)
        except ValueError as exc:
            raise WireGuardError("La configuracion queda fuera de WG_CONFIG_DIR") from exc
        return path

    def config_exists(self, interface: str) -> bool:
        """Comprueba si existe la configuracion de una interfaz."""
        return self.config_path(interface).exists()

    def read_config(self, interface: str) -> Optional[str]:
        """Lee la configuracion de una interfaz si existe."""
        path = self.config_path(interface)
        if not path.exists():
            return None
        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise WireGuardError(f"No se pudo leer {path}: {exc}") from exc

    def write_interface_config(self, interface: str, server_ip: str, cidr: str, listen_port: int, private_key: str) -> None:
        """Crea el archivo de configuracion de una interfaz."""
        path = self.config_path(interface)
        if path.exists():
            raise FileExistsError(f"Ya existe la configuracion {path}")
        network = ip_network(cidr)
        content = f"[Interface]\nAddress = {server_ip}/{network.prefixlen}\nPrivateKey = {private_key}\nListenPort = {listen_port}\nSaveConfig = true\n"
        self._write_config(path, content)

    def restore_interface_config(self, interface: str, content: str) -> None:
        """Restaura el contenido de configuracion de una interfaz."""
        self._write_config(self.config_path(interface), content, replace=True)

    def _write_config(self, path: Path, content: str, replace: bool = False) -> None:
        """Escribe una configuracion de forma atomica."""
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and not replace:
            raise FileExistsError(f"Ya existe la configuracion {path}")
        temp_name: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path.parent,
                prefix=f".{path.name}.",
                suffix=".tmp",
                delete=False,
            ) as temp_file:
                temp_name = temp_file.name
                temp_file.write(content)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            Path(temp_name).chmod(0o600)
            os.replace(temp_name, path)
        except OSError as exc:
            raise WireGuardError(f"No se pudo escribir {path}: {exc}") from exc
        finally:
            if temp_name and os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    # Estado y ciclo de vida de servicios e interfaces

    def service_state(self, interface: str) -> tuple[bool, bool]:
        """Consulta si el servicio de una interfaz esta activo y habilitado."""
        unit = f"wg-quick@{interface}"
        active_result = self._run(["systemctl", "is-active", unit], check=False)
        enabled_result = self._run(["systemctl", "is-enabled", unit], check=False)
        active_status = active_result.stdout.strip().casefold()
        enabled_status = enabled_result.stdout.strip().casefold()
        if active_result.returncode == 0 and active_status == "active":
            active = True
        elif active_status in {"inactive", "failed"}:
            active = False
        else:
            raise WireGuardError(f"Estado systemd desconocido para {unit}: {(active_result.stderr or active_result.stdout).strip()}")
        if enabled_result.returncode == 0 and enabled_status == "enabled":
            enabled = True
        elif enabled_status == "disabled":
            enabled = False
        else:
            raise WireGuardError(f"Habilitacion systemd desconocida para {unit}: {(enabled_result.stderr or enabled_result.stdout).strip()}")
        return active, enabled

    def restore_service_state(self, interface: str, active: bool, enabled: bool) -> None:
        """Restaura el estado anterior del servicio de una interfaz."""
        unit = f"wg-quick@{interface}"
        if active:
            if enabled:
                self._run(["systemctl", "enable", unit])
            self._run(["systemctl", "start", unit])
            if not enabled:
                self._run(["systemctl", "disable", unit])
        else:
            self._run(["systemctl", "stop", unit])
            action = "enable" if enabled else "disable"
            self._run(["systemctl", action, unit])

    def start_interface(self, interface: str) -> None:
        """Habilita e inicia una interfaz con reversion ante errores."""
        previous = self.service_state(interface)
        unit = f"wg-quick@{interface}"
        try:
            self._run(["systemctl", "enable", unit])
            self._run(["systemctl", "start", unit])
        except BaseException as exc:
            try:
                self.restore_service_state(interface, *previous)
            except BaseException as rollback_exc:
                raise WireGuardError(f"{exc}; tambien fallo al restaurar systemd: {rollback_exc}") from exc
            raise

    def stop_interface(self, interface: str) -> None:
        """Detiene y deshabilita una interfaz con reversion ante errores."""
        previous = self.service_state(interface)
        unit = f"wg-quick@{interface}"
        try:
            self._run(["systemctl", "stop", unit])
            self._run(["systemctl", "disable", unit])
        except BaseException as exc:
            try:
                self.restore_service_state(interface, *previous)
            except BaseException as rollback_exc:
                raise WireGuardError(f"{exc}; tambien fallo al restaurar systemd: {rollback_exc}") from exc
            raise

    def remove_config(self, interface: str) -> None:
        """Elimina el archivo de configuracion de una interfaz."""
        path = self.config_path(interface)
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise WireGuardError(f"No se pudo eliminar {path}: {exc}") from exc

    def create_interface(self, interface: str, server_ip: str, cidr: str, listen_port: int, private_key: str) -> None:
        """Crea, habilita e inicia una interfaz WireGuard."""
        self.write_interface_config(interface, server_ip, cidr, listen_port, private_key)
        try:
            self.start_interface(interface)
        except BaseException as exc:
            try:
                self.stop_interface(interface)
                if self.interface_is_active(interface):
                    raise WireGuardError(f"{interface} sigue activa; se conserva su archivo para recuperacion")
                self.remove_config(interface)
            except BaseException as cleanup_exc:
                raise WireGuardError(f"{exc}; tambien fallo la limpieza: {cleanup_exc}") from exc
            raise

    def delete_interface(self, interface: str) -> None:
        """Detiene una interfaz y elimina su configuracion."""
        previous = self.service_state(interface)
        self.stop_interface(interface)
        if self.interface_is_active(interface):
            try:
                self.restore_service_state(interface, *previous)
            except BaseException as restore_exc:
                raise WireGuardError(f"La interfaz {interface} sigue activa y no se pudo restaurar su habilitacion: {restore_exc}") from restore_exc
            raise WireGuardError(f"La interfaz {interface} sigue activa; se restauro su habilitacion")
        try:
            self.remove_config(interface)
        except BaseException as exc:
            try:
                self.restore_service_state(interface, *previous)
            except BaseException as restore_exc:
                raise WireGuardError(f"{exc}; tambien fallo al reactivar {interface}: {restore_exc}") from exc
            raise

    def interface_is_active(self, interface: str) -> bool:
        """Comprueba si una interfaz WireGuard esta activa."""
        result = self._run(["wg", "show", interface], check=False)
        if result.returncode == 0:
            return True
        detail = f"{result.stdout}\n{result.stderr}".casefold()
        if "no such device" in detail or "unable to access interface" in detail:
            return False
        raise WireGuardError(f"No se pudo consultar la interfaz {interface}: {(result.stderr or result.stdout).strip()}")

    # Configuracion de peers en interfaces activas

    def peer_allowed_ips(self, interface: str) -> dict[str, set[str]]:
        """Obtiene las direcciones permitidas de cada peer activo."""
        result = self._run(["wg", "show", interface, "allowed-ips"], check=False)
        if result.returncode != 0:
            detail = f"{result.stdout}\n{result.stderr}".casefold()
            if "no such device" in detail or "unable to access interface" in detail:
                return {}
            raise WireGuardError(f"No se pudieron consultar los peers de {interface}: {(result.stderr or result.stdout).strip()}")
        peers: dict[str, set[str]] = {}
        for line in result.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            allowed = set()
            for token in parts[1:]:
                allowed.update(item for item in token.split(",") if item)
            peers[parts[0]] = allowed
        return peers

    def set_peer(self, interface: str, public_key: str, ip: str, *, save: bool = True, rollback_ip: Optional[str] = None, endpoint: Optional[str] = None) -> None:
        """Configura un peer y revierte el cambio si no puede guardarse."""
        command = ["wg", "set", interface, "peer", public_key, "allowed-ips", f"{ip}/32"]
        if endpoint:
            command.extend(["endpoint", endpoint])
        self._run(command)
        if save:
            try:
                self.save_interface(interface)
            except BaseException as exc:
                rollback_error = self._rollback_set_peer(interface, public_key, rollback_ip)
                if rollback_error:
                    raise WireGuardError(f"{exc}; tambien fallo la reversion: {rollback_error}") from exc
                raise

    def remove_peer(self, interface: str, public_key: str, *, save: bool = True, rollback_ip: Optional[str] = None) -> None:
        """Elimina un peer y revierte el cambio si no puede guardarse."""
        self._run(["wg", "set", interface, "peer", public_key, "remove"])
        if save:
            try:
                self.save_interface(interface)
            except BaseException as exc:
                rollback_error = None
                if rollback_ip:
                    try:
                        self._run(
                            [
                                "wg",
                                "set",
                                interface,
                                "peer",
                                public_key,
                                "allowed-ips",
                                f"{rollback_ip}/32",
                            ]
                        )
                        self.save_interface(interface)
                    except BaseException as rollback_exc:
                        rollback_error = rollback_exc
                if rollback_error:
                    raise WireGuardError(f"{exc}; tambien fallo la reversion: {rollback_error}") from exc
                raise

    def _rollback_set_peer(self, interface: str, public_key: str, rollback_ip: Optional[str]) -> Optional[BaseException]:
        """Revierte la configuracion de un peer tras un fallo."""
        try:
            if rollback_ip:
                self._run(
                    [
                        "wg",
                        "set",
                        interface,
                        "peer",
                        public_key,
                        "allowed-ips",
                        f"{rollback_ip}/32",
                    ]
                )
            else:
                self._run(["wg", "set", interface, "peer", public_key, "remove"])
            self.save_interface(interface)
        except BaseException as exc:
            return exc
        return None

    def save_interface(self, interface: str) -> None:
        """Guarda la configuracion activa de una interfaz."""
        self._run(["wg-quick", "save", interface])

    # Diagnostico y copias de seguridad

    def ping_ip(self, ip: str) -> float:
        """Mide la latencia de una IP o devuelve un valor negativo."""
        try:
            result = self._run(
                ["ping", "-c", "1", "-W", str(self.config.ping_timeout), ip],
                check=False,
                timeout=max(self.config.ping_timeout + 1.0, 1.5),
            )
        except WireGuardError:
            return -1.0
        if result.returncode != 0:
            return -1.0
        match = re.search(r"time[=<]([\d.,]+)", result.stdout)
        if not match:
            return -1.0
        try:
            return float(match.group(1).replace(",", "."))
        except ValueError:
            return -1.0

    def backup_configs(self, interfaces: Iterable[str], directory: Path) -> list[Path]:
        """Copia las configuraciones indicadas a un directorio de respaldo."""
        directory.mkdir(parents=True, exist_ok=True)
        try:
            directory.chmod(0o700)
        except OSError:
            pass
        copied = []
        for interface in interfaces:
            source = self.config_path(interface)
            if not source.exists():
                continue
            destination = directory / source.name
            try:
                shutil.copy2(source, destination)
                destination.chmod(0o600)
            except OSError as exc:
                raise WireGuardError(f"No se pudo respaldar {source}: {exc}") from exc
            copied.append(destination)
        return copied
