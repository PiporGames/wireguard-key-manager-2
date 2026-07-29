#!/bin/bash

set -euo pipefail

SERVICE_NAME="wireguard-keymanager"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/keyManager.py"
ACTION="${1:-install}"

if [ "${EUID}" -ne 0 ]; then
    echo "Error: este script debe ejecutarse como root (sudo)." >&2
    exit 1
fi

if [ "${ACTION}" = "uninstall" ]; then
    systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "${SERVICE_FILE}"
    systemctl daemon-reload
    echo "Servicio ${SERVICE_NAME} desinstalado."
    echo "Las subredes y los archivos wgX.conf no se han eliminado."
    exit 0
fi

if [ "${ACTION}" != "install" ]; then
    echo "Uso: sudo bash install-service.sh [install|uninstall]" >&2
    exit 1
fi

for command_name in python3 wg wg-quick ping systemctl; do
    if ! command -v "${command_name}" >/dev/null 2>&1; then
        echo "Error: no se encuentra el comando ${command_name}." >&2
        exit 1
    fi
done

if [ ! -f "${SCRIPT_PATH}" ]; then
    echo "Error: no se encuentra ${SCRIPT_PATH}." >&2
    exit 1
fi

if [ ! -f "${SCRIPT_DIR}/.env" ]; then
    echo "Error: falta ${SCRIPT_DIR}/.env. Copie y edite .env.example." >&2
    exit 1
fi

chmod 600 "${SCRIPT_DIR}/.env"

if [ ! -d "${SCRIPT_DIR}/web" ]; then
    echo "Error: falta el directorio web del panel." >&2
    exit 1
fi

PYTHON_BIN="$(command -v python3)"
if [[ "${SCRIPT_DIR}" == *$'\n'* || "${SCRIPT_DIR}" == *'"'* ]]; then
    echo "Error: la ruta del proyecto contiene caracteres no soportados." >&2
    exit 1
fi

set +e
PYTHONPATH="${SCRIPT_DIR}" "${PYTHON_BIN}" - <<'PY'
import sys

from config import load_config
from storage import JsonStorage, LegacyDatabaseError

try:
    config = load_config()
    JsonStorage(config.db_path).load()
    if config.web_admin_password == "cambia-esta-contrasena":
        raise ValueError("WEB_ADMIN_PASSWORD no puede ser el placeholder")
    if config.web_api_secret == "cambia-este-secreto-api":
        raise ValueError("WEB_API_SECRET no puede ser el placeholder")
    if config.web_admin_password and len(config.web_admin_password) < 12:
        print("Aviso: se recomienda una WEB_ADMIN_PASSWORD de al menos 12 caracteres", file=sys.stderr)
    if config.web_api_secret and len(config.web_api_secret) < 24:
        print("Aviso: se recomienda un WEB_API_SECRET de al menos 24 caracteres", file=sys.stderr)
except LegacyDatabaseError as exc:
    print(exc, file=sys.stderr)
    raise SystemExit(3)
except Exception as exc:
    print(exc, file=sys.stderr)
    raise SystemExit(1)
PY
PREFLIGHT_STATUS=$?
set -e

if [ "${PREFLIGHT_STATUS}" -eq 3 ]; then
    echo "Error: detenga el servicio y migre la base antes de instalar:" >&2
    echo "  sudo systemctl stop ${SERVICE_NAME}" >&2
    echo "  sudo systemctl is-active ${SERVICE_NAME}  # debe mostrar inactive" >&2
    echo "  sudo python3 \"${SCRIPT_PATH}\" --migrate" >&2
    exit 1
fi

if [ "${PREFLIGHT_STATUS}" -ne 0 ]; then
    echo "Error: revise .env y la base de datos antes de instalar." >&2
    exit 1
fi

chmod +x "${SCRIPT_PATH}"

cat >"${SERVICE_FILE}" <<EOF
[Unit]
Description=WireGuard Key Manager HTTP Service
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${PYTHON_BIN} ${SCRIPT_PATH} --server
Restart=on-failure
RestartSec=5
UMask=0077
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
if ! systemctl restart "${SERVICE_NAME}"; then
    echo "Error: no se pudo reiniciar el servicio. Ultimas lineas del log:" >&2
    journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2
    exit 1
fi

if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
    echo "Error: el servicio no ha arrancado. Ultimas lineas del log:" >&2
    journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2
    exit 1
fi

systemctl status "${SERVICE_NAME}" --no-pager
echo "Instalacion completada."
echo "Logs: journalctl -u ${SERVICE_NAME} -f"
