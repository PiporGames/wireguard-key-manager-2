# Instalación y configuración

[Volver al índice](../README.md)

## Requisitos

Se necesita Linux con systemd, Python 3.10 o posterior, `qrcode`, WireGuard Tools (`wg` y `wg-quick`) y `ping` de iputils. El gestor se ejecuta como `root` porque crea interfaces y modifica los archivos de `/etc/wireguard`.

En Debian o Ubuntu, las dependencias se pueden instalar con estos comandos:

```bash
sudo apt update
sudo apt install python3 python3-qrcode wireguard-tools iputils-ping
```

## Preparar el gestor

Si se va a instalar el servicio, se parte de una copia del proyecto en un directorio de `root`, por ejemplo, `/opt/wireguard-keymanager`. El instalador comprueba que ni el código ni los directorios que llevan hasta él se puedan modificar por otros usuarios.

1. Se copia [la plantilla](../.env.example) desde el directorio del proyecto y se restringe el acceso a `.env`. Si el archivo ya existe, se conserva y se edita sin volver a copiar la plantilla.

   ```bash
   install -m 600 .env.example .env
   ```

   En la copia para systemd, se usa `sudo install -m 600 .env.example .env` para crear el archivo y `sudoedit .env` para editarlo.

2. En `.env` se define `WG_DEFAULT_ENDPOINT_HOST` con el dominio o la dirección IPv4 que usarán los clientes, sin esquema ni puerto. Se cambia `WEB_ADMIN_PASSWORD` para acceder al panel y se sustituye `WEB_API_SECRET` por un token aleatorio. Como alternativa, se deja `WEB_API_SECRET` vacío si no se necesita el acceso por Bearer.

   Se puede generar el token con Python:

   ```bash
   python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
   ```

3. En una instalación nueva, se inicializa la base de datos una sola vez. El comando no sobrescribe una base existente; si falta una base que ya se usaba, se comprueba su ruta o montaje antes de inicializar otra.

   ```bash
   sudo python3 -Es -c 'from config import load_config; from storage import JsonStorage; JsonStorage(load_config().db_path).initialize()'
   ```

4. Se inicia el gestor con uno de estos modos, sin ejecutar ambos a la vez.

   | Modo | Comando |
   |---|---|
   | Arranque manual | `sudo python3 -Es keyManager.py` |
   | Servicio systemd | `sudo bash install-service.sh` |

Con los valores predeterminados, el panel queda disponible en [http://localhost:9999](http://localhost:9999) en el servidor. El servidor integrado solo ofrece HTTP, por lo que, si se publica el panel, se usa un proxy HTTPS y se configura `WEB_COOKIE_SECURE=true` cuando el acceso es exclusivamente por HTTPS.

## Ajustes globales

Se da prioridad a las variables del entorno del proceso sobre las de `.env`. Los cambios requieren reiniciar el gestor, por ejemplo, con `sudo systemctl restart wireguard-keymanager` si se instaló el servicio.

| Variable | Valor predeterminado | Función |
|---|---|---|
| `KEYS_DB_FILE` | `keys_database.json` | Ruta de la base JSON. Las rutas relativas parten del directorio del proyecto. |
| `WG_INTERFACE_PREFIX` | `wg` | Prefijo de las interfaces que se creen. |
| `WG_BASE_PORT` | `51820` | Puerto inicial. Se le suma el índice de la interfaz. |
| `WG_PERSISTENT_KEEPALIVE` | `5` | Intervalo de keepalive de WireGuard, en segundos (1 a 65535). |
| `WG_HEALTH_TIMEOUT` | `11` | Tiempo sin recibir datos antes de que `/health` marque el peer como inactivo, en segundos (1 a 65535). |
| `WG_DEFAULT_ENDPOINT_HOST` | `vpn.example.com` | Dominio o dirección IPv4 que se propone para las subredes nuevas. |
| `WG_DEFAULT_DNS` | vacío | Dirección IPv4 de DNS que se propone. Si se deja vacío, se usa la IP del servidor de la subred. |
| `COMMAND_TIMEOUT` | `15` | Tiempo límite de los comandos del sistema, en segundos. |
| `PING_TIMEOUT` | `0.5` | Tiempo de espera de cada ping, en segundos. |
| `MAX_NAME_LENGTH` | `64` | Longitud máxima de los nombres. |
| `WEB_HOST` | `localhost` | Dirección de escucha del panel y la API. |
| `WEB_PORT` | `9999` | Puerto del panel y la API. |
| `WEB_ADMIN_PASSWORD` | vacío | Contraseña del panel. Se recomiendan al menos 12 caracteres. |
| `WEB_API_SECRET` | vacío | Token Bearer opcional. Se recomiendan al menos 24 caracteres. |
| `WEB_APP_NAME` | `Panel de WireGuard` | Nombre que se muestra en el panel. |
| `WEB_COOKIE_SECURE` | `false` | Restringe el envío de la cookie de sesión a HTTPS cuando se activa. |

Se protegen `.env`, la base JSON y los perfiles exportados porque contienen credenciales. Estos archivos no se suben al repositorio, incluso si se usa una ruta personalizada que Git no ignore.

## Desinstalar el servicio

Se ejecuta el instalador con `uninstall` desde el directorio del proyecto:

```bash
sudo bash install-service.sh uninstall
```

Se retira solo el servicio del gestor, por lo que se conservan la base JSON, las interfaces WireGuard y sus archivos de configuración.

Para crear la primera subred, se puede seguir la [guía de uso del panel](uso.md).
