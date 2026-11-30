# WireGuard Key Manager

WireGuard Key Manager es una herramienta casera para administrar varias
subredes WireGuard, sus interfaces y los perfiles de sus clientes.

Cada subred se ejecuta en una interfaz independiente (`wg0`, `wg1`, `wg2`,
etc.). El programa permite crear y eliminar estas redes, registrar peers,
moverlos entre redes, exportar sus perfiles y comprobar su conectividad desde
una CLI o un panel web.

El proyecto utiliza solo Python estandar, un archivo JSON, WireGuard Tools y
systemd. No necesita framework web ni una base de datos externa.

## Como funciona

Al crear una subred, el programa:

1. Valida que el CIDR IPv4 no se solape con otra red administrada.
2. Reserva la primera IP util para el servidor.
3. Elige la primera interfaz `wgX` libre y calcula su puerto desde
   `WG_BASE_PORT`; el administrador debe comprobar que ningun otro proceso use
   ese puerto.
4. Genera un par de claves nuevo para el servidor de esa interfaz.
5. Crea `/etc/wireguard/wgX.conf` con permisos privados.
6. Habilita e inicia `wg-quick@wgX`.
7. Guarda la informacion publica de la subred en `keys_database.json`.

La clave privada del servidor solo se guarda en su `wgX.conf`. Las claves de
los clientes se guardan en el JSON porque son necesarias para exportar sus
perfiles.

El programa no configura routing, forwarding, NAT ni firewall. Estas reglas
dependen del servidor y deben prepararse externamente.

## Requisitos

- Linux con systemd.
- Python 3.10 o posterior.
- WireGuard Tools: `wg` y `wg-quick`.
- `ping` compatible con iputils.
- Permisos de root para crear interfaces y modificar `/etc/wireguard`.
- Un puerto UDP externo por cada subred.

En Debian o Ubuntu, las dependencias principales se instalan normalmente con:

```bash
sudo apt update
sudo apt install python3 wireguard-tools iputils-ping
```

## Preparacion

Copie la plantilla de configuracion:

```bash
cp .env.example .env
chmod 600 .env
```

Edite como minimo:

```dotenv
WG_DEFAULT_ENDPOINT_HOST=vpn.example.com
WEB_ADMIN_PASSWORD=una-contrasena-de-12-o-mas
WEB_API_SECRET=un-secreto-aleatorio-de-24-o-mas
```

Un secreto API se puede generar con:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

El archivo `.env`, el JSON y cualquier `.conf` exportado contienen o protegen
credenciales y no deben subirse al repositorio.

## Configuracion global

| Variable | Valor por defecto | Funcion |
|---|---|---|
| `KEYS_DB_FILE` | `keys_database.json` | Ruta del JSON. Las rutas relativas parten del proyecto. |
| `WG_CONFIG_DIR` | `/etc/wireguard` | Directorio de los `wgX.conf`. |
| `WG_INTERFACE_PREFIX` | `wg` | Prefijo utilizado al asignar interfaces. |
| `WG_BASE_PORT` | `51820` | Puerto de `wg0`; cada indice suma uno. |
| `WG_DEFAULT_ENDPOINT_HOST` | `vpn.example.com` | Host propuesto al crear una subred. |
| `WG_DEFAULT_DNS` | vacio | DNS propuesto; vacio usa la IP del servidor de la subred. |
| `COMMAND_TIMEOUT` | `15` | Limite en segundos para comandos del sistema. |
| `PING_TIMEOUT` | `0.5` | Espera maxima de cada ping. |
| `MAX_NAME_LENGTH` | `64` | Longitud maxima de nombres. |
| `WEB_HOST` | `localhost` | Direccion del panel HTTP. |
| `WEB_PORT` | `9999` | Puerto del panel HTTP. |
| `WEB_ADMIN_PASSWORD` | vacio | Contrasena del panel; se recomiendan al menos 12 caracteres. |
| `WEB_API_SECRET` | vacio | Token Bearer opcional; se recomiendan al menos 24 caracteres. |
| `WEB_APP_NAME` | `Panel de WireGuard` | Nombre mostrado. |
| `WEB_COOKIE_SECURE` | `false` | Debe ser `true` cuando solo se accede por HTTPS. |

Los valores del entorno del proceso tienen prioridad sobre `.env`. Los cambios
requieren reiniciar el programa o servicio.

`WIREGUARD_ENDPOINT` y `DNS_SERVER` se conservan como fallback para una
configuracion antigua. Si faltan los nuevos valores `WG_*`, tambien pueden
proponer los defaults de nuevas subredes. Para una instalacion nueva deben
utilizarse exclusivamente las variables de la tabla.

## Subredes

Una subred contiene:

- Nombre e identificador estable.
- CIDR IPv4.
- IP del servidor, calculada como primera IP util.
- Interfaz y puerto generados automaticamente.
- Host publico y DNS.
- Clave publica del servidor.
- Subredes gestionadas accesibles.
- CIDRs externos adicionales.

Ejemplo:

```text
Nombre: Casa
CIDR: 10.20.0.0/24
Servidor: 10.20.0.1
Interfaz: wg0
Puerto: 51820
Endpoint: vpn.example.com:51820
```

No se admiten redes solapadas, `/31` ni `/32`. El CIDR debe indicar la
direccion real de red; por ejemplo, `10.20.0.0/24`, no `10.20.0.40/24`.

El CIDR, la interfaz y el puerto no se pueden editar. Una red vacia se puede
eliminar y volver a crear. Nombre, endpoint, DNS y accesos si son editables.

No se puede eliminar una subred si contiene peers o si otra subred la incluye
en sus accesos.

### AllowedIPs

El perfil de un peer combina:

- Su propia subred, siempre incluida.
- Otras subredes gestionadas seleccionadas.
- CIDRs adicionales escritos manualmente.

Seleccionar una red en `AllowedIPs` solo modifica las rutas del cliente. El
servidor debe disponer de las reglas externas necesarias para permitir o
bloquear realmente ese trafico.

## Peers

Cada peer pertenece a una subred y recibe la primera IP disponible despues de
la IP del servidor.

Un peer puede:

- Cambiar de IP dentro de su subred.
- Moverse a otra subred conservando sus claves.
- Exportarse como texto, archivo o Base64 especial.
- Eliminarse de WireGuard y del JSON.
- Comprobarse mediante ping.

Moverlo a otra subred cambia la clave publica del servidor, endpoint y
AllowedIPs. El cliente debe importar nuevamente su perfil.

## CLI

Ejecute sin argumentos:

```bash
sudo python3 keyManager.py
```

El menu permite listar, crear, editar y eliminar subredes; gestionar peers;
exportar perfiles y ejecutar pings.

No utilice la CLI mientras el panel web esta realizando cambios. El proyecto
esta pensado para una sola instancia administradora y no incorpora locking
multiproceso.

## Panel web

Arranque manual:

```bash
sudo python3 keyManager.py --server
sudo python3 keyManager.py --server 8080
```

Abra `http://localhost:9999`. El panel permite:

- Crear, editar, seleccionar y eliminar subredes.
- Configurar sus AllowedIPs.
- Filtrar y gestionar peers.
- Exportar perfiles sin abandonar el panel.
- Copiar una clave privada concreta bajo demanda.
- Ejecutar ping sobre los peers de una subred.

El servidor integrado utiliza HTTP. Para acceso remoto debe colocarse detras
de un proxy HTTPS o limitarse a una red de confianza. Si el proxy usa siempre
HTTPS, configure `WEB_COOKIE_SECURE=true`.

## Servicio systemd

Instalacion:

```bash
sudo bash install-service.sh
```

Estado y logs:

```bash
sudo systemctl status wireguard-keymanager
sudo journalctl -u wireguard-keymanager -f
```

Desinstalacion:

```bash
sudo bash install-service.sh uninstall
```

La desinstalacion solo elimina el servicio del panel. No borra subredes,
interfaces ni archivos `wgX.conf`.

## API HTTP

La API utiliza las rutas bajo `/api/`. Las rutas de versiones anteriores ya no
existen.

Los clientes automaticos deben enviar:

```http
Authorization: Bearer <WEB_API_SECRET>
```

Ejemplo:

```bash
curl -sS \
  -H "Authorization: Bearer $WEB_API_SECRET" \
  http://localhost:9999/api/subnets
```

El panel utiliza una cookie de sesion y `X-CSRF-Token`. Un cliente API con
Bearer no necesita CSRF.

`POST /api/login` acepta `{"password":"..."}` y devuelve una cookie junto al
token CSRF. Esta ruta solo es necesaria para clientes que quieran reproducir
el inicio de sesion del panel; para automatizaciones se recomienda Bearer.

### Subredes

`GET /api/subnets` lista las subredes y su estado.

`POST /api/subnets/create`:

```json
{
  "name": "Casa",
  "cidr": "10.20.0.0/24",
  "endpoint_host": "vpn.example.com",
  "dns": "10.20.0.1",
  "allowed_subnet_ids": ["iot"],
  "extra_allowed_ips": ["192.168.1.0/24"]
}
```

`POST /api/subnets/update` permite cambiar los campos editables:

```json
{
  "subnet_id": "casa",
  "name": "Casa principal",
  "endpoint_host": "nuevo.example.com",
  "dns": "10.20.0.1",
  "allowed_subnet_ids": ["casa", "iot"],
  "extra_allowed_ips": []
}
```

`POST /api/subnets/delete`:

```json
{"subnet_id": "casa"}
```

`POST /api/subnets/start` y `POST /api/subnets/stop` reciben el mismo cuerpo y
encienden o apagan la interfaz y su unidad systemd.

### Peers

`GET /api/peers` lista todos los peers sin sus claves privadas.

`GET /api/peers?subnet_id=casa` filtra por subred.

`POST /api/peers/create`:

```json
{"name": "portatil", "subnet_id": "casa", "ip": "10.20.0.25", "localip": "192.168.1.25"}
```

`ip` es opcional al crear. Si se omite, se asigna la primera direccion libre.
`localip` tambien es opcional y representa la IP del dispositivo en su red local.

`POST /api/peers/move`:

```json
{"name": "portatil", "subnet_id": "iot", "ip": "10.30.0.20"}
```

`ip` tambien es opcional al mover. Si se omite al cambiar de red, se asigna la
primera libre.

`POST /api/peers/delete`:

```json
{"name": "portatil"}
```

`GET /api/peers/private?name=portatil` devuelve una clave privada concreta.

### Exportacion y ping

| Metodo y ruta | Resultado |
|---|---|
| `GET /api/export/text?name=<peer>` | Perfil en texto. |
| `GET /api/export/file?name=<peer>` | Descarga `.conf`. |
| `GET /api/export/modbase64?name=<peer>` | Payload `nombre@base64`. |
| `GET /api/ping?subnet_id=<id>` | Latencias de los peers de una subred. |
| `GET /health` | Estado del JSON y de cada interfaz administrada. |

Para usar el payload especial con el cliente WireGuard modificado:

```text
wireguard://install/<nombre>@<base64>
```

El perfil codificado contiene `NetworkPrivacy = Private`, que es el nombre que
reconoce el parser de la version modificada de WireGuard para Windows.

Los errores API usan JSON `{"error": "mensaje"}` y codigos 400, 401, 403,
404, 409, 500 o 503 segun el caso.

## Migracion desde dos redes fijas

La base antigua no se modifica durante un arranque normal. Si el servicio ya
esta instalado, detengalo y compruebe que realmente quedo inactivo:

```bash
sudo systemctl stop wireguard-keymanager
sudo systemctl is-active wireguard-keymanager
```

El segundo comando debe mostrar `inactive`. Si la unidad no esta instalada,
omita ambos comandos. Despues ejecute la migracion y solo reinicie el servicio
si termina correctamente:

```bash
sudo python3 keyManager.py --migrate
sudo systemctl start wireguard-keymanager
```

La migracion:

1. Valida el JSON, las claves, las IPs/AllowedIPs y los peers conocidos de
   `wg0`.
2. Se detiene si existe un `wg1.conf`, una `wg1` activa ajena o peers no
   inventariados.
3. Exige `SaveConfig = true` cuando `wg0` esta activa, para poder restaurar su
   estado exacto si falla la migracion.
4. Conserva los `Endpoint` de los peers y se detiene ante directivas de peer
   que no puede conservar, como `PresharedKey`; también muestra las directivas
   adicionales de `[Interface]`.
5. Muestra cualquier IP que deba cambiar.
6. Exige escribir `MIGRAR`.
7. Guarda backups separados del JSON y `wg0.conf` bajo `WG_CONFIG_DIR`.
8. Recrea `wg0` para `10.1.1.0/24` y `wg1` para `10.1.2.0/24`.
9. Conserva nombres y pares de claves de los clientes.
10. Genera claves de servidor nuevas y registra cada peer.

La antigua red de usuarios permitia asignar `10.1.2.1`. Esa direccion queda
ahora reservada al servidor de `wg1`; si estaba ocupada, el asistente muestra y
asigna otra IP libre antes de pedir confirmacion.

Todos los perfiles deben exportarse e importarse de nuevo. Tambien deben
abrirse o redirigirse los puertos UDP de ambas interfaces.

`--migrate --yes` omite la confirmacion interactiva y solo debe utilizarse
despues de revisar manualmente la base y la configuracion.

## Base de datos y backups

El formato actual es:

```json
{
  "version": 2,
  "subnets": [],
  "keys": []
}
```

El esquema completo y el flujo de cada operacion se explican en
[`CODE_GUIDE.md`](CODE_GUIDE.md).

Para un backup normal, use un directorio privado fuera del repositorio. Estos
comandos suponen las rutas por defecto; adaptense si se cambiaron
`KEYS_DB_FILE` o `WG_CONFIG_DIR`:

```bash
sudo install -d -m 700 /var/backups/wireguard-keymanager
sudo cp keys_database.json /var/backups/wireguard-keymanager/
sudo cp -a /etc/wireguard /var/backups/wireguard-keymanager/wireguard
```

No edite el JSON mientras el servicio o la CLI esten activos.

## Diagnostico

Listar interfaces y peers:

```bash
sudo wg show
```

Comprobar una interfaz:

```bash
sudo systemctl status wg-quick@wg0
sudo journalctl -u wg-quick@wg0 -n 50 --no-pager
```

Si una operacion falla:

- Compruebe que el servicio se ejecuta como root.
- Revise `WG_CONFIG_DIR` y los permisos.
- Compruebe que el puerto UDP no esta ocupado.
- Revise `journalctl` y `wg show`.
- Verifique que el router y firewall permiten el puerto de esa subred.
- Compruebe que forwarding y rutas externas estan configurados.

`/health` devuelve `degraded` cuando alguna interfaz registrada no esta activa.

## Limitaciones intencionadas

- Una sola instancia debe modificar el JSON a la vez.
- El servidor web admite varias conexiones, pero serializa las operaciones del
  gestor y esta pensado para pocos usuarios.
- No se administran firewall, NAT ni forwarding.
- Solo se soporta IPv4.
- No se importan automaticamente interfaces WireGuard externas.
- No se puede cambiar el CIDR de una subred existente.

Estas limitaciones mantienen el proyecto sencillo y facil de modificar.
