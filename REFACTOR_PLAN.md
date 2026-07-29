# Plan de refactorizacion: subredes WireGuard dinamicas

## Objetivo

El programa dejara de depender de las dos redes fijas "Red privada" y
"Usuarios". Las subredes seran entidades configurables y persistentes, y cada
una dispondra de su propia interfaz WireGuard `wgX`.

El proyecto seguira siendo casero y sencillo: Python estandar, un archivo JSON,
systemd y archivos de configuracion WireGuard. No se incorporaran frameworks,
bases de datos externas, CI ni sistemas complejos de transacciones.

## Modelo funcional

Cada subred tendra:

- Un identificador y un nombre visible.
- Un CIDR IPv4.
- La primera IP util reservada para el servidor.
- Una interfaz automatica `wgX`.
- Un archivo `/etc/wireguard/wgX.conf`.
- Un puerto UDP automatico.
- Un par de claves propio del servidor.
- Endpoint y DNS propios.
- Una lista de subredes gestionadas accesibles.
- Una lista opcional de CIDRs adicionales permitidos.
- Sus propios peers.

El routing, forwarding, NAT y firewall se gestionaran fuera del programa.

## Reglas principales

- Solo se administraran redes IPv4.
- No se aceptaran redes solapadas, `/31` ni `/32`.
- La primera IP util quedara reservada para el servidor.
- Los peers se asignaran desde la segunda IP util.
- El programa nunca sobrescribira un `wgX.conf` que no tenga registrado.
- El puerto se calculara como `WG_BASE_PORT + X`.
- La propia red siempre aparecera en los `AllowedIPs` de sus clientes.
- Los accesos podran incluir otras subredes gestionadas y CIDRs manuales.
- No se podra eliminar una subred con peers o referenciada por otra subred.
- CIDR, interfaz y puerto seran inmutables; el resto de ajustes podra editarse.

## Modelo de datos

El archivo JSON mantendra dos listas:

```json
{
  "version": 2,
  "subnets": [
    {
      "id": "casa",
      "name": "Casa",
      "cidr": "10.20.0.0/24",
      "server_ip": "10.20.0.1",
      "interface": "wg0",
      "listen_port": 51820,
      "endpoint_host": "vpn.example.com",
      "dns": "10.20.0.1",
      "server_public_key": "...",
      "allowed_subnet_ids": ["casa", "iot"],
      "extra_allowed_ips": ["192.168.1.0/24"]
    }
  ],
  "keys": [
    {
      "name": "portatil",
      "private_key": "...",
      "public_key": "...",
      "ip": "10.20.0.2",
      "subnet_id": "casa",
      "localip": "192.168.1.50"
    }
  ]
}
```

La clave privada de cada servidor permanecera exclusivamente en su archivo
`wgX.conf`.

## Organizacion del codigo

```text
keyManager.py          Entrada, gestor y CLI
config.py              Lectura y validacion de .env
storage.py             Persistencia JSON
wireguard.py           Comandos del sistema y archivos wgX.conf
webAdmin.py            HTTP, API, autenticacion y sesiones
web/login.html         Pagina de acceso
web/admin.html         Panel de administracion
web/style.css          Estilos
web/app.js             Comportamiento del panel
README.md              Uso y operacion
CODE_GUIDE.md          Guia breve del source code
```

## Operaciones de subred

Crear una subred validara el CIDR, asignara interfaz y puerto, generara las
claves del servidor, escribira el archivo con permisos `0600`, iniciara
`wg-quick@wgX` y finalmente guardara el JSON. Ante un fallo se intentaran
deshacer los pasos ya completados.

Eliminar una subred requerira que este vacia y no sea referenciada. El programa
detendra y deshabilitara su unidad, eliminara solo el archivo que administra y
actualizara el JSON.

## Operaciones de peers

Los peers se crearan dentro de una subred concreta. Se podran eliminar, cambiar
de IP o mover a otra subred conservando sus claves. Un movimiento entre redes
obligara a reexportar el perfil del cliente.

Los perfiles usaran el prefijo de la subred en `Address`, la clave publica y el
endpoint de su `wgX`, y combinaran los AllowedIPs gestionados y manuales.

## CLI

El menu ofrecera:

1. Listar subredes.
2. Crear subred.
3. Editar subred.
4. Eliminar subred.
5. Listar peers.
6. Crear peer.
7. Exportar peer.
8. Mover peer.
9. Eliminar peer.
10. Ping a subred.
11. Salir.

## API

La API anterior se sustituira por rutas nuevas bajo `/api/`:

- `GET /api/subnets`
- `POST /api/subnets/create`
- `POST /api/subnets/update`
- `POST /api/subnets/delete`
- `GET /api/peers?subnet_id=<id>`
- `POST /api/peers/create`
- `POST /api/peers/delete`
- `POST /api/peers/move`
- `GET /api/peers/private?name=<nombre>`
- `GET /api/export/text?name=<nombre>`
- `GET /api/export/file?name=<nombre>`
- `GET /api/export/modbase64?name=<nombre>`
- `GET /api/ping?subnet_id=<id>`
- `GET /health`

No se conservaran alias de la API antigua.

## Panel web

El panel separara la gestion de subredes y peers. Permitira crear, editar y
eliminar redes, seleccionar accesos, filtrar peers por subred, moverlos,
exportarlos y ejecutar el ping de la red seleccionada.

## Migracion

La base antigua se migrara mediante:

```bash
sudo python3 keyManager.py --migrate
```

Se conservaran nombres, claves de clientes y `localip`, y todas las IPs que no
pasen a estar reservadas como direccion de servidor. Se recrearan `wg0` y
`wg1` con claves de servidor nuevas. El asistente mostrara cualquier IP que
deba reasignarse. Todos los clientes tendran que importar de nuevo sus perfiles
y el administrador debera abrir los puertos UDP nuevos.

La migracion creara backups antes de tocar el JSON o las configuraciones. Si
encuentra datos ambiguos, se detendra sin adivinar valores.

## Documentacion

`README.md` explicara instalacion, configuracion, subredes, peers, API,
migracion, backups, puertos y diagnostico. `CODE_GUIDE.md` describira el modelo
JSON, cada modulo y los flujos principales sin extenderse mas de lo necesario.

## Orden de ejecucion

1. Configuracion y persistencia.
2. Gestion de interfaces y dominio.
3. CLI y migracion.
4. API y panel web.
5. Instalador y configuracion de ejemplo.
6. Documentacion.
7. Comprobaciones manuales no destructivas.
