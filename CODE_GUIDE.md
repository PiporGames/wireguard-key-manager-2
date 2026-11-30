# Guia del codigo

Esta guia resume la organizacion interna de WireGuard Key Manager. El proyecto
esta separado por responsabilidades, pero evita capas y abstracciones que no
son necesarias para una herramienta casera.

## Mapa de archivos

| Archivo | Responsabilidad |
|---|---|
| `keyManager.py` | Casos de uso, CLI, exportaciones y ping. |
| `migration.py` | Migracion aislada del formato legacy y su rollback. |
| `config.py` | Lectura de `.env` y validacion de ajustes globales. |
| `storage.py` | Lectura, validacion y escritura atomica del JSON. |
| `wireguard.py` | `wg`, `wg-quick`, systemd, configuraciones y ping. |
| `webAdmin.py` | Servidor HTTP, autenticacion, API y assets. |
| `web/admin.html` | Estructura del panel. |
| `web/login.html` | Formulario de acceso. |
| `web/style.css` | Presentacion responsive y temas. |
| `web/app.js` | Estado del panel y llamadas API. |
| `install-service.sh` | Instalacion del servicio del panel. |

## Flujo general

```text
CLI o API
    |
    v
WireGuardKeyManager
    |                    |
    v                    v
JsonStorage         WireGuardSystem
    |                    |
keys_database.json       wg / wg-quick / systemctl / ping
                         |
                         v
                  /etc/wireguard/wgX.conf
```

`WireGuardKeyManager` decide que debe ocurrir. `JsonStorage` solo conoce el
archivo JSON. `WireGuardSystem` solo conoce comandos y archivos del sistema.
La CLI y la API no contienen reglas de asignacion de direcciones.

## Configuracion

`load_config()` carga primero `.env` junto al source code. Utiliza
`os.environ.setdefault`, por lo que una variable ya definida por systemd o el
shell tiene prioridad.

`AppConfig` contiene solo ajustes globales. Endpoint, DNS, clave publica,
interfaz, puerto y AllowedIPs efectivos pertenecen a cada subred y se guardan
en el JSON.

Los valores invalidos producen un error al arrancar. No se sustituyen
silenciosamente por defaults.

## Modelo JSON

La version actual es `2`:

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
      "allowed_subnet_ids": ["casa"],
      "extra_allowed_ips": []
    }
  ],
  "keys": [
    {
      "name": "portatil",
      "private_key": "...",
      "public_key": "...",
      "ip": "10.20.0.2",
      "subnet_id": "casa",
      "localip": "192.168.1.20"
    }
  ]
}
```

`localip` es opcional. Se utiliza unicamente para el segundo ping.

`validate_database()` comprueba tipos, claves, duplicados, redes solapadas,
referencias, IPs reservadas y pertenencia de cada peer a su subred.

`JsonStorage.save()` escribe primero un temporal en el mismo directorio,
sincroniza su contenido y lo reemplaza con `os.replace`. Esto evita dejar el
JSON a medias durante un corte, pero no sustituye un lock entre procesos.

## Crear una subred

`WireGuardKeyManager.create_subnet()` sigue este orden:

1. Limpia el nombre y genera un ID estable.
2. Valida el CIDR con `ipaddress`.
3. Rechaza solapamientos.
4. Reserva la primera IP util.
5. Busca el primer `wgX` que no aparezca en JSON, filesystem o kernel.
6. Calcula el puerto desde `WG_BASE_PORT`.
7. Valida endpoint, DNS y AllowedIPs.
8. Pide a `WireGuardSystem` un par de claves.
9. Crea y arranca la interfaz.
10. Guarda el JSON.

Si el paso 10 falla, intenta detener la interfaz y retirar el archivo creado.

El ID no cambia cuando se edita el nombre visible. De esa forma las referencias
de AllowedIPs y los peers siguen siendo validas.

## Eliminar una subred

`delete_subnet()` rechaza el borrado si hay peers o referencias desde otra red.
Despues guarda el contenido de `wgX.conf`, detiene la unidad, elimina el archivo
y actualiza el JSON. Si falla la escritura intenta restaurar la configuracion.

Solo se construyen rutas de configuracion a partir de nombres de interfaz
validados. No debe relajarse esta validacion porque esas rutas se eliminan como
root.

## Crear y eliminar peers

`create_peer()` valida la IP solicitada o busca la primera libre, genera un par
de claves cliente y ejecuta:

```text
wg set wgX peer <publica> allowed-ips <ip>/32
wg-quick save wgX
```

Despues guarda el peer en el JSON. Si falla una fase posterior se intenta
compensar la modificacion anterior.

`delete_peer()` realiza el orden inverso y conserva los datos en memoria hasta
que WireGuard confirma la eliminacion.

Los peers se identifican por nombre globalmente unico. Si se quiere cambiar a
IDs independientes, deben actualizarse API, UI, exportaciones y migracion de
forma coordinada.

El panel siempre crea el peer en la subred seleccionada. Para una IP manual,
la interfaz bloquea los tres primeros octetos y solo envia una direccion
completa despues de validar el ultimo; el gestor vuelve a validarla contra el
CIDR, las direcciones reservadas y los peers existentes.

## Encender y apagar subredes

`start_subnet()` y `stop_subnet()` resuelven la interfaz desde un `subnet_id`
registrado. La API nunca acepta un nombre de unidad systemd arbitrario. El
estado activo no se guarda en el JSON: systemd sigue siendo su fuente real.

## Mover peers

Dentro de la misma red basta con cambiar el `/32` del peer.

Entre redes:

1. Se registra la clave publica en la interfaz de destino.
2. Se elimina de la interfaz de origen.
3. Se actualizan `subnet_id` e IP en el JSON.
4. Si algo falla se intenta restaurar el estado anterior.

La clave del cliente se conserva, pero el perfil debe reexportarse porque usa
otro servidor, endpoint y AllowedIPs.

## Exportaciones

`export_peer_text()` obtiene toda la informacion desde la subred del peer:

- Prefijo de `Address` desde `cidr`.
- DNS y endpoint de la subred.
- Clave publica de su interfaz.
- CIDRs de `allowed_subnet_ids`.
- CIDRs de `extra_allowed_ips`.

El peer del servidor siempre se registra con `/32`; este valor no debe
confundirse con el prefijo de `Address` del cliente.

La exportacion especial inserta `NetworkPrivacy = Private` dentro de
`[Interface]`, codifica el perfil y devuelve `nombre@base64`. El prefijo
`wireguard://install/` lo añade el consumidor si necesita una URI completa.

## Ping

`ping_subnet()` selecciona solo peers registrados en una subred. No recorre
todo el CIDR. Cada resultado es un objeto con nombre, IP WireGuard, latencia y,
si existe, IP/latencia local.

Los pings se paralelizan con un maximo pequeno de workers. `-1.0` representa
timeout o fallo del comando.

## API y panel

`webAdmin.py` carga los cuatro assets al arrancar y define un
`BaseHTTPRequestHandler` servido por `ThreadingHTTPServer`. Cada request
funcional crea un gestor nuevo, por lo que lee el JSON mas reciente. Un lock
serializa todas las operaciones del gestor para evitar dos escrituras HTTP
simultaneas sobre el JSON.

Las sesiones viven en memoria, caducan y se pierden al reiniciar. Los POST del
panel requieren CSRF. Un Bearer correcto sustituye cookie y CSRF para clientes
automaticos.

Los errores de dominio se traducen a JSON sin enviar stderr de los comandos al
navegador. Los detalles operativos quedan en el log del servicio.

`web/app.js` mantiene tres estados principales: subredes, peers visibles y
subred seleccionada. Cuando se cambie una respuesta API, hay que actualizar el
render asociado y el ejemplo correspondiente del README.

## Migracion

`migration.migrate_legacy_database()` es el unico flujo que interpreta el formato con
`network_type` y las redes antiguas `10.1.1.0/24` y `10.1.2.0/24`.
`storage.is_legacy_database()` solo reconoce su estructura para exigir la
migracion. La red de cada peer se determina por su IP, que es el dato efectivo
utilizado por WireGuard.

`keyManager.py` conserva una funcion puente y la opcion `--migrate`, pero carga
`migration.py` solo cuando se solicita esa operacion. La migracion no participa
en el arranque normal, el servidor web ni la gestion cotidiana.

El resto del programa no debe volver a incorporar esas constantes. Tras la
migracion, toda operacion resuelve la red mediante `subnet_id`.

La migracion ejecuta comprobaciones antes de detener `wg0`, crea backups e
intenta restaurar la configuracion anterior si falla. Si tambien falla esa
compensacion, el error indica que interfaces debe revisar el administrador.
Las IPs `.1` ocupadas se reasignan porque la primera IP util pertenece ahora al
servidor.

Cuando `wg0` esta activa se exige `SaveConfig = true`. El mapa completo de
claves publicas y AllowedIPs se compara antes y despues de detenerla. Las
`Endpoint` se conserva al registrar el peer en la interfaz nueva. Otras
directivas adicionales de `[Peer]`, como `PresharedKey`, detienen la migracion
porque el JSON antiguo no contiene informacion suficiente para conservarlas.
El rollback utiliza el `wg0.conf` sincronizado despues del apagado y restaura
por separado los estados activo y habilitado de systemd.

## Como modificar el proyecto

Para agregar un ajuste global:

1. Anadirlo a `AppConfig` y `load_config()`.
2. Anadirlo a `.env.example`.
3. Documentarlo en el README.

Para agregar un campo de subred:

1. Incorporarlo al registro creado por `create_subnet()`.
2. Validarlo en `storage.validate_database()`.
3. Exponerlo en API y panel si es editable.
4. Definir que ocurre con bases version 2 ya existentes.

Para agregar una operacion WireGuard:

1. Implementar el subprocess en `WireGuardSystem`.
2. Mantener los argumentos como lista y nunca usar `shell=True`.
3. Aplicar timeout y convertir errores a `WireGuardError`.
4. Llamarla desde `WireGuardKeyManager`, no desde CLI o web.
5. Definir una compensacion sencilla si modifica estado antes de guardar JSON.

## Comentarios

Los comentarios deben explicar decisiones no evidentes, como reservas de IP o
orden de rollback. No deben repetir literalmente la instruccion siguiente.

Las funciones que tocan WireGuard, archivos sensibles o migracion deben
mantener docstrings breves que indiquen sus efectos laterales.
