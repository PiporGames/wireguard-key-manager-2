# Arquitectura y guía del código

[Volver al índice](../README.md)

## Componentes

Las reglas de asignación de IP y los cambios de estado se resuelven en `WireGuardKeyManager`, de modo que el controlador HTTP no duplica esas decisiones. El gestor usa `JsonStorage` para guardar los datos y `WireGuardSystem` para aplicar los cambios a las interfaces.

| Archivo | Responsabilidad |
|---|---|
| [`keyManager.py`](../keyManager.py) | Arranque del gestor, gestión de subredes y peers, exportación y diagnóstico. |
| [`config.py`](../config.py) | Lectura de `.env` y validación de ajustes globales. |
| [`storage.py`](../storage.py) | Validación de la base JSON y escritura atómica. |
| [`wireguard.py`](../wireguard.py) | Configuración de interfaces y ejecución de `wg`, `wg-quick`, `systemctl` y `ping`. |
| [`webAdmin.py`](../webAdmin.py) | Servidor HTTP, autenticación, API y recursos del panel. |
| [`web/`](../web/) | Formularios, estilos y estado del panel. |
| [`install-service.sh`](../install-service.sh) | Instalación y retirada del servicio del gestor. |
| [`test_key_manager.py`](../test_key_manager.py) | Pruebas del gestor con un sistema WireGuard simulado. |

## Base JSON

Se usa el esquema de versión `2`. Los valores `...` del ejemplo representan claves y no se admiten como valores reales.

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
      "localip": "192.168.1.20",
      "mac": "AA:BB:CC:DD:EE:FF"
    }
  ]
}
```

La IP local (`localip`) se usa para el ping y la dirección MAC (`mac`), para Wake-on-LAN. Ambos campos son opcionales.

La clave privada del servidor se guarda en el archivo de la interfaz, no en la base JSON.

`validate_database()` comprueba el esquema, las claves, las referencias entre subredes y peers, los duplicados y las IP reservadas. Además, la validación se aplica tanto al cargar la base como antes de guardarla. `JsonStorage.save()` sincroniza un archivo temporal y lo usa para sustituir la base con `os.replace`, de modo que no se lea un JSON a medio escribir.

## Cambios en interfaces y perfiles

Al crear una subred se busca una interfaz que no figure en la base JSON, en `/etc/wireguard` ni entre las interfaces activas. Después de validar los ajustes, se generan las claves y se crea el archivo con permisos `0600`. Posteriormente, se habilita e inicia la unidad `wg-quick@` y se guarda la subred en la base JSON.

Las interfaces externas no se importan de forma automática, por lo que las operaciones del gestor se limitan a las subredes que figuran en la base JSON.

El ID de la subred no cambia al editar su nombre, de modo que se mantienen las referencias desde los peers y `AllowedIPs`. Para iniciar o detener una interfaz, la API recibe el ID de la subred y el gestor resuelve el nombre de la unidad, sin aceptar un nombre arbitrario.

Los cambios de peers se aplican con `wg set` y se guardan en la interfaz con `wg-quick save` antes de actualizar la base JSON. Cada peer se registra con una ruta `/32` en el servidor, mientras que en el perfil del cliente `Address` usa el prefijo del CIDR de la subred.

Al mover un peer, se registra su clave pública en la interfaz de destino antes de retirarla de la interfaz de origen. Si falla una fase posterior, se intenta restaurar la configuración previa de los peers en todas las interfaces afectadas.

El gestor crea la marca `<base>.pending` antes de una operación que modifica WireGuard y la base JSON. Si el proceso se interrumpe, la marca permite detectar diferencias antes de otra escritura, tal como se describe en la [guía de recuperación](mantenimiento.md#recuperar-una-operación-interrumpida).

## Concurrencia y sesiones

Un bloqueo en `/run/wireguard-keymanager.lock` impide que se ejecuten dos instancias del gestor a la vez. El servidor HTTP admite varias conexiones, pero serializa las operaciones del gestor para evitar que dos solicitudes modifiquen la base JSON de forma simultánea.

El ping libera el bloqueo una vez leída la base y admite una sola solicitud de ping a la vez. Dentro de esa solicitud se comprueban en paralelo hasta 20 peers, sin recorrer todo el CIDR.

Las sesiones del panel caducan a las 12 horas y se pierden al reiniciar, ya que solo se guardan en memoria. Al detener el servicio, se rechazan nuevas escrituras y se espera a que termine la que estuviera en curso.

## Modificar el proyecto

- **Ajustes globales.** Se actualizan `AppConfig`, `load_config()`, [`.env.example`](../.env.example) y la [referencia de configuración](instalacion.md#ajustes-globales).
- **Campos de subred.** Se revisan la creación del registro, `validate_database()` y las bases de versión `2` ya existentes. Si el campo es editable, se actualizan el panel y la API.
- **Operaciones WireGuard.** Se ejecutan desde `WireGuardSystem`, con argumentos en una lista y sin `shell=True`. Se aplica un tiempo límite y se prevé cómo recuperar el estado si falla la escritura de la base después de modificar una interfaz.
- **Respuestas HTTP.** Se actualizan `web/app.js` y la [referencia de la API](api.md) si cambia la respuesta que consumen. En el navegador se devuelve un error de la API sin el detalle de los comandos, que se conserva en el registro del gestor.

Los comentarios explican decisiones que no se deducen del código, como el orden de restauración si falla una operación. Los efectos sobre interfaces o archivos sensibles se indican en la documentación de la función que los modifica.

Las pruebas del gestor se ejecutan sin levantar interfaces reales:

```bash
python3 -m unittest -v
```
