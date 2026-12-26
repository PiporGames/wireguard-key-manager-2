# API HTTP

[Volver al índice](../README.md)

## Autenticación

Para automatizar tareas, se configura `WEB_API_SECRET` y se envía la cabecera `Authorization: Bearer <WEB_API_SECRET>`. Con Bearer no se necesita ni cookie de sesión ni token CSRF.

Por ejemplo, con `WEB_API_SECRET` ya disponible en la sesión de terminal, se pueden listar las subredes con esta solicitud:

```bash
curl -sS \
  -H "Authorization: Bearer $WEB_API_SECRET" \
  http://localhost:9999/api/subnets
```

Si se usa la autenticación del panel, se envía `{"password":"..."}` a `POST /api/login` con `Content-Type: application/json`. La respuesta incluye la cookie en `Set-Cookie` y el campo `csrf_token`; las solicitudes autenticadas por sesión envían la cookie y, en los `POST`, el token en `X-CSRF-Token`.

## Subredes

| Método y ruta | Entrada y resultado |
|---|---|
| `GET /api/subnets` | Lista las subredes con su estado y número de peers. |
| `POST /api/subnets/create` | Requiere `name` y `cidr`. Admite `endpoint_host`, `dns`, `allowed_subnet_ids` y `extra_allowed_ips`. |
| `POST /api/subnets/update` | Requiere `subnet_id` y admite los mismos campos que la creación, salvo `cidr`. |
| `POST /api/subnets/start` | Recibe `subnet_id` e inicia y habilita la unidad de la interfaz. |
| `POST /api/subnets/stop` | Recibe `subnet_id` y detiene y deshabilita la unidad de la interfaz. |
| `POST /api/subnets/delete` | Recibe `subnet_id` y elimina una subred sin peers ni referencias desde otras subredes. |

Ejemplo de cuerpo JSON para crear una subred, si ya existe otra con ID `iot`:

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

Para los `POST` que solo requieren el ID de la subred, se envía un cuerpo como `{"subnet_id":"casa"}`. Al editar una subred, `profiles_require_reexport` indica cuántos perfiles necesitan volver a exportarse.

## Peers

| Método y ruta | Entrada y resultado |
|---|---|
| `GET /api/peers` | Lista los peers sin claves privadas. Con `?subnet_id=casa`, limita la lista a esa subred. |
| `POST /api/peers/create` | Requiere `name` y `subnet_id`. Admite `ip`, `localip` y `mac`. |
| `POST /api/peers/update` | Requiere el `name` actual. Admite `new_name`, `subnet_id`, `ip`, `localip` y `mac`. |
| `POST /api/peers/delete` | Recibe `name` y elimina el peer. |
| `POST /api/peers/wake` | Recibe `name` y envía un paquete Wake-on-LAN a la dirección MAC guardada. |
| `GET /api/peers/private?name=portatil` | Devuelve la clave privada del peer como texto. |

Por ejemplo, para mover un peer a la subred `iot` con la primera IP WireGuard libre, se usa `POST /api/peers/update`:

```json
{"name":"portatil","subnet_id":"iot"}
```

Al crear o mover un peer, se puede incluir `ip` para solicitar una IP WireGuard concreta. Si se quiere borrar la IP local o la dirección MAC, se envía `localip` o `mac` con una cadena vacía. Además, la respuesta de actualización incluye `profiles_require_reexport`, que en este caso es un valor booleano.

## Exportación y diagnóstico

| Método y ruta | Resultado |
|---|---|
| `GET /api/export/text?name=portatil` | Perfil en texto. |
| `GET /api/export/file?name=portatil` | Descarga del perfil en un archivo `.conf`. |
| `GET /api/export/qr?name=portatil` | Código QR en SVG con el perfil. |
| `GET /api/export/modbase64?name=portatil` | Texto en el formato `nombre@base64@true`. |
| `GET /api/ping?subnet_id=casa` | Latencias de los peers de la subred, en milisegundos. |
| `GET /health` | Actividad reciente de los peers, por ejemplo, `[{"ip":"10.20.0.25","estado":true}]`. Requiere autenticación. |

La exportación especial añade `NetworkPrivacy = Private` dentro de `[Interface]`. En el cliente modificado de WireGuard para Windows se puede usar `wireguard://install/<nombre>@<base64>@true`, donde `true` indica que se activa el túnel tras instalarlo.

Las respuestas de ping incluyen `name`, `wireguard_ip`, `wireguard_latency_ms`, `local_ip` y `local_latency_ms`. Se devuelve `-1.0` si falla un ping y `null` en los campos locales si el peer no tiene una IP local registrada.

## Respuestas de error

Los errores de las rutas de la API se devuelven como JSON con un campo `error`, por ejemplo, `{"error":"mensaje"}`.

| Código | Motivo habitual |
|---|---|
| `400` | Entrada no válida. |
| `401` | Falta autenticación o la contraseña no es correcta. |
| `403` | Token CSRF no válido. |
| `404` | No se encuentra el recurso o la ruta. |
| `409` | Conflicto con el estado actual, como un nombre duplicado o un ping en curso. |
| `500` | Error interno no previsto. |
| `503` | El gestor no puede completar la operación, por ejemplo, por un fallo de WireGuard o de la base JSON. |
