# Uso del panel

[Volver al índice](../README.md)

## Crear una subred

En el panel se indica el nombre y el CIDR IPv4 de la subred. Por ejemplo, se introduce `10.20.0.0/24`, no `10.20.0.40/24`, porque se necesita la dirección de red y no la de un equipo. No se admiten `/31`, `/32` ni subredes que se solapen con otra subred administrada.

Se reserva la primera IP utilizable para el servidor y se asignan una interfaz libre, un puerto UDP y un par de claves propios. Para una primera subred con los ajustes predeterminados, el resultado sería este:

| Dato | Ejemplo |
|---|---|
| Nombre | Casa |
| CIDR | `10.20.0.0/24` |
| IP del servidor | `10.20.0.1` |
| Interfaz | `wg0` |
| Puerto UDP | `51820` |
| Endpoint | `vpn.example.com:51820` |

Se comprueba que ningún proceso ajeno al gestor ocupe el puerto y que el cortafuegos permita el tráfico UDP necesario. El gestor no configura el reenvío IP, las rutas externas ni NAT, por lo que estas tareas se resuelven en el servidor o el router según la red.

## Editar una subred y sus rutas

Desde el panel se puede iniciar o detener una subred, además de modificar su nombre, endpoint, DNS y `AllowedIPs`. El CIDR, la interfaz y el puerto son fijos, de modo que para cambiarlos se necesita eliminar la subred y volver a crearla.

Para eliminar una subred, antes se retiran sus peers y se quitan las referencias desde otras subredes. Se evita así que queden peers sin subred o rutas que apunten a una subred que ya no existe.

`AllowedIPs` reúne la propia subred, las subredes administradas que se seleccionen y los CIDR IPv4 adicionales que se indiquen. Esta lista define las rutas del cliente, por lo que el acceso efectivo depende de las reglas de reenvío y cortafuegos del servidor.

## Registrar y mover peers

Se selecciona la subred y se registra el peer con un nombre único en el gestor. Si no se solicita una IP WireGuard concreta, se asigna la primera IP libre después de la reservada para el servidor.

Se puede editar el nombre, la IP WireGuard, la IP local o la dirección MAC sin cambiar las claves del peer. Se conservan también al moverlo a otra subred, aunque se necesita importar un perfil actualizado porque cambian los datos del servidor y las rutas del cliente. Además, se puede eliminar un peer desde el panel, lo que lo retira tanto de la interfaz como de la base JSON.

## Exportar e importar perfiles

El panel permite copiar el perfil como texto, descargarlo como archivo `.conf` o mostrarlo como código QR. Se ofrece también una exportación en Base64 para un cliente modificado de WireGuard para Windows y se puede copiar la clave privada de un peer por separado.

Se vuelve a exportar e importar un perfil cuando cambia la IP WireGuard del peer, se mueve el peer a otra subred o se modifican el endpoint, el DNS o `AllowedIPs` de su subred. Los perfiles incluyen `PersistentKeepalive`, por lo que se vuelven a importar después de cambiar `WG_PERSISTENT_KEEPALIVE` y reiniciar el gestor. Además, el servidor aplica ese intervalo a un peer cuando se registra, se mueve o se cambia su IP WireGuard.

Todas las exportaciones incluyen la clave privada del peer, de modo que se protegen también los códigos QR y los perfiles codificados en Base64.

## Comprobar conectividad

El ping se ejecuta desde el servidor sobre los peers registrados en la subred seleccionada. Si se indicó una IP local para un peer, se comprueba también esa IP, siempre que sea alcanzable desde el servidor.

Si se ha guardado una dirección MAC, el panel ofrece Wake-on-LAN. Se envía un paquete de difusión UDP a `255.255.255.255:9`, por lo que el dispositivo debe admitir Wake-on-LAN y encontrarse en el mismo dominio de difusión que el servidor.

Para interpretar el indicador de actividad del panel, se puede consultar la [guía de mantenimiento](mantenimiento.md#interpretar-el-indicador-de-actividad).
