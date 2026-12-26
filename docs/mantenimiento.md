# Mantenimiento y diagnóstico

[Volver al índice](../README.md)

## Copias de seguridad

Se guardan juntos la base JSON y `/etc/wireguard`, ya que la base contiene las claves privadas de los peers y los archivos de WireGuard contienen las del servidor. Se detiene el gestor antes de la copia y se evitan cambios manuales en las interfaces mientras dure, de modo que ambas fuentes mantengan el mismo estado.

Con la ruta predeterminada de la base y desde el directorio del proyecto, se puede guardar una copia en un directorio privado fuera del repositorio. Si se cambió `KEYS_DB_FILE`, se sustituye `keys_database.json` por la ruta configurada.

```bash
backup_dir=$(sudo mktemp -d /var/backups/wireguard-keymanager.XXXXXXXX) &&
  sudo cp -a -- keys_database.json /etc/wireguard "$backup_dir/"
```

Si se usa systemd, se detiene el gestor con `sudo systemctl stop wireguard-keymanager` y se vuelve a iniciar con `sudo systemctl start wireguard-keymanager` después de comprobar la copia. La parada del gestor no detiene los túneles, ya que cada interfaz tiene su propia unidad de systemd.

## Recuperar una operación interrumpida

El archivo `<base>.pending` indica qué interfaces se estaban modificando. Antes de otra escritura, el gestor compara la identidad de cada interfaz y las claves públicas y las IP WireGuard de sus peers con la base JSON, y bloquea la operación si no coinciden.

Si se detecta una diferencia, se detiene el gestor y se recuperan la base y las configuraciones afectadas de una misma copia. Posteriormente, se ajusta el estado de las interfaces activas y se inicia el gestor, que repetirá la comprobación en la siguiente escritura.

Si la marca está vacía, se retira solo después de comprobar manualmente que la base, los archivos y las interfaces activas coinciden.

No se edita la base JSON mientras el gestor está activo. Si la base falta, se comprueban primero la ruta y el montaje, ya que inicializar una base vacía no recupera los perfiles existentes.

## Revisar un fallo

Para distinguir un fallo del gestor de un fallo de una interfaz, se consultan sus unidades por separado. Se sustituye `wg0` por la interfaz de la subred afectada:

```bash
sudo systemctl status wireguard-keymanager
sudo journalctl -u wireguard-keymanager -n 50 --no-pager
sudo systemctl status wg-quick@wg0
sudo journalctl -u wg-quick@wg0 -n 50 --no-pager
sudo wg show
```

| Síntoma | Qué se comprueba |
|---|---|
| No se puede escribir la base o crear una interfaz | El gestor se ejecuta como `root` y tiene acceso a la base JSON y a `/etc/wireguard`. |
| La interfaz no inicia | El puerto UDP asignado está libre y el archivo de la interfaz existe. |
| El túnel no recibe tráfico desde fuera | El endpoint del perfil es correcto y el router y el cortafuegos permiten el puerto UDP de la subred. |
| El túnel funciona, pero no se llega a otra red | `AllowedIPs`, el reenvío IP, las rutas y las reglas del servidor permiten el tráfico. |

## Interpretar el indicador de actividad

El gestor consulta `wg show all transfer` aproximadamente cada segundo. El punto verde y `estado: true` en `/health` indican que los bytes recibidos aumentaron hace menos de `WG_HEALTH_TIMEOUT` segundos. En este sentido, el umbral predeterminado de 11 segundos deja margen respecto al intervalo de keepalive de 5 segundos.

El punto gris indica que no se ha detectado actividad reciente, no que el peer esté necesariamente desconectado. Se cuentan también los keepalives, por lo que un retraso o la falta de una segunda muestra tras el arranque pueden dar un punto gris temporal. Además, `/health` devuelve `503` si no se puede leer la base JSON o no hay datos disponibles de WireGuard.
