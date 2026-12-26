# WireGuard Key Manager 2

Cuando se administran varias subredes de WireGuard, hay que mantener al día tanto la configuración del servidor como los perfiles que se instalan en cada dispositivo. **WireGuard Key Manager 2** reúne estas tareas en un panel web, de modo que se pueden gestionar varias subredes IPv4 desde un mismo servidor.

Cada subred tiene su propia interfaz y su propio puerto UDP, por lo que se puede iniciar o detener por separado. Desde el panel se pueden registrar peers, comprobar su conectividad y exportar perfiles como archivo o código QR. Por ejemplo, al mover un peer a otra subred se conservan sus claves, pero se vuelve a exportar e importar el perfil para aplicar la configuración de destino.

Las tareas repetitivas se pueden automatizar mediante la API HTTP. Los datos se guardan en un archivo JSON, de modo que no se necesita una base de datos externa para poner en marcha el gestor.

## Puesta en marcha

Se necesita Linux con systemd, Python 3.10 o posterior, `qrcode`, WireGuard Tools e iputils. En la [guía de instalación](docs/instalacion.md) se detallan la preparación de `.env`, la inicialización de la base JSON y el arranque manual o como servicio.

Con los ajustes predeterminados, el panel se abre en [http://localhost:9999](http://localhost:9999) desde el servidor. El gestor no configura el cortafuegos, NAT ni el reenvío IP, por lo que esos ajustes se preparan aparte según la red.

## Documentación

| Guía | Contenido |
|---|---|
| [Instalación y configuración](docs/instalacion.md) | Dependencias, variables de entorno y servicio systemd. |
| [Uso del panel](docs/uso.md) | Subredes, peers, rutas, perfiles y conectividad. |
| [API HTTP](docs/api.md) | Autenticación, rutas, ejemplos y respuestas. |
| [Mantenimiento y diagnóstico](docs/mantenimiento.md) | Copias de seguridad, recuperación y revisión de fallos. |
| [Arquitectura y guía del código](docs/arquitectura.md) | Componentes, esquema JSON, operaciones y pruebas. |
