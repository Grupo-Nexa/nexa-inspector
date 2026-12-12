# Nexa Inspector

Analizador de correos electrónicos sospechosos. Lee un archivo de correo exportado (`.eml`) y explica, con una puntuación de riesgo y una lista de motivos, si parece phishing o suplantación.

Todo el análisis se hace en tu equipo: el correo no se envía a ningún servidor.

> **Estado: versión temprana.** Es una herramienta heurística que detecta señales y patrones sospechosos. No sustituye a un antivirus ni a un entorno de análisis aislado (sandbox), y un resultado de riesgo bajo no garantiza que un correo sea seguro.

## Qué detecta hoy

| Regla | Puntos | Qué señala |
|---|---|---|
| `dominio-parecido` | 40 | El nombre visible del remitente imita al dominio con caracteres parecidos (por ejemplo `0` en lugar de `o`) |
| `enlace-enganoso` | 35 | El texto de un enlace muestra un dominio y el destino real es otro |
| `enlace-a-ip` | 25 | Un enlace apunta a una dirección IP en lugar de un dominio |
| `reply-to-distinto` | 20 | Las respuestas se enviarían a un dominio distinto al del remitente |
| `enlace-sin-cifrar` | 10 | Un enlace usa `http://` sin cifrado |
| `adjunto-peligroso` | 40 | Adjunto ejecutable o script (`.exe`, `.js`, `.vbs`, `.lnk`, `.iso`...), según su nombre |
| `adjunto-doble-extension` | 30 | El adjunto aparenta ser un documento pero termina en otra extensión (`factura.pdf.exe`) |
| `adjunto-macros` | 25 | Documento de Office que puede contener macros (`.docm`, `.xlsm`...) |
| `adjunto-html` | 20 | Archivo HTML adjunto |
| `dmarc-fallo` | 35 | El servidor receptor reporta que el correo falló DMARC |
| `spf-fallo` | 25 | El servidor receptor reporta SPF fallido |
| `spf-softfail` | 15 | El servidor receptor reporta SPF con fallo suave |
| `dkim-fallo` | 20 | La firma DKIM no es válida y ninguna otra firma pasó |
| `enlace-servicio-abierto` | 20 | Enlace a un servicio donde cualquiera puede publicar contenido, o a un acortador que oculta el destino |
| `autenticacion-ausente` | 25 | SPF, DKIM y DMARC aparecen como `none` a la vez |
| `dominio-remitente-invalido` | 30 | El dominio del remitente no es válido (por ejemplo, una parte que empieza con guion) |
| `marca-suplantada` | 40 | El nombre visible dice ser una marca conocida (paquetería, banco, gobierno, plataformas), pero el correo sale de un dominio que no es suyo |
| `enlace-html-en-almacenamiento` | 30 | Enlace a una página HTML alojada en almacenamiento u hospedaje público (Google Cloud Storage, S3, Firebase...) |

La puntuación final suma los puntos de las reglas que aplican, con un máximo de 100. Cada hallazgo incluye su explicación.

## Cómo se lee el resultado

La puntuación se traduce a un veredicto. Los umbrales son una primera propuesta y se ajustarán con más correos reales.

| Puntuación | Veredicto | Qué significa |
|---|---|---|
| 0 a 14 | Sin señales de riesgo | No se encontraron indicios, pero eso no garantiza que el correo sea seguro |
| 15 a 39 | Riesgo bajo | Hay señales menores; revisa el remitente antes de pulsar enlaces |
| 40 a 69 | Riesgo medio | Hay señales claras de posible suplantación o engaño; no pulses enlaces ni abras adjuntos |
| 70 a 100 | Riesgo alto | Probable phishing o malware; no interactúes con el mensaje |

## Limitaciones conocidas

- **Los resultados de SPF, DKIM y DMARC se leen, no se verifican.** Nexa Inspector toma el resultado que anotó el servidor receptor en la primera cabecera `Authentication-Results` y no hace consultas DNS propias. Si el archivo no trae esa cabecera, esas reglas no se evalúan, y eso no hace al correo sospechoso por sí mismo.
- **Los adjuntos se evalúan por su nombre**, no por su contenido real, y un atacante puede ponerles cualquier nombre.
- **Puede haber falsos positivos.** Por ejemplo, algunos servicios de correo masivo usan dominios de rastreo distintos al que muestran en el texto de sus enlaces.
- **Pasar SPF, DKIM y DMARC no significa que un correo sea legítimo.** Solo indica que viene de quien dice venir. Un atacante puede enviar desde un dominio propio, o desde una cuenta o servidor comprometido, y pasar todas las verificaciones.
- **No es un filtro de spam.** Nexa Inspector mide indicios de suplantación y de phishing. Un correo publicitario no deseado, pero auténtico, puede salir sin señales de riesgo.
- **`autenticacion-ausente` puede marcar a remitentes legítimos pequeños** que nunca configuraron SPF, DKIM ni DMARC.
- **La lista de marcas conocidas es corta** (hoy, sobre todo servicios y entidades de México) y puede marcar por error a un remitente legítimo cuyo dominio no esté en la lista. Un atacante que use una marca ausente de la lista no activa `marca-suplantada`.
- **`enlace-html-en-almacenamiento` solo mira páginas `.html`.** Un phishing que aloje su trampa en otro tipo de archivo, o en un dominio propio, no lo activa.

## Uso

Necesitas [Rust](https://rustup.rs) instalado.

```bash
cargo run -p nexa-inspector -- samples/phishing-ejemplo.eml
```

Salida de ejemplo:

```text
Puntuación de riesgo: 50/100
- [40 puntos] dominio-parecido: ...
- [10 puntos] enlace-sin-cifrar: ...
```

Para obtener el resultado en JSON (por ejemplo, para usarlo desde otro programa):

```bash
cargo run -p nexa-inspector -- --json samples/phishing-ejemplo.eml
```

El JSON incluye `version_formato`, `veredicto.nivel` (`sin_senales`, `bajo`, `medio` o `alto`), la lista de `hallazgos` y los `enlaces` completos. Ten en cuenta que los enlaces completos pueden contener datos personales (por ejemplo, identificadores de baja de suscripción); trátalos con cuidado antes de compartir el resultado.

## Aplicación de escritorio

También hay una interfaz gráfica: sueltas un correo en la ventana (o lo eliges con un botón) y ves el veredicto, los motivos, los enlaces y los adjuntos. Tiene tema claro y oscuro, y sigue el de tu sistema. Por ahora se ejecuta desde el código; consulta [apps/desktop](apps/desktop/README.md).

## Estructura del proyecto

- `crates/core`: motor de análisis (librería).
- `crates/cli`: comando de terminal.
- `samples/`: correos de ejemplo, ficticios, usados por las pruebas.
- `apps/desktop`: aplicación de escritorio (Tauri).

## Pruebas

```bash
cargo test
```

## Hoja de ruta

- Detección de adjuntos por su contenido real, no solo por su nombre.
- Verificación propia de SPF, DKIM y DMARC mediante consultas DNS.
- Soporte para archivos `.msg`.
- Ejecutables descargables de la aplicación de escritorio para Windows, macOS y Linux.

## Licencia y autoría

Copyright (C) 2026 Grupo Nexa Soluciones

Este programa es software libre: puedes redistribuirlo y modificarlo bajo los términos de la Licencia Pública General de GNU, versión 3 o posterior, publicada por la Free Software Foundation. Se distribuye sin ninguna garantía. Consulta el archivo [LICENSE](LICENSE).

## Contribuciones

El código es abierto para que cualquiera pueda usarlo y auditarlo. Antes de aceptar aportes externos se publicará el acuerdo de colaboración (`CONTRIBUTING.md`).