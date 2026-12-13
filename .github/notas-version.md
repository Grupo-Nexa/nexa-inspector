## Nexa Inspector

Analiza correos sospechosos (`.eml` y `.msg`) en tu equipo, sin enviarlos a ningún servidor.

> **Versión temprana.** Es una herramienta heurística: indica señales de riesgo y no garantiza que un correo sea seguro. No sustituye a un antivirus.

## Descargas

| Sistema | Archivo |
|---|---|
| macOS con chip Apple (M1 o posterior) | `nexa-inspector_<versión>_macos-apple-silicon.dmg` |
| macOS con procesador Intel | `nexa-inspector_<versión>_macos-intel.dmg` |
| Windows | `nexa-inspector_<versión>_windows-x64.exe` |
| Linux (Debian, Ubuntu) | `nexa-inspector_<versión>_linux-x64.deb` |
| Linux (Fedora) | `nexa-inspector_<versión>_linux-x64.rpm` |

Para saber qué Mac tienes: menú Apple, "Acerca de este Mac".

## Estos programas no están firmados

Esta primera versión no está firmada con certificados de pago, por eso macOS y Windows mostrarán un aviso la primera vez. No significa que el programa sea peligroso, pero es la razón por la que conviene verificar la descarga (ver abajo).

**macOS.** Abre el `.dmg` y arrastra la app a Aplicaciones. Al abrirla, macOS mostrará "No se abrió «Nexa Inspector»" porque Apple no puede verificar al desarrollador. Pulsa **"Listo"** (no pulses "Mover al basurero"). Luego ve a Ajustes del Sistema, Privacidad y seguridad, baja hasta el aviso de Nexa Inspector y pulsa "Abrir de todos modos". En versiones anteriores de macOS también sirve hacer clic derecho sobre la app y elegir "Abrir".

**Windows.** Si aparece "Windows protegió su PC", pulsa "Más información" y luego "Ejecutar de todas formas".

**Linux.** En Debian o Ubuntu: `sudo apt install ./nexa-inspector_<versión>_linux-x64.deb`. En Fedora: `sudo dnf install ./nexa-inspector_<versión>_linux-x64.rpm`.

## Verifica la descarga

`SHA256SUMS.txt` lista la suma SHA-256 de cada archivo. Compara la de tu archivo con la de esa lista:

- macOS: `shasum -a 256 archivo`
- Linux: `sha256sum archivo`
- Windows (PowerShell): `Get-FileHash .\archivo -Algorithm SHA256`

Esto permite detectar una descarga dañada. No prueba por sí solo quién publicó el archivo: los instaladores los compila GitHub Actions a partir del código público de esta etiqueta, y el flujo está en `.github/workflows/publicar.yml`.

## Privacidad

El análisis se hace en tu equipo y la aplicación no guarda el contenido de los correos. Consulta el [README](https://github.com/Grupo-Nexa/nexa-inspector#readme).