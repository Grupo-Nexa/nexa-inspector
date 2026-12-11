# Nexa Inspector, aplicación de escritorio

Interfaz gráfica de [Nexa Inspector](../../README.md), hecha con [Tauri 2](https://tauri.app). Se suelta un correo (`.eml` o `.msg`) y se muestra el veredicto, los motivos, los enlaces y los adjuntos.

## Privacidad

- El análisis se hace en tu equipo. Ni el motor ni la ventana tienen código que se conecte a internet, y la ventana tiene además una política de contenido que bloquea las conexiones.
- La aplicación no guarda el contenido de los correos: lee el archivo, lo analiza y muestra el resultado. Al cerrarla, el resultado desaparece.
- Lo único que se guarda es la preferencia de tema (sistema, claro u oscuro).
- Los enlaces se muestran desactivados (`hxxps`, `[.]`) para que no se pulsen por accidente.

Estas afirmaciones describen el código de este proyecto. No sustituyen una auditoría de las librerías que usa, que son de código abierto.

## Cómo ejecutarla desde el código

Necesitas [Rust](https://rustup.rs), [Node.js](https://nodejs.org) y [pnpm](https://pnpm.io), además de lo que Tauri exige en tu sistema (ver los [requisitos previos de Tauri](https://v2.tauri.app/start/prerequisites/)).

```bash
cd apps/desktop
pnpm install
pnpm tauri dev
```

Para compilar la aplicación:

```bash
pnpm tauri build
```

## Estructura

- `src/`: la pantalla (TypeScript y Tailwind).
- `src-tauri/`: la parte de Rust. Conecta la pantalla con el motor (`crates/core`) y abre el selector de archivos.

## Pruebas

```bash
cd src-tauri
cargo test
```

## Licencia

Copyright (C) 2026 Grupo Nexa Soluciones. GPL-3.0 o posterior. Consulta el archivo [LICENSE](../../LICENSE).