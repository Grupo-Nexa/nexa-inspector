# Cómo contribuir a Nexa Inspector

Gracias por tu interés. Nexa Inspector es software libre bajo la licencia GPL-3.0 o posterior, y cualquiera puede usarlo y auditarlo.

## Cómo puedes ayudar hoy

- **Reportar errores y falsos positivos.** Abre un *issue* describiendo qué esperabas y qué pasó.
- **Proponer reglas de detección.** Cuéntanos qué señal de phishing has visto y cómo se reconoce.
- **Revisar el código.** La herramienta existe para ser auditada: si ves algo cuestionable, dínoslo.

## Aportes de código

Por ahora **no se aceptan pull requests**. Antes de aceptar código externo publicaremos el acuerdo de colaboración que define bajo qué términos se incorporan los aportes. Si quieres proponer un cambio, abre un *issue* para comentarlo; cuando el acuerdo esté publicado, te lo haremos saber.

## Importante: protege tu privacidad al reportar

Un *issue* es público y permanente. **No adjuntes correos reales** que contengan datos personales, direcciones, cuentas, enlaces con tokens ni adjuntos maliciosos auténticos. Si necesitas compartir un ejemplo, anonimízalo: cambia nombres, direcciones y dominios por valores ficticios, y deja solo lo necesario para reproducir el problema.

## Vulnerabilidades de seguridad

Si encontraste una vulnerabilidad en Nexa Inspector, **no la publiques en un *issue***. Consulta `SECURITY.md` para saber cómo reportarla de forma privada.

## Para quien desarrolle en local

Necesitas [Rust](https://rustup.rs). Antes de proponer cualquier cambio, comprueba que todo pasa:

```bash
cargo test
```

## Licencia

Al contribuir aceptas que tu aporte se distribuya bajo la licencia del proyecto, GPL-3.0 o posterior, en los términos del acuerdo de colaboración que se publique.