# Política de seguridad

Nexa Inspector es una herramienta de seguridad, así que nos tomamos en serio los reportes de vulnerabilidades en su propio código.

## Cómo reportar una vulnerabilidad

**No abras un *issue* público.** Usa el reporte privado de GitHub:

1. Entra a la pestaña **Security and quality** de este repositorio.
2. Pulsa **Report a vulnerability**.
3. Describe el problema.

También puedes ir directamente a:
https://github.com/Grupo-Nexa/nexa-inspector/security/advisories/new

## Qué incluir

- Qué componente está afectado (`core`, `cli`) y en qué versión o commit.
- Pasos para reproducirlo.
- Un archivo de ejemplo que lo provoque, **ficticio o anonimizado**. No envíes correos reales con datos personales.
- El impacto que crees que tiene.

## Qué consideramos una vulnerabilidad

Por ejemplo: un correo especialmente construido que haga fallar o colgar el programa, que consuma memoria sin límite, o que lleve a ejecutar algo. Nexa Inspector nunca debe abrir ni ejecutar adjuntos, solo analizarlos como datos.

Los **falsos positivos y falsos negativos** de detección (un correo legítimo marcado como riesgoso, o uno malicioso que pasa sin avisos) no son vulnerabilidades. Repórtalos como *issue* normal, con el correo anonimizado.

## Qué puedes esperar

Intentaremos confirmar la recepción de tu reporte en un plazo de 7 días y mantenerte informado mientras lo investigamos. Te pedimos que nos des un tiempo razonable para corregirlo antes de hacerlo público. Con tu permiso, te daremos el crédito por el hallazgo.

## Versiones con soporte

El proyecto está en una etapa temprana: solo se corrige la versión más reciente de la rama `main`.