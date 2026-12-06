# Política de seguridad

## Uso responsable

Este repositorio es material académico y se ejecuta sobre un corpus sintético
con datos ficticios. No debe usarse con correos reales sin un análisis de
privacidad previo ni contra sistemas de terceros.

## Datos y secretos

- No se versionan correos reales, registros de auditoría ni claves de API.
- `resultados/` está ignorado por Git.
- Las claves se leen del entorno (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) y
  nunca se escriben en el código.

## Reporte de vulnerabilidades

Si encuentra un problema de seguridad, abra un aviso privado en GitHub o
contacte a la autora antes de publicarlo. Se agradece incluir una descripción,
el impacto y los pasos para reproducirlo.
