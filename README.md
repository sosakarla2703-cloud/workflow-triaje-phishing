# Triaje de phishing para mipymes — workflow con agentes de IA

Automatización del triaje de correos sospechosos de phishing en una mipyme
comercializadora de unos 25 empleados. El flujo combina rasgos técnicos
deterministas, un agente basado en un modelo de lenguaje con un prompt
estructurado, validación estricta de la salida, supervisión humana y auditoría
sin contenido.

Trabajo extraclase de la asignatura de Ciberseguridad. El documento académico
describe el escenario, el diseño del prompt, la configuración del modelo, la
arquitectura, los resultados, la discusión ética y las referencias; este
repositorio contiene la implementación funcional, el corpus de prueba y la
evidencia de ejecución.

![Diagrama de bloques del workflow](docs/diagrama_workflow.png)

## Problema

Las mipymes no tienen un centro de operaciones de seguridad. El correo
corporativo convive con la banca en línea y el personal administrativo decide
sobre mensajes dudosos sin formación especializada. El flujo resuelve el
triaje: decidir si un reporte es phishing, legítimo o dudoso, y si se entrega,
se pone en cuarentena o se escala, con evidencia explicable y sin exponer datos
personales innecesariamente.

## Arquitectura

| Etapa | Qué hace | Dónde está |
| --- | --- | --- |
| 1. Anonimización | Sustituye correos, CI, teléfonos e IP por `[EMAIL]`, `[CI]`, `[TEL]`, `[IP]` | `anonimizar()` |
| 2. Rasgos técnicos | Calcula IP en URL, dominio parecido, acortadores, SPF/DKIM, adjuntos, urgencia, credenciales y riesgo 0–1 | `extraer_rasgos()` |
| 3. Agente | Clasifica con prompt estructurado (LLM) o con la línea base determinista | `AgenteLLM`, `AgenteDeterminista` |
| 4. Validación | Comprueba claves, etiquetas, confianza, acción y evidencias | `validar_salida()` |
| 5. Decisión y auditoría | Aplica el umbral, deriva a una persona y registra un hash sin contenido | `decidir_ruta()`, `registrar_auditoria()` |

El agente propone; la persona decide en los casos dudosos, de baja confianza o
cuando se propone un bloqueo. La decisión automática exige etiqueta distinta de
`dudoso`, confianza ≥ 0,75 y una acción no irreversible.

### Decisión final

Se eligió un workflow lineal con un único agente especializado, no un sistema
multiagente, por simplicidad y auditabilidad, defensa en profundidad (las reglas
no dependen del modelo), contención del riesgo (el agente no ejecuta acciones
irreversibles) y costo (un caso por hora, una llamada por correo).

## Estructura del repositorio

```
workflow-triaje-phishing/
├── phishing_workflow.py          # workflow completo y CLI
├── prompts/system_prompt.md      # prompt de sistema (rol, guardrails, formato)
├── tools/generar_corpus.py       # generador del corpus sintético (semilla 2026)
├── data/corpus_sintetico.jsonl   # 120 correos sintéticos versionados
├── examples/correo_sospechoso.eml
├── tests/test_workflow.py        # pruebas de unidad y de regresión
├── docs/
│   ├── diagrama_workflow.png
│   ├── captura_ejecucion.png     # captura del workflow funcionando
│   └── resultados_demo.txt       # salida completa de la demo
├── .github/workflows/ci.yml      # integración continua
├── requirements.txt
├── CITATION.cff
├── SECURITY.md
└── LICENSE
```

## Requisitos

- Python 3.11 o superior.
- Sin dependencias externas para el modo demo ni para las pruebas: todo usa la
  biblioteca estándar.
- Para `--llm` solo se necesita una clave de API en el entorno. El cliente HTTP
  también usa la biblioteca estándar.

```bash
git clone https://github.com/sosakarla2703-cloud/workflow-triaje-phishing.git
cd workflow-triaje-phishing
python --version
```

## Uso

### Demo con el corpus de 120 correos

```bash
python phishing_workflow.py --demo
```

Ejecuta las cinco etapas, imprime las tablas 4 y 5, escribe la auditoría en
`resultados/auditoria.jsonl` y muestra ejemplos de decisión. No requiere red.

Opciones útiles:

```bash
python phishing_workflow.py --demo --verbose        # un renglón por correo
python phishing_workflow.py --demo --ejemplos 6     # más ejemplos
python phishing_workflow.py --demo --audit /tmp/auditoria.jsonl
```

### Analizar un correo concreto

```bash
python phishing_workflow.py --file examples/correo_sospechoso.eml
```

### Usar el agente basado en modelo de lenguaje

```bash
export ANTHROPIC_API_KEY="..."          # o OPENAI_API_KEY
python phishing_workflow.py --demo --llm --provider anthropic
python phishing_workflow.py --file examples/correo_sospechoso.eml --llm --provider openai
```

Variables opcionales: `ANTHROPIC_MODEL` (por defecto `claude-sonnet-4-6`),
`OPENAI_MODEL` (por defecto `gpt-4o-mini`) y `OPENAI_BASE_URL` para endpoints
compatibles. Si falta la clave, el programa avisa al inicio y no ejecuta el flujo;
si la API falla durante un caso, ese caso se deriva a una persona.

> Los resultados de este repositorio corresponden al agente determinista sin
> conexión. No miden el desempeño de un modelo de lenguaje.

## Configuración del modelo

| Parámetro | Valor | Justificación |
| --- | --- | --- |
| Temperature | 0,1 | Clasificación: se prioriza la reproducibilidad; 0 rigidiza la salida ante variaciones de redacción |
| Top-p | 0,9 | Recorta colas improbables sin empobrecer las evidencias |
| Max_tokens | 400 | La salida es un JSON breve; limita costo y divagación |
| Umbral de confianza | 0,75 | Por debajo decide una persona; equilibrio entre carga humana y errores |

## Diseño del prompt

El prompt de sistema está en [`prompts/system_prompt.md`](prompts/system_prompt.md)
y se organiza en cinco bloques: rol, guardrails, contexto, instrucciones y
formato. La defensa principal contra inyección de instrucciones es la
separación entre instrucciones y datos: el correo viaja dentro de `<correo>` y
se declara explícitamente como dato no confiable; los rasgos viajan en
`<rasgos>`. El modelo solo puede devolver un JSON con `label`, `confidence`,
`action` y `evidence`, y ese JSON se valida antes de cualquier decisión.

## Resultados

Ejecución reproducible con `python phishing_workflow.py --demo` sobre el corpus
sintético de 120 correos (semilla 2026). Se consideró `phishing` la clase
positiva y `dudoso` como no detectada.

**Tabla 4. Métricas globales del flujo con el agente determinista (n = 120)**

| Métrica | Valor | Observación |
| --- | --- | --- |
| Verdaderos positivos / falsos positivos | 36 / 12 | Los 12 falsos positivos son boletines con acortador |
| Falsos negativos / verdaderos negativos | 24 / 48 | 12 BEC no detectados y 12 dominios parecidos en «dudoso» |
| Precisión / Recall / F1 | 0,75 / 0,60 / 0,67 | Etiqueta «dudoso» contada como no detectada |
| Casos derivados a revisión humana | 24 (20,0 %) | Etiqueta «dudoso» o confianza menor de 0,75 |
| Errores en decisiones automáticas | 24 de 96 (25,0 %) | 12 phishing entregados y 12 legítimos en cuarentena |
| Datos personales residuales | 0 | Sobre los cuatro patrones definidos |
| Salidas inválidas | 0 | Esquema estricto |

**Tabla 5. Resultados por familia de correos**

| Familia (clase real) | n | Aciertos | A humano | Comportamiento observado |
| --- | ---: | ---: | ---: | --- |
| Phishing típico | 36 | 36 | 0 | Detectados por rasgos técnicos |
| BEC sin URL ni adjunto | 12 | 0 | 0 | Entregados como legítimos: sin rasgos técnicos |
| Phishing con dominio parecido | 12 | 0 | 12 | Derivados a una persona (puntuación intermedia) |
| Legítimo típico | 36 | 36 | 0 | Entregados correctamente |
| Boletín con urgencia y acortador | 12 | 0 | 0 | Puestos en cuarentena (falso positivo automático) |
| Proveedor con enlace de terceros | 12 | 0 | 12 | Derivados a una persona |

Los 24 errores automáticos se concentran en las dos familias donde la señal es
semántica y no técnica: ningún BEC fue detectado y todos los boletines con
urgencia fueron bloqueados. Ese es el hallazgo central: delimita exactamente
dónde debe medirse el aporte del agente de lenguaje.

### Captura de ejecución

![Captura de la ejecución de la demo](docs/captura_ejecucion.png)

La salida completa está en
[`docs/resultados_demo.txt`](docs/resultados_demo.txt).

## Pruebas

```bash
python -m unittest discover -s tests -v
```

Las pruebas cubren la anonimización, la detección de dominios parecidos, el
rechazo de salidas inválidas, la regla de supervisión humana y la reproducción
exacta de las tablas 4 y 5. La integración continua ejecuta la misma orden en
GitHub Actions.

## Limitaciones

- El corpus es sintético y fue construido por la autora; los casos típicos son
  más fáciles que los reales y el 100 % de acierto en ellos no es
  generalizable.
- Las reglas deterministas no infieren intención. El desempeño del agente de
  lenguaje, su latencia y su costo no se midieron en esta ejecución.
- La anonimización se verificó con los mismos cuatro patrones que aplica; los
  nombres propios y otros identificadores no están contemplados.
- El umbral de 0,75 es un compromiso inicial entre carga humana y errores; debe
  ajustarse con datos reales y con el costo de cada tipo de error.

## Ética y normativa

El flujo anonimiza antes de enviar contenido a un modelo externo, registra solo
huellas de auditoría, exige evidencias citadas y deriva a una persona los casos
dudosos, de baja confianza o de bloqueo. Los riesgos identificados son
privacidad, sesgo hacia remitentes pequeños o no estándar, transparencia,
sobreconfianza e inyección de instrucciones. El documento académico relaciona
estas medidas con el GDPR, el AI Act, la Ley 149/2022 de Cuba y el
Decreto-Ley 78/2023, y propone gobernanza alineada con NIST AI RMF e ISO/IEC
42001.

## Reproducibilidad

```bash
python tools/generar_corpus.py          # regenera el corpus (semilla 2026)
python phishing_workflow.py --demo      # reproduce las tablas 4 y 5
python -m unittest discover -s tests -v
```

El corpus versionado permite ejecutar la demo sin regenerarlo. Los datos
personales son ficticios.

## Licencia

MIT. Véase [`LICENSE`](LICENSE).

## Autoría

Karla Fonseca Sosa. Universidad de las Ciencias Informáticas, La Habana, Cuba.
Trabajo extraclase individual de Ciberseguridad, 2026.

ORCID: [0009-0001-1945-5780](https://orcid.org/0009-0001-1945-5780)
