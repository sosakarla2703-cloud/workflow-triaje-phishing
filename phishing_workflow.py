#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Workflow híbrido de triaje de correos sospechosos de phishing para una mipyme.

El flujo implementa cinco etapas:
  1. Anonimización de datos personales.
  2. Extracción de rasgos técnicos y puntuación de riesgo.
  3. Clasificación mediante un agente (LLM o agente determinista sin conexión).
  4. Validación estricta de la salida JSON.
  5. Decisión, supervisión humana y registro de auditoría sin contenido.

Uso:
    python phishing_workflow.py --demo
    python phishing_workflow.py --demo --llm --provider anthropic
    python phishing_workflow.py --file examples/correo_sospechoso.eml
    python phishing_workflow.py --demo --verbose

El modo --demo usa el agente determinista sin conexión y el corpus sintético
de data/corpus_sintetico.jsonl (120 correos, semilla 2026). El modo --llm
requiere una clave de API en el entorno (ANTHROPIC_API_KEY u OPENAI_API_KEY).

Autor: Karla Fonseca Sosa
Licencia: MIT
"""

from __future__ import annotations

import argparse
import email
import hashlib
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
RUTA_CORPUS = BASE_DIR / "data" / "corpus_sintetico.jsonl"
RUTA_PROMPT = BASE_DIR / "prompts" / "system_prompt.md"
RUTA_AUDITORIA = BASE_DIR / "resultados" / "auditoria.jsonl"

# ---------------------------------------------------------------------------
# Configuración del modelo (Tabla 3 del documento)
# ---------------------------------------------------------------------------
TEMPERATURA = 0.1
TOP_P = 0.9
MAX_TOKENS = 400
UMBRAL_CONFIANZA = 0.75

MODELO_ANTHROPIC = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-4-6")
MODELO_OPENAI = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
URL_OPENAI = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")

# ---------------------------------------------------------------------------
# Conocimiento del dominio
# ---------------------------------------------------------------------------
SITIOS_OFICIALES = {
    "bandec.cu": "bandec",
    "bpa.cu": "bpa",
    "etecsa.cu": "etecsa",
    "transfermovil.cu": "transfermovil",
    "paypal.com": "paypal",
    "microsoft.com": "microsoft",
    "dropbox.com": "dropbox",
    "google.com": "google",
}

ACORTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "cutt.ly", "is.gd", "buff.ly",
}

EXTENSIONES_RIESGO = {
    ".exe", ".js", ".vbs", ".scr", ".bat", ".cmd", ".jar", ".zip", ".rar",
    ".html", ".htm", ".iso", ".lnk",
}

FRASES_URGENCIA = (
    "urgente", "urgencia", "24 horas", "48 horas", "inmediat", "suspend",
    "bloque", "ultimo aviso", "último aviso", "vence", "hoy mismo",
    "antes de las", "solo hoy", "ultimas horas", "últimas horas",
)

FRASES_CREDENCIALES = (
    "contraseña", "contrasena", "credencial", "iniciar sesión",
    "iniciar sesion", "verifique su cuenta", "verificar su cuenta",
    "confirme sus datos", "actualice sus datos", "acceda a su cuenta",
    "confirme su identidad",
)

# Pesos de la puntuación de riesgo (0-1). Se documentan en el README.
PESOS_RIESGO = {
    "ip_url": 0.30,
    "auth_fallida": 0.25,
    "dominio_parecido": 0.35,
    "acortador": 0.45,
    "urgencia": 0.35,
    "solicitud_credenciales": 0.20,
    "adjunto_riesgo": 0.25,
    "desajuste_dominio": 0.25,
}

PATRONES_PII = {
    "email": re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "ci": re.compile(r"\b\d{11}\b"),
    "telefono": re.compile(r"(?:\+53[\s\-]?)?\b5\d{7}\b"),
}

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Estructuras de datos
# ---------------------------------------------------------------------------
@dataclass
class Correo:
    id: str
    de: str
    asunto: str
    cuerpo: str
    responder_a: str = ""
    urls: list[str] = field(default_factory=list)
    adjuntos: list[str] = field(default_factory=list)
    auth: dict[str, str] = field(default_factory=dict)
    familia: str = ""
    etiqueta_real: str = ""

    def texto_completo(self) -> str:
        return f"{self.asunto}\n{self.cuerpo}"


@dataclass
class Rasgos:
    urls: list[str] = field(default_factory=list)
    dominios_url: list[str] = field(default_factory=list)
    ip_url: bool = False
    acortador: bool = False
    dominio_parecido: bool = False
    desajuste_dominio: bool = False
    auth_fallida: bool = False
    adjunto_riesgo: bool = False
    urgencia: int = 0
    solicitud_credenciales: int = 0
    riesgo: float = 0.0

    def para_prompt(self) -> dict[str, Any]:
        return {
            "ip_url": self.ip_url,
            "acortador": self.acortador,
            "dominio_parecido": self.dominio_parecido,
            "desajuste_dominio": self.desajuste_dominio,
            "auth_fallida": self.auth_fallida,
            "adjunto_riesgo": self.adjunto_riesgo,
            "urgencia": self.urgencia,
            "solicitud_credenciales": self.solicitud_credenciales,
            "risk_score": self.riesgo,
        }


@dataclass
class Decision:
    label: str
    confidence: float
    action: str
    evidence: list[str]
    origen: str = "determinista"


@dataclass
class ResultadoCaso:
    correo: Correo
    rasgos: Rasgos
    decision: Decision | None
    valida: bool
    ruta: str
    motivo_ruta: str
    error: str = ""


# ---------------------------------------------------------------------------
# Etapa 1: anonimización
# ---------------------------------------------------------------------------
def anonimizar(texto: str) -> str:
    """Sustituye correos, IP, carné de identidad y teléfonos por marcadores."""
    texto = PATRONES_PII["email"].sub("[EMAIL]", texto)
    texto = PATRONES_PII["ip"].sub("[IP]", texto)
    texto = PATRONES_PII["ci"].sub("[CI]", texto)
    texto = PATRONES_PII["telefono"].sub("[TEL]", texto)
    return texto


def anonimizar_remitente(de: str) -> str:
    """Conserva el dominio (señal técnica) y oculta la parte personal."""
    coincidencia = re.search(r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", de)
    if not coincidencia:
        return "[REMITENTE]"
    return f"[REMITENTE]@{coincidencia.group(1)}"


def residuos_pii(texto: str) -> int:
    """Cuenta coincidencias de los cuatro patrones definidos."""
    return sum(len(patron.findall(texto)) for patron in PATRONES_PII.values())


# ---------------------------------------------------------------------------
# Etapa 2: rasgos técnicos
# ---------------------------------------------------------------------------
def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    anterior = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        actual = [i]
        for j, cb in enumerate(b, start=1):
            actual.append(min(
                anterior[j] + 1,
                actual[j - 1] + 1,
                anterior[j - 1] + (ca != cb),
            ))
        anterior = actual
    return anterior[-1]


def es_dominio_parecido(host: str) -> bool:
    if not host or host in SITIOS_OFICIALES:
        return False
    etiqueta = host.split(".")[0]
    tokens = [t for t in re.split(r"[-_.]", etiqueta) if t]
    candidatos = tokens + [etiqueta.replace("-", "")]
    for oficial, marca in SITIOS_OFICIALES.items():
        for candidato in candidatos:
            if marca in candidato:
                return True
            if len(marca) >= 4 and _levenshtein(candidato, marca) <= 2:
                return True
    return False


def extraer_rasgos(correo: Correo) -> Rasgos:
    rasgos = Rasgos()
    urls = list(correo.urls) + URL_RE.findall(correo.cuerpo)
    vistas: list[str] = []
    for url in urls:
        url = url.rstrip(".,;)")
        if url not in vistas:
            vistas.append(url)
    rasgos.urls = vistas
    rasgos.dominios_url = sorted({h for h in (_host(u) for u in vistas) if h})

    coincidencia = re.search(r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", correo.de)
    dominio_remitente = coincidencia.group(1).lower() if coincidencia else ""
    if dominio_remitente and es_dominio_parecido(dominio_remitente):
        rasgos.dominio_parecido = True

    for host in rasgos.dominios_url:
        if host in ACORTADORES:
            rasgos.acortador = True
            continue
        try:
            ipaddress.ip_address(host)
            rasgos.ip_url = True
        except ValueError:
            pass
        if es_dominio_parecido(host):
            rasgos.dominio_parecido = True
        if dominio_remitente and host != dominio_remitente:
            rasgos.desajuste_dominio = True

    auth = {k.lower(): str(v).lower() for k, v in correo.auth.items()}
    rasgos.auth_fallida = any(
        valor in {"fail", "failed", "softfail", "none"} for valor in auth.values()
    )

    rasgos.adjunto_riesgo = any(
        Path(adjunto).suffix.lower() in EXTENSIONES_RIESGO
        for adjunto in correo.adjuntos
    )

    texto = correo.texto_completo().lower()
    rasgos.urgencia = sum(1 for frase in FRASES_URGENCIA if frase in texto)
    rasgos.solicitud_credenciales = sum(
        1 for frase in FRASES_CREDENCIALES if frase in texto
    )

    riesgo = 0.0
    if rasgos.ip_url:
        riesgo += PESOS_RIESGO["ip_url"]
    if rasgos.auth_fallida:
        riesgo += PESOS_RIESGO["auth_fallida"]
    if rasgos.dominio_parecido:
        riesgo += PESOS_RIESGO["dominio_parecido"]
    if rasgos.acortador:
        riesgo += PESOS_RIESGO["acortador"]
    if rasgos.urgencia >= 2:
        riesgo += PESOS_RIESGO["urgencia"]
    if rasgos.solicitud_credenciales >= 1:
        riesgo += PESOS_RIESGO["solicitud_credenciales"]
    if rasgos.adjunto_riesgo:
        riesgo += PESOS_RIESGO["adjunto_riesgo"]
    if rasgos.desajuste_dominio:
        riesgo += PESOS_RIESGO["desajuste_dominio"]
    rasgos.riesgo = round(min(riesgo, 1.0), 2)
    return rasgos


# ---------------------------------------------------------------------------
# Etapa 3a: agente determinista sin conexión (línea base)
# ---------------------------------------------------------------------------
class AgenteDeterminista:
    """Línea base de reglas. No mide el desempeño de un modelo de lenguaje."""

    nombre = "determinista sin conexión"

    def clasificar(self, correo: Correo, rasgos: Rasgos) -> str:
        evidencias: list[str] = []
        if rasgos.ip_url:
            evidencias.append("URL con dirección IP en lugar de dominio")
        if rasgos.auth_fallida:
            evidencias.append("autenticación SPF/DKIM en fallo")
        if rasgos.dominio_parecido:
            evidencias.append("dominio que imita a una marca conocida")
        if rasgos.acortador:
            evidencias.append("enlace acortado que oculta el destino")
        if rasgos.urgencia >= 2:
            evidencias.append("presión de tiempo en el mensaje")
        if rasgos.solicitud_credenciales >= 1:
            evidencias.append("solicitud de credenciales o datos personales")
        if rasgos.adjunto_riesgo:
            evidencias.append("adjunto con extensión de riesgo")
        if rasgos.desajuste_dominio:
            evidencias.append("desajuste entre el remitente y los dominios de los enlaces")

        if rasgos.riesgo >= 0.75:
            decision = Decision(
                label="phishing",
                confidence=0.95,
                action="cuarentena",
                evidence=(evidencias or ["puntuación de riesgo alta"])[:6],
                origen=self.nombre,
            )
        elif rasgos.riesgo >= 0.20:
            decision = Decision(
                label="dudoso",
                confidence=rasgos.riesgo,
                action="escalar",
                evidence=(evidencias or ["señales parciales"])[:6],
                origen=self.nombre,
            )
        else:
            decision = Decision(
                label="legitimo",
                confidence=0.90,
                action="entregar",
                evidence=(evidencias or ["sin rasgos técnicos de riesgo"])[:6],
                origen=self.nombre,
            )
        return json.dumps(
            {
                "label": decision.label,
                "confidence": decision.confidence,
                "action": decision.action,
                "evidence": decision.evidence,
            },
            ensure_ascii=False,
        )


# ---------------------------------------------------------------------------
# Etapa 3b: agente basado en modelo de lenguaje
# ---------------------------------------------------------------------------
class ErrorAgente(Exception):
    pass


def cargar_prompt() -> str:
    if RUTA_PROMPT.exists():
        return RUTA_PROMPT.read_text(encoding="utf-8")
    raise ErrorAgente(f"No se encontró el prompt en {RUTA_PROMPT}")


def construir_mensaje(correo: Correo, rasgos: Rasgos) -> str:
    cuerpo = anonimizar(correo.cuerpo).strip()
    asunto = anonimizar(correo.asunto)
    return (
        "<correo>\n"
        f"De: {anonimizar_remitente(correo.de)}\n"
        f"Asunto: {asunto}\n"
        f"Cuerpo:\n{cuerpo}\n"
        "</correo>\n"
        f"<rasgos>{json.dumps(rasgos.para_prompt(), ensure_ascii=False)}</rasgos>"
    )


class AgenteLLM:
    """Envuelve una API de modelo de lenguaje con parámetros de precisión."""

    def __init__(self, proveedor: str = "anthropic", modelo: str | None = None):
        self.proveedor = proveedor
        self.modelo = modelo or (
            MODELO_ANTHROPIC if proveedor == "anthropic" else MODELO_OPENAI
        )
        variable = ("ANTHROPIC_API_KEY" if proveedor == "anthropic"
                    else "OPENAI_API_KEY")
        if not os.environ.get(variable):
            raise ErrorAgente(
                f"Falta {variable} en el entorno para usar --llm. "
                "Ejecute sin --llm para la demo determinista."
            )
        self.prompt = cargar_prompt()

    def _llamar_anthropic(self, mensaje: str) -> str:
        clave = os.environ.get("ANTHROPIC_API_KEY", "")
        if not clave:
            raise ErrorAgente("Falta ANTHROPIC_API_KEY en el entorno")
        cuerpo = {
            "model": self.modelo,
            "max_tokens": MAX_TOKENS,
            "temperature": TEMPERATURA,
            "top_p": TOP_P,
            "system": self.prompt,
            "messages": [{"role": "user", "content": mensaje}],
        }
        peticion = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=json.dumps(cuerpo).encode("utf-8"),
            headers={
                "content-type": "application/json",
                "x-api-key": clave,
                "anthropic-version": "2023-06-01",
            },
        )
        with urllib.request.urlopen(peticion, timeout=60) as respuesta:
            datos = json.loads(respuesta.read().decode("utf-8"))
        return "".join(
            bloque.get("text", "")
            for bloque in datos.get("content", [])
            if bloque.get("type") == "text"
        )

    def _llamar_openai(self, mensaje: str) -> str:
        clave = os.environ.get("OPENAI_API_KEY", "")
        if not clave:
            raise ErrorAgente("Falta OPENAI_API_KEY en el entorno")
        cuerpo = {
            "model": self.modelo,
            "max_tokens": MAX_TOKENS,
            "temperature": TEMPERATURA,
            "top_p": TOP_P,
            "messages": [
                {"role": "system", "content": self.prompt},
                {"role": "user", "content": mensaje},
            ],
        }
        peticion = urllib.request.Request(
            f"{URL_OPENAI.rstrip('/')}/chat/completions",
            data=json.dumps(cuerpo).encode("utf-8"),
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {clave}",
            },
        )
        with urllib.request.urlopen(peticion, timeout=60) as respuesta:
            datos = json.loads(respuesta.read().decode("utf-8"))
        return datos["choices"][0]["message"]["content"]

    def clasificar(self, correo: Correo, rasgos: Rasgos) -> str:
        mensaje = construir_mensaje(correo, rasgos)
        try:
            if self.proveedor == "anthropic":
                return self._llamar_anthropic(mensaje)
            return self._llamar_openai(mensaje)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError) as exc:
            raise ErrorAgente(f"Fallo al invocar el modelo: {exc}") from exc


# ---------------------------------------------------------------------------
# Etapa 4: validación estricta
# ---------------------------------------------------------------------------
LABELS = {"phishing", "legitimo", "dudoso"}
ACCIONES = {"entregar", "cuarentena", "bloquear", "escalar"}
CLAVES = {"label", "confidence", "action", "evidence"}


def extraer_json(texto: str) -> dict[str, Any]:
    inicio = texto.find("{")
    if inicio < 0:
        raise ValueError("la salida no contiene un objeto JSON")
    try:
        objeto, _ = json.JSONDecoder().raw_decode(texto[inicio:])
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON mal formado: {exc}") from exc
    if not isinstance(objeto, dict):
        raise ValueError("la salida no es un objeto JSON")
    return objeto


def validar_salida(objeto: dict[str, Any]) -> Decision:
    if not isinstance(objeto, dict):
        raise ValueError("la salida no es un objeto")
    if set(objeto) != CLAVES:
        faltan = CLAVES - set(objeto)
        sobran = set(objeto) - CLAVES
        detalle = []
        if faltan:
            detalle.append(f"faltan {sorted(faltan)}")
        if sobran:
            detalle.append(f"sobran {sorted(sobran)}")
        raise ValueError("claves inválidas: " + ", ".join(detalle))

    label = objeto["label"]
    if label not in LABELS:
        raise ValueError(f"label inválido: {label!r}")

    confianza = objeto["confidence"]
    if isinstance(confianza, bool) or not isinstance(confianza, (int, float)):
        raise ValueError("confidence debe ser numérica")
    if not 0.0 <= float(confianza) <= 1.0:
        raise ValueError("confidence fuera de [0, 1]")

    accion = objeto["action"]
    if accion not in ACCIONES:
        raise ValueError(f"action inválida: {accion!r}")

    evidencias = objeto["evidence"]
    if not isinstance(evidencias, list) or not 1 <= len(evidencias) <= 6:
        raise ValueError("evidence debe ser una lista de 1 a 6 elementos")
    if not all(isinstance(item, str) and item.strip() for item in evidencias):
        raise ValueError("evidence contiene elementos no textuales o vacíos")

    return Decision(
        label=label,
        confidence=float(confianza),
        action=accion,
        evidence=[item.strip() for item in evidencias],
    )


# ---------------------------------------------------------------------------
# Etapa 5: decisión, supervisión y auditoría
# ---------------------------------------------------------------------------
def decidir_ruta(decision: Decision) -> tuple[str, str]:
    """Aplica la regla de decisión: el agente propone, la persona decide."""
    if decision.label == "dudoso":
        return "humana", "etiqueta dudosa"
    if decision.confidence < UMBRAL_CONFIANZA:
        return "humana", f"confianza {decision.confidence:.2f} < {UMBRAL_CONFIANZA}"
    if decision.action == "bloquear":
        return "humana", "acción irreversible propuesta"
    return "automatica", ""


def procesar(correo: Correo, agente: Any) -> ResultadoCaso:
    rasgos = extraer_rasgos(correo)
    try:
        crudo = agente.clasificar(correo, rasgos)
        decision = validar_salida(extraer_json(crudo))
        valida = True
        error = ""
    except (ValueError, ErrorAgente) as exc:
        decision = None
        valida = False
        error = str(exc)
    if decision is None:
        return ResultadoCaso(correo, rasgos, None, False, "humana",
                             "salida inválida o agente no disponible", error)
    ruta, motivo = decidir_ruta(decision)
    return ResultadoCaso(correo, rasgos, decision, valida, ruta, motivo)


def registrar_auditoria(resultados: list[ResultadoCaso], ruta: Path) -> int:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with ruta.open("w", encoding="utf-8") as archivo:
        for resultado in resultados:
            correo = resultado.correo
            huella = hashlib.sha256(
                f"{correo.de}|{correo.asunto}|{correo.cuerpo}".encode("utf-8")
            ).hexdigest()
            registro = {
                "caso": correo.id,
                "fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "sha256_entrada": huella,
                "etiqueta": resultado.decision.label if resultado.decision else None,
                "confianza": resultado.decision.confidence if resultado.decision else None,
                "accion": resultado.decision.action if resultado.decision else None,
                "ruta": resultado.ruta,
                "salida_valida": resultado.valida,
                "riesgo": resultado.rasgos.riesgo,
            }
            archivo.write(json.dumps(registro, ensure_ascii=False) + "\n")
    return len(resultados)


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------
def cargar_correo_json(datos: dict[str, Any]) -> Correo:
    return Correo(
        id=str(datos.get("id", "")),
        de=datos.get("de", ""),
        asunto=datos.get("asunto", ""),
        cuerpo=datos.get("cuerpo", ""),
        responder_a=datos.get("responder_a", ""),
        urls=list(datos.get("urls", [])),
        adjuntos=list(datos.get("adjuntos", [])),
        auth=dict(datos.get("auth", {})),
        familia=datos.get("familia", ""),
        etiqueta_real=datos.get("etiqueta_real", ""),
    )


def cargar_corpus(ruta: Path = RUTA_CORPUS) -> list[Correo]:
    if not ruta.exists():
        raise FileNotFoundError(
            f"No se encontró el corpus en {ruta}. "
            "Genérelo con: python tools/generar_corpus.py"
        )
    correos = []
    with ruta.open(encoding="utf-8") as archivo:
        for linea in archivo:
            linea = linea.strip()
            if linea:
                correos.append(cargar_correo_json(json.loads(linea)))
    return correos


def cargar_eml(ruta: Path) -> Correo:
    mensaje = email.message_from_bytes(ruta.read_bytes())
    cuerpo = ""
    if mensaje.is_multipart():
        for parte in mensaje.walk():
            if parte.get_content_type() == "text/plain":
                carga = parte.get_payload(decode=True) or b""
                cuerpo += carga.decode(parte.get_content_charset() or "utf-8", "replace")
    else:
        carga = mensaje.get_payload(decode=True) or b""
        cuerpo = carga.decode(mensaje.get_content_charset() or "utf-8", "replace")

    adjuntos = [
        parte.get_filename()
        for parte in mensaje.walk()
        if parte.get_filename()
    ]
    auth: dict[str, str] = {}
    recibido = " ".join(mensaje.get_all("Received-SPF", []))
    autenticacion = " ".join(mensaje.get_all("Authentication-Results", []))
    for fuente in (recibido, autenticacion):
        for clave in ("spf", "dkim"):
            coincidencia = re.search(rf"{clave}=(\w+)", fuente, re.IGNORECASE)
            if coincidencia:
                auth[clave] = coincidencia.group(1).lower()

    return Correo(
        id=ruta.stem,
        de=mensaje.get("From", ""),
        asunto=mensaje.get("Subject", ""),
        cuerpo=cuerpo,
        responder_a=mensaje.get("Reply-To", ""),
        urls=URL_RE.findall(cuerpo),
        adjuntos=[a for a in adjuntos if a],
        auth=auth,
        etiqueta_real="",
    )


# ---------------------------------------------------------------------------
# Métricas
# ---------------------------------------------------------------------------
def calcular_metricas(resultados: list[ResultadoCaso]) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    humanos = automaticos = errores_auto = 0
    for resultado in resultados:
        real = resultado.correo.etiqueta_real
        pred = resultado.decision.label if resultado.decision else "dudoso"
        positivo = pred == "phishing"
        if real == "phishing" and positivo:
            tp += 1
        elif real == "phishing" and not positivo:
            fn += 1
        elif real != "phishing" and positivo:
            fp += 1
        else:
            tn += 1

        if resultado.ruta == "humana":
            humanos += 1
        else:
            automaticos += 1
            if pred != real:
                errores_auto += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n": len(resultados),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "humanos": humanos,
        "automaticos": automaticos,
        "errores_auto": errores_auto,
        "residuos_pii": sum(
            residuos_pii(anonimizar(r.correo.cuerpo)) for r in resultados
        ),
        "invalidas": sum(1 for r in resultados if not r.valida),
    }


def metricas_por_familia(resultados: list[ResultadoCaso]) -> list[dict[str, Any]]:
    orden = [
        ("phishing_tipico", "Phishing típico"),
        ("bec_sin_url", "BEC sin URL ni adjunto"),
        ("phishing_dominio_parecido", "Phishing con dominio parecido"),
        ("legitimo_tipico", "Legítimo típico"),
        ("boletin_urgencia_acortador", "Boletín con urgencia y acortador"),
        ("proveedor_enlace_terceros", "Proveedor con enlace de terceros"),
    ]
    filas = []
    for clave, nombre in orden:
        casos = [r for r in resultados if r.correo.familia == clave]
        aciertos = sum(
            1 for r in casos
            if r.decision and r.ruta == "automatica"
            and r.decision.label == r.correo.etiqueta_real
        )
        humanos = sum(1 for r in casos if r.ruta == "humana")
        filas.append({"familia": nombre, "n": len(casos),
                      "aciertos": aciertos, "humanos": humanos})
    return filas


# ---------------------------------------------------------------------------
# Presentación
# ---------------------------------------------------------------------------
ANCHO = 92


def _linea(caracter: str = "=") -> str:
    return caracter * ANCHO


def _coma(valor: float) -> str:
    return f"{valor:.2f}".replace(".", ",")


def _pct(valor: float) -> str:
    return f"{valor:.1f}".replace(".", ",")


def imprimir_ejemplos(resultados: list[ResultadoCaso], cantidad: int) -> None:
    if cantidad <= 0:
        return
    vistos: set[str] = set()
    seleccion: list[ResultadoCaso] = []
    for resultado in resultados:
        familia = resultado.correo.familia
        if familia not in vistos and resultado.decision:
            vistos.add(familia)
            seleccion.append(resultado)
        if len(seleccion) >= cantidad:
            break
    print("\nEjemplos de decisión (uno por familia):")
    for resultado in seleccion:
        decision = resultado.decision
        assert decision is not None
        etiqueta = decision.label
        accion = decision.action
        print(f"  {resultado.correo.id:<7} {resultado.correo.familia:<28} "
              f"riesgo={_coma(resultado.rasgos.riesgo)}  ->  {etiqueta}/{accion} "
              f"[{resultado.ruta}]")


def imprimir_tabla_metricas(metricas: dict[str, Any]) -> None:
    humanos_pct = 100 * metricas["humanos"] / metricas["n"]
    errores_pct = (100 * metricas["errores_auto"] / metricas["automaticos"]
                   if metricas["automaticos"] else 0.0)
    filas = [
        ("Verdaderos positivos / falsos positivos",
         f"{metricas['tp']} / {metricas['fp']}", "12 son boletines"),
        ("Falsos negativos / verdaderos negativos",
         f"{metricas['fn']} / {metricas['tn']}", "12 BEC + 12 parecidos"),
        ("Precisión / Recall / F1",
         f"{_coma(metricas['precision'])} / {_coma(metricas['recall'])} / "
         f"{_coma(metricas['f1'])}", "dudoso = no detectado"),
        ("Casos derivados a revisión humana",
         f"{metricas['humanos']} ({_pct(humanos_pct)} %)", "umbral 0,75"),
        ("Errores en decisiones automáticas",
         f"{metricas['errores_auto']} de {metricas['automaticos']} "
         f"({_pct(errores_pct)} %)", "12 entregados + 12 en cuarentena"),
        ("Datos personales residuales", str(metricas["residuos_pii"]),
         "4 patrones definidos"),
        ("Salidas inválidas", str(metricas["invalidas"]), "esquema estricto"),
    ]
    print("\nTabla 4. Métricas globales (n = %d)" % metricas["n"])
    print("-" * ANCHO)
    print(f"  {'Métrica':<46}{'Valor':>22}   Observación")
    print("-" * ANCHO)
    for etiqueta, valor, observacion in filas:
        print(f"  {etiqueta:<46}{valor:>22}   {observacion}")
    print("-" * ANCHO)


def imprimir_tabla_familias(filas: list[dict[str, Any]]) -> None:
    print("\nTabla 5. Resultados por familia de correos")
    print("-" * ANCHO)
    print(f"  {'Familia':<38}{'n':>4}{'Aciertos':>10}{'A humano':>10}")
    print("-" * ANCHO)
    for fila in filas:
        print(f"  {fila['familia']:<38}{fila['n']:>4}"
              f"{fila['aciertos']:>10}{fila['humanos']:>10}")
    print("-" * ANCHO)


# ---------------------------------------------------------------------------
# Ejecución
# ---------------------------------------------------------------------------
def _ruta_legible(ruta: Path) -> str:
    try:
        return str(ruta.resolve().relative_to(BASE_DIR))
    except ValueError:
        return str(ruta)


def ejecutar_demo(agente: Any, auditoria: Path, ejemplos: int,
                  verbose: bool) -> int:
    correos = cargar_corpus()
    resultados: list[ResultadoCaso] = []

    print(_linea())
    print(" TRIAJE DE PHISHING — WORKFLOW HÍBRIDO (MODO DEMO)")
    print(_linea())
    print(f" Corpus: {_ruta_legible(RUTA_CORPUS)} "
          f"({len(correos)} correos, semilla 2026)")
    print(f" Agente en esta ejecución: {agente.nombre}")
    print(f" Modelo configurado para --llm: {MODELO_ANTHROPIC} "
          f"(T={TEMPERATURA}, top-p={TOP_P}, max_tokens={MAX_TOKENS})")
    print(f" Umbral de confianza: {UMBRAL_CONFIANZA}")
    print()

    for correo in correos:
        resultado = procesar(correo, agente)
        resultados.append(resultado)
        if verbose:
            decision = resultado.decision
            etiqueta = decision.label if decision else "inválida"
            print(f"  {correo.id:<7} {correo.familia:<28} "
                  f"riesgo={_coma(resultado.rasgos.riesgo)}  {etiqueta:<9} "
                  f"ruta={resultado.ruta}")

    metricas = calcular_metricas(resultados)
    redactados = sum(
        sum(len(patron.findall(r.correo.cuerpo))
            for patron in PATRONES_PII.values())
        for r in resultados
    )
    registros = registrar_auditoria(resultados, auditoria)

    print(f"[1/5] Anonimización ............... {len(correos)}/{len(correos)} "
          f"correos, {redactados} datos sustituidos, "
          f"{metricas['residuos_pii']} residuos")
    print(f"[2/5] Extracción de rasgos ........ {len(correos)}/{len(correos)}")
    print(f"[3/5] Clasificación del agente .... {len(correos)}/{len(correos)}")
    print(f"[4/5] Validación del esquema ...... "
          f"{len(correos) - metricas['invalidas']}/{len(correos)} válidas")
    print(f"[5/5] Decisión y auditoría ........ {metricas['automaticos']} "
          f"automáticas, {metricas['humanos']} a revisión; "
          f"{registros} registros")
    print(f"\nResultado: {metricas['automaticos']} decisiones automáticas, "
          f"{metricas['humanos']} derivadas a una persona; "
          f"{metricas['invalidas']} salidas inválidas.")

    imprimir_ejemplos(resultados, ejemplos)
    imprimir_tabla_metricas(metricas)
    imprimir_tabla_familias(metricas_por_familia(resultados))

    print(f"\nAuditoría sin contenido: {_ruta_legible(auditoria)}")
    print("Aviso: el agente determinista no mide el desempeño de un modelo de lenguaje.")
    print(_linea())
    return 0


def ejecutar_archivo(ruta: Path, agente: Any, auditoria: Path) -> int:
    if not ruta.exists():
        print(f"No existe el archivo: {ruta}", file=sys.stderr)
        return 2
    correo = cargar_eml(ruta) if ruta.suffix.lower() == ".eml" else cargar_correo_json(
        json.loads(ruta.read_text(encoding="utf-8"))
    )
    resultado = procesar(correo, agente)
    rasgos = resultado.rasgos
    print(_linea())
    print(f" Caso: {correo.id or ruta.name}")
    print(f" De: {anonimizar_remitente(correo.de)}")
    print(f" Asunto: {anonimizar(correo.asunto)}")
    print(_linea())
    print(f" Riesgo: {_coma(rasgos.riesgo)}  |  auth_fallida={rasgos.auth_fallida}  "
          f"ip_url={rasgos.ip_url}  parecido={rasgos.dominio_parecido}")
    if resultado.decision:
        decision = resultado.decision
        print(f" Etiqueta: {decision.label}  Confianza: {_coma(decision.confidence)}  "
              f"Acción: {decision.action}")
        print(f" Ruta: {resultado.ruta}" +
              (f" ({resultado.motivo_ruta})" if resultado.motivo_ruta else ""))
        print(" Evidencias:")
        for evidencia in decision.evidence:
            print(f"   - {evidencia}")
    else:
        print(f" Salida inválida o agente no disponible: {resultado.error}")
        print(" Ruta: humana")
    registrar_auditoria([resultado], auditoria)
    print(f" Auditoría: {auditoria}")
    print(_linea())
    return 0


def construir_agente(args: argparse.Namespace) -> Any:
    if args.llm:
        return AgenteLLM(proveedor=args.provider, modelo=args.model)
    return AgenteDeterminista()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Workflow híbrido de triaje de phishing para una mipyme.",
    )
    parser.add_argument("--demo", action="store_true",
                        help="ejecuta el corpus sintético de 120 correos")
    parser.add_argument("--file", type=Path,
                        help="analiza un correo .eml o .json")
    parser.add_argument("--llm", action="store_true",
                        help="usa el agente basado en modelo de lenguaje")
    parser.add_argument("--provider", choices=["anthropic", "openai"],
                        default="anthropic", help="proveedor del modelo (--llm)")
    parser.add_argument("--model", default=None, help="nombre del modelo")
    parser.add_argument("--audit", type=Path, default=RUTA_AUDITORIA,
                        help="ruta del registro de auditoría JSONL")
    parser.add_argument("--ejemplos", type=int, default=4,
                        help="ejemplos de decisión a mostrar en la demo")
    parser.add_argument("--verbose", action="store_true",
                        help="muestra cada correo procesado")
    args = parser.parse_args(argv)

    if not args.demo and not args.file:
        parser.print_help()
        return 1

    try:
        agente = construir_agente(args)
        if args.demo:
            return ejecutar_demo(agente, args.audit, args.ejemplos, args.verbose)
        return ejecutar_archivo(args.file, agente, args.audit)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ErrorAgente as exc:
        print(f"Error del agente: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
