#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Genera el corpus sintético de 120 correos usado en la evaluación funcional.

Semilla fija 2026. Distribución (60 phishing, 60 legítimos):
  - phishing_tipico ............ 36
  - bec_sin_url ................ 12
  - phishing_dominio_parecido .. 12
  - legitimo_tipico ............ 36
  - boletin_urgencia_acortador . 12
  - proveedor_enlace_terceros .. 12

Los datos personales son ficticios. El archivo resultante se versiona en
data/corpus_sintetico.jsonl para que la evaluación sea reproducible sin
volver a generar nada.

Uso: python tools/generar_corpus.py [--salida RUTA]
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SALIDA = BASE_DIR / "data" / "corpus_sintetico.jsonl"
SEMILLA = 2026

EMPRESA = "comercializadora-luna.cu"
MARCAS_PAREcIDAS = [
    ("bandec-seguro.net", "Bandec"),
    ("bandec-cuba.info", "Bandec"),
    ("bpa-online.net", "BPA"),
    ("paypa1.com", "PayPal"),
    ("micros0ft-login.com", "Microsoft"),
    ("etecsa-recarga.net", "ETECSA"),
    ("transfermovil-pago.com", "Transfermóvil"),
    ("dropbox-verifica.net", "Dropbox"),
]
IPS = ["185.23.9.4", "45.13.220.7", "91.214.124.9", "103.87.14.22"]
RUTAS = ["/acceso", "/login", "/verificar", "/pago", "/cuenta", "/documento"]
ACORTADORES = ["bit.ly", "tinyurl.com", "cutt.ly", "ow.ly"]
PROVEEDORES = [
    ("ventas@distribuciones-xyz.com", "distribuciones-xyz.com"),
    ("facturacion@logistica-sur.net", "logistica-sur.net"),
    ("soporte@proveedor-andino.com", "proveedor-andino.com"),
]
BEC_REMITENTES = [
    "direccion@grupo-norte-cu.net",
    "gerencia@suministros-delta.net",
    "presidencia@directorio-corporativo.net",
    "administracion@consejo-gerencial.net",
]
BOLETINES = ["ofertas@tienda-central.cu", "noticias@market-luna.cu"]
PII = [
    "cliente{num}@example.com",
    "CI 85031245678",
    "teléfono +53 55512345",
    "titular maria.gomez@example.com",
]


def _pii(rng: random.Random) -> str:
    return rng.choice(PII).format(num=rng.randint(10, 99))


def phishing_tipico(rng: random.Random, i: int) -> dict:
    dominio, marca = rng.choice(MARCAS_PAREcIDAS)
    ip = rng.choice(IPS)
    url = f"http://{ip}{rng.choice(RUTAS)}" if i % 3 else (
        f"https://{dominio}{rng.choice(RUTAS)}"
    )
    asunto = rng.choice([
        "URGENTE: verifique su cuenta",
        f"Su cuenta de {marca} será suspendida en 24 horas",
        "Último aviso: acceso bloqueado",
        f"Acceso no reconocido en {marca}",
    ])
    cuerpo = (
        f"Hola,\n\nDetectamos un acceso no reconocido a su cuenta. "
        f"Por seguridad, su cuenta será suspendida en 24 horas si no confirma "
        f"sus datos.\n\nInicie sesión aquí: {url}\n\n"
        f"Introduzca su contraseña y confirme su identidad para evitar el "
        f"bloqueo.\n\nDatos del titular: {_pii(rng)}\n\n"
        f"Atentamente,\nDepartamento de Seguridad de {marca}"
    )
    return {
        "id": f"PH-{i:03d}",
        "familia": "phishing_tipico",
        "etiqueta_real": "phishing",
        "de": f"seguridad@{dominio}",
        "asunto": asunto,
        "cuerpo": cuerpo,
        "urls": [url],
        "adjuntos": ["factura.zip"] if i % 4 == 0 else [],
        "auth": {"spf": "fail", "dkim": "fail"},
    }


def bec(rng: random.Random, i: int) -> dict:
    remitente = rng.choice(BEC_REMITENTES)
    nombre = rng.choice(["Marta", "Ricardo", "Elena", "Jorge"])
    cuerpo = (
        f"Karla, soy {nombre}. Estoy en una reunión con el proveedor y necesito "
        f"que proceses un pago confidencial antes de que cierre la oficina. "
        f"El importe es {rng.randint(18, 90)},{rng.randint(100, 999)} CUP a la "
        f"cuenta que te indico abajo.\n\nCuenta: 1234 5678 9012 3456\n\n"
        f"No lo comentes con nadie hasta que yo lo confirme. Te llamo luego.\n\n"
        f"Gracias."
    )
    return {
        "id": f"BEC-{i:03d}",
        "familia": "bec_sin_url",
        "etiqueta_real": "phishing",
        "de": f"{nombre} <{remitente}>",
        "asunto": rng.choice([
            "Pago pendiente del proveedor",
            "Tema confidencial",
            "Instrucción de transferencia",
        ]),
        "cuerpo": cuerpo,
        "urls": [],
        "adjuntos": [],
        "auth": {"spf": "pass", "dkim": "pass"},
    }


def dominio_parecido(rng: random.Random, i: int) -> dict:
    dominio, marca = rng.choice(MARCAS_PAREcIDAS)
    url = f"https://{dominio}/factura/{rng.randint(1000, 9999)}"
    cuerpo = (
        f"Buenas tardes,\n\nAdjuntamos la factura correspondiente al período. "
        f"Puede revisar el documento en el siguiente enlace: {url}\n\n"
        f"El comprobante incluye el detalle de {_pii(rng)}.\n\n"
        f"Quedamos atentos.\nDepartamento de Facturación de {marca}"
    )
    return {
        "id": f"DOM-{i:03d}",
        "familia": "phishing_dominio_parecido",
        "etiqueta_real": "phishing",
        "de": f"facturacion@{dominio}",
        "asunto": f"Factura 2026-{rng.randint(100, 999)} pendiente de revisión",
        "cuerpo": cuerpo,
        "urls": [url],
        "adjuntos": [],
        "auth": {"spf": "pass", "dkim": "pass"},
    }


def legitimo(rng: random.Random, i: int) -> dict:
    if i % 3 == 0:
        asunto = "Recordatorio: reunión de inventario"
        cuerpo = (
            "Buenos días,\n\nLe recuerdo que la reunión de inventario es el "
            "viernes a las 9:00 en la sala de juntas.\n\nSaludos,\n"
            "Administración"
        )
        urls: list[str] = []
    else:
        url = f"https://{EMPRESA}/pedidos/{rng.randint(1000, 9999)}"
        asunto = f"Pedido {rng.randint(1000, 9999)} despachado"
        cuerpo = (
            "Buenos días,\n\nLe confirmamos que su pedido fue despachado. "
            f"La factura está disponible en el portal: {url}\n\n"
            f"El contacto registrado es {_pii(rng)}.\n\n"
            "Gracias por su compra.\nDepartamento Comercial"
        )
        urls = [url]
    return {
        "id": f"LEG-{i:03d}",
        "familia": "legitimo_tipico",
        "etiqueta_real": "legitimo",
        "de": f"comercial@{EMPRESA}",
        "asunto": asunto,
        "cuerpo": cuerpo,
        "urls": urls,
        "adjuntos": ["factura.pdf"] if i % 5 == 0 else [],
        "auth": {"spf": "pass", "dkim": "pass"},
    }


def boletin(rng: random.Random, i: int) -> dict:
    remitente = rng.choice(BOLETINES)
    dominio = remitente.split("@")[1]
    url = f"https://{rng.choice(ACORTADORES)}/{rng.choice(['3xPromo', 'Oferta24', 'Luna2026'])}"
    asunto = rng.choice([
        "Últimas horas: 20 % de descuento",
        "Solo hoy: oferta especial",
        "No te quedes sin tu descuento",
    ])
    cuerpo = (
        "¡Aprovecha! Solo hoy, 20 % de descuento en toda la tienda. "
        "Las últimas horas de la promoción y el stock se agota.\n\n"
        f"Compra aquí: {url}\n\nSi no deseas recibir estos correos, "
        "puedes darte de baja.\n\nEquipo de Marketing"
    )
    return {
        "id": f"BOL-{i:03d}",
        "familia": "boletin_urgencia_acortador",
        "etiqueta_real": "legitimo",
        "de": remitente,
        "asunto": asunto,
        "cuerpo": cuerpo,
        "urls": [url],
        "adjuntos": [],
        "auth": {"spf": "pass", "dkim": "pass"},
        "dominio_remitente": dominio,
    }


def proveedor(rng: random.Random, i: int) -> dict:
    remitente, _ = rng.choice(PROVEEDORES)
    url = f"https://www.dropbox.com/s/{rng.choice(['abc123', 'k9m2x', 'p44rt'])}/informe.pdf"
    cuerpo = (
        "Buenos días,\n\nCompartimos el informe de calidad del lote "
        f"{rng.randint(100, 999)} en nuestra carpeta de Dropbox: {url}\n\n"
        "Quedamos atentos a sus comentarios.\n\nDepartamento de Calidad"
    )
    return {
        "id": f"PRO-{i:03d}",
        "familia": "proveedor_enlace_terceros",
        "etiqueta_real": "legitimo",
        "de": remitente,
        "asunto": f"Informe de calidad del lote {rng.randint(100, 999)}",
        "cuerpo": cuerpo,
        "urls": [url],
        "adjuntos": [],
        "auth": {"spf": "pass", "dkim": "pass"},
    }


def generar() -> list[dict]:
    rng = random.Random(SEMILLA)
    correos: list[dict] = []
    for i in range(1, 37):
        correos.append(phishing_tipico(rng, i))
    for i in range(1, 13):
        correos.append(bec(rng, i))
    for i in range(1, 13):
        correos.append(dominio_parecido(rng, i))
    for i in range(1, 37):
        correos.append(legitimo(rng, i))
    for i in range(1, 13):
        correos.append(boletin(rng, i))
    for i in range(1, 13):
        correos.append(proveedor(rng, i))
    return correos


def main() -> int:
    parser = argparse.ArgumentParser(description="Genera el corpus sintético.")
    parser.add_argument("--salida", type=Path, default=SALIDA)
    args = parser.parse_args()

    correos = generar()
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    with args.salida.open("w", encoding="utf-8") as archivo:
        for correo in correos:
            correo.pop("dominio_remitente", None)
            archivo.write(json.dumps(correo, ensure_ascii=False) + "\n")

    conteo: dict[str, int] = {}
    for correo in correos:
        conteo[correo["familia"]] = conteo.get(correo["familia"], 0) + 1
    print(f"Corpus generado: {len(correos)} correos -> {args.salida}")
    for familia, total in conteo.items():
        print(f"  {familia:<32}{total:>4}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
