"""HTTP Security Headers Auditor.

Scans the HTTP response headers of a given URL and scores them against
OWASP secure headers best practices, reporting missing or misconfigured
protections.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from dataclasses import dataclass, field
from typing import Any

import requests

logger = logging.getLogger("headers_auditor")


@dataclass
class HeaderCheck:
    """Represents a single security header rule and its evaluation result."""

    name: str
    severity: str  # "high", "medium", "low"
    description: str
    present: bool = False
    value: str | None = None
    issue: str | None = None


@dataclass
class AuditResult:
    """Aggregated result of auditing a single URL."""

    url: str
    status_code: int
    checks: list[HeaderCheck] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Compute a 0-100 score based on weighted severity of passed checks."""
        weights = {"high": 3, "medium": 2, "low": 1}
        total = sum(weights[c.severity] for c in self.checks)
        earned = sum(weights[c.severity] for c in self.checks if c.present and not c.issue)
        if total == 0:
            return 100
        return round((earned / total) * 100)

    @property
    def grade(self) -> str:
        """Convert numeric score into a letter grade."""
        score = self.score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"


# Reglas basadas en las recomendaciones de OWASP Secure Headers Project
def evaluate_headers(headers: dict[str, str]) -> list[HeaderCheck]:
    """Evaluate a dict of HTTP response headers against OWASP-recommended rules."""
    # Normalizamos las claves a minúsculas para comparaciones insensibles a mayúsculas
    normalized = {k.lower(): v for k, v in headers.items()}
    checks: list[HeaderCheck] = []

    def add(name: str, severity: str, description: str, validator: Any = None) -> None:
        key = name.lower()
        raw_value = normalized.get(key)
        check = HeaderCheck(name=name, severity=severity, description=description)
        if raw_value is None:
            check.issue = "Header ausente"
        else:
            check.present = True
            check.value = raw_value
            if validator is not None:
                problem = validator(raw_value)
                if problem:
                    check.issue = problem
        checks.append(check)

    add(
        "Strict-Transport-Security",
        "high",
        "Fuerza conexiones HTTPS y previene downgrade attacks.",
        lambda v: None if "max-age" in v.lower() else "Falta directiva max-age",
    )
    add(
        "Content-Security-Policy",
        "high",
        "Mitiga XSS e inyeccion de contenido restringiendo origenes.",
        lambda v: "Usa 'unsafe-inline' o 'unsafe-eval', debilita la politica"
        if ("unsafe-inline" in v or "unsafe-eval" in v)
        else None,
    )
    add(
        "X-Frame-Options",
        "medium",
        "Previene ataques de clickjacking mediante iframes.",
        lambda v: None if v.upper() in ("DENY", "SAMEORIGIN") else "Valor no reconocido",
    )
    add(
        "X-Content-Type-Options",
        "medium",
        "Evita que el navegador adivine el tipo MIME (sniffing).",
        lambda v: None if v.lower() == "nosniff" else "Deberia ser 'nosniff'",
    )
    add(
        "Referrer-Policy",
        "low",
        "Controla cuanta informacion de referer se envia entre sitios.",
        None,
    )
    add(
        "Permissions-Policy",
        "low",
        "Restringe el acceso a APIs sensibles del navegador (camara, geolocalizacion, etc).",
        None,
    )

    # Chequeo especial: cookies inseguras vistas en Set-Cookie
    set_cookie = normalized.get("set-cookie")
    cookie_check = HeaderCheck(
        name="Set-Cookie (flags)",
        severity="medium",
        description="Las cookies deben incluir flags Secure y HttpOnly.",
    )
    if set_cookie is None:
        cookie_check.issue = None
        cookie_check.present = True
        cookie_check.value = "N/A (sin cookies)"
    else:
        cookie_check.present = True
        cookie_check.value = set_cookie
        missing_flags = [
            flag for flag in ("Secure", "HttpOnly") if flag.lower() not in set_cookie.lower()
        ]
        if missing_flags:
            cookie_check.issue = f"Faltan flags: {', '.join(missing_flags)}"
    checks.append(cookie_check)

    return checks


def audit_url(url: str, timeout: float = 10.0) -> AuditResult:
    """Fetch a URL and run the security header audit against its response."""
    logger.info("Consultando %s", url)
    response = requests.get(url, timeout=timeout, allow_redirects=True)
    checks = evaluate_headers(dict(response.headers))
    return AuditResult(url=url, status_code=response.status_code, checks=checks)


def format_report(result: AuditResult) -> str:
    """Render an AuditResult as a human-readable text report."""
    lines: list[str] = []
    lines.append(f"URL:          {result.url}")
    lines.append(f"Status HTTP:  {result.status_code}")
    lines.append(f"Puntaje:      {result.score}/100 (Grado {result.grade})")
    lines.append("-" * 60)
    for check in result.checks:
        if not check.present:
            status = "[FALTA]"
        elif check.issue:
            status = "[ALERTA]"
        else:
            status = "[OK]"
        lines.append(f"{status:9} {check.name} (severidad: {check.severity})")
        lines.append(f"          {check.description}")
        if check.value:
            lines.append(f"          Valor: {check.value}")
        if check.issue:
            lines.append(f"          Problema: {check.issue}")
        lines.append("")
    return "\n".join(lines)


def result_to_dict(result: AuditResult) -> dict[str, Any]:
    """Convert an AuditResult into a JSON-serializable dictionary."""
    return {
        "url": result.url,
        "status_code": result.status_code,
        "score": result.score,
        "grade": result.grade,
        "checks": [
            {
                "name": c.name,
                "severity": c.severity,
                "present": c.present,
                "value": c.value,
                "issue": c.issue,
            }
            for c in result.checks
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Audita los encabezados de seguridad HTTP de una URL segun OWASP."
    )
    parser.add_argument("url", help="URL a auditar, ej: https://example.com")
    parser.add_argument(
        "--json", action="store_true", help="Emitir el resultado en formato JSON"
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0, help="Timeout de la peticion HTTP en segundos"
    )
    parser.add_argument(
        "--min-grade",
        default=None,
        choices=["A", "B", "C", "D", "F"],
        help="Si se especifica, el proceso retorna codigo de salida 1 si el grado obtenido es peor",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Activar logging detallado")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    try:
        result = audit_url(args.url, timeout=args.timeout)
    except requests.exceptions.RequestException as exc:
        logger.error("No se pudo obtener la URL: %s", exc)
        print(f"Error: no se pudo conectar a {args.url}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result_to_dict(result), indent=2, ensure_ascii=False))
    else:
        print(format_report(result))

    if args.min_grade is not None:
        grade_order = ["F", "D", "C", "B", "A"]
        if grade_order.index(result.grade) < grade_order.index(args.min_grade):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
