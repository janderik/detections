"""Avaliador mínimo de regras Sigma para testes unitários.

Implementa a parte da especificação Sigma usada neste repositório:
seleções (mapa = E, lista de mapas = OU, lista de strings = palavras-chave),
modificadores contains, startswith, endswith, all, re, windash e cased,
e condições com and/or/not, parênteses e "1 of" / "all of" com curingas.

Não substitui um SIEM: serve para provar que cada regra dispara no ataque
e fica quieta no uso legítimo, em cada mudança (CI).
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import yaml

DASHES = ["-", "/", "–", "—", "―"]
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "windash", "cased"}


class SigmaEvalError(Exception):
    """Regra usa algo que o avaliador não entende."""


def load_rule(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# --------------------------------------------------------------------- valores
def _windash_variants(value: str) -> list[str]:
    """Gera variantes trocando '-' ou '/' no início de cada argumento pelos traços aceitos no Windows."""
    pattern = re.compile(r"(^|\s)[-/–—―]")
    if not pattern.search(value):
        return [value]
    return [pattern.sub(lambda m, d=d: m.group(1) + d, value) for d in DASHES]


def _match_value(event_value: Any, expected: Any, mods: list[str]) -> bool:
    if expected is None:
        return event_value is None
    if event_value is None:
        return False

    if "re" in mods:
        # Como no Sigma, regex diferencia maiúsculas; use (?i) no padrão quando quiser ignorar.
        return re.search(str(expected), str(event_value)) is not None

    actual = str(event_value)
    wanted = str(expected)
    candidates = _windash_variants(wanted) if "windash" in mods else [wanted]
    if "cased" not in mods:
        actual = actual.lower()
        candidates = [c.lower() for c in candidates]

    for cand in candidates:
        if "contains" in mods:
            ok = cand in actual
        elif "startswith" in mods:
            ok = actual.startswith(cand)
        elif "endswith" in mods:
            ok = actual.endswith(cand)
        else:
            ok = actual == cand
        if ok:
            return True
    return False


def _match_field(event: dict, key: str, expected: Any) -> bool:
    field, *mods = key.split("|")
    unknown = set(mods) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaEvalError(f"modificador não suportado: {sorted(unknown)}")
    value = event.get(field)
    values = expected if isinstance(expected, list) else [expected]
    if "all" in mods:
        return all(_match_value(value, v, mods) for v in values)
    return any(_match_value(value, v, mods) for v in values)


def _match_search(event: dict, search: Any) -> bool:
    if isinstance(search, dict):
        return all(_match_field(event, k, v) for k, v in search.items())
    if isinstance(search, list):
        if all(isinstance(item, dict) for item in search):
            return any(_match_search(event, item) for item in search)
        blob = " ".join(str(v) for v in event.values()).lower()
        return any(str(item).lower() in blob for item in search)
    raise SigmaEvalError(f"seleção em formato inesperado: {type(search).__name__}")


# --------------------------------------------------------------------- condição
_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokenize(condition: str) -> list[str]:
    return [t for t in _TOKEN.findall(condition) if t]


class _Parser:
    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.results = results

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaEvalError("condição terminou antes do esperado")
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self._or()
        if self._peek() is not None:
            raise SigmaEvalError(f"sobrou na condição: {self.tokens[self.pos:]}")
        return value

    def _or(self) -> bool:
        value = self._and()
        while self._peek() == "or":
            self._next()
            right = self._and()
            value = value or right
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() == "and":
            self._next()
            right = self._not()
            value = value and right
        return value

    def _not(self) -> bool:
        if self._peek() == "not":
            self._next()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        tok = self._next()
        if tok == "(":
            value = self._or()
            if self._next() != ")":
                raise SigmaEvalError("parêntese sem fechamento")
            return value
        if tok in ("1", "any", "all") and self._peek() == "of":
            self._next()
            target = self._next()
            if target == "them":
                names = [n for n in self.results if not n.startswith("_")]
            else:
                names = [n for n in self.results if fnmatch.fnmatchcase(n, target)]
            if not names:
                raise SigmaEvalError(f"nenhuma seleção casa com '{target}'")
            values = [self.results[n] for n in names]
            return all(values) if tok == "all" else any(values)
        if tok not in self.results:
            raise SigmaEvalError(f"seleção desconhecida na condição: '{tok}'")
        return self.results[tok]


def matches(rule: dict, event: dict) -> bool:
    """Retorna True se o evento dispara a regra."""
    detection = rule["detection"]
    condition = detection["condition"]
    if isinstance(condition, list):
        if len(condition) != 1:
            raise SigmaEvalError("múltiplas condições não são suportadas")
        condition = condition[0]
    results = {name: _match_search(event, body) for name, body in detection.items() if name != "condition"}
    return _Parser(_tokenize(condition), results).parse()
