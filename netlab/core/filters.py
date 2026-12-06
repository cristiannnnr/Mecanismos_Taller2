"""Motor de filtros de visualización al estilo Wireshark sobre ``Event``.

Soporta un subconjunto práctico de la sintaxis de Wireshark:

* Campos: ``ip.addr``/``ip.src``/``ip.dst``/``ip.ttl``, ``eth.src``/``eth.dst``/
  ``eth.addr``, ``tcp.port``/``tcp.srcport``/``tcp.dstport``/``tcp.seq``/
  ``tcp.ack``/``tcp.window_size``/``tcp.len``, ``tcp.flags.syn``/``.ack``/
  ``.reset``/``.fin``/``.push``/``.urg``, ``udp.port``/``udp.srcport``/
  ``udp.dstport``, ``icmp.type``/``icmp.code``, ``dns.qry.name``, ``frame.len``.
* Presencia de protocolo: ``tcp``, ``udp``, ``icmp``, ``dns``, ``ip``.
* Operadores: ``==`` ``!=`` ``>`` ``<`` ``>=`` ``<=`` y ``contains``.
* Booleanos: ``&&``/``and``, ``||``/``or``, ``!``/``not`` y paréntesis.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from .events import Event


class FilterError(ValueError):
    """Error de sintaxis en un filtro de visualización."""


# ── Resolución de campos ──────────────────────────────────────────────────────
_FLAG_BITS = {"fin": 0x01, "syn": 0x02, "reset": 0x04, "rst": 0x04,
              "push": 0x08, "psh": 0x08, "ack": 0x10, "urg": 0x20}


def _resolve(field: str, ev: Event):
    """Devuelve el valor de un campo para un evento (escalar, lista o None)."""
    f = field.lower()
    if f == "frame.len":
        return ev.length
    if f in ("eth.src",):
        return ev.eth_src
    if f in ("eth.dst",):
        return ev.eth_dst
    if f == "eth.addr":
        return [ev.eth_src, ev.eth_dst]
    if f == "ip":
        return ev.ip_src is not None
    if f == "ip.src":
        return ev.ip_src
    if f == "ip.dst":
        return ev.ip_dst
    if f == "ip.addr":
        return [ev.ip_src, ev.ip_dst]
    if f == "ip.ttl":
        return ev.ttl
    if f == "tcp":
        return ev.proto == "TCP"
    if f == "udp":
        return ev.proto == "UDP"
    if f == "icmp":
        return ev.proto == "ICMP"
    if f == "dns":
        return ev.is_dns
    if f.startswith("tcp.flags."):
        if ev.proto != "TCP" or ev.flags is None:
            return None
        bit = _FLAG_BITS.get(f.split(".")[-1])
        if bit is None:
            raise FilterError(f"flag TCP desconocido: {field}")
        return 1 if (ev.flags & bit) else 0
    if f in ("tcp.srcport",):
        return ev.sport if ev.proto == "TCP" else None
    if f in ("tcp.dstport",):
        return ev.dport if ev.proto == "TCP" else None
    if f == "tcp.port":
        return [ev.sport, ev.dport] if ev.proto == "TCP" else None
    if f == "tcp.seq":
        return ev.seq if ev.proto == "TCP" else None
    if f == "tcp.ack":
        return ev.ack if ev.proto == "TCP" else None
    if f in ("tcp.window_size", "tcp.win"):
        return ev.win if ev.proto == "TCP" else None
    if f == "tcp.len":
        return ev.payload_len if ev.proto == "TCP" else None
    if f in ("udp.srcport",):
        return ev.sport if ev.proto == "UDP" else None
    if f in ("udp.dstport",):
        return ev.dport if ev.proto == "UDP" else None
    if f == "udp.port":
        return [ev.sport, ev.dport] if ev.proto == "UDP" else None
    if f == "icmp.type":
        return ev.icmp_type if ev.proto == "ICMP" else None
    if f == "icmp.code":
        return ev.icmp_code if ev.proto == "ICMP" else None
    if f == "dns.qry.name":
        return ev.dns_qname
    raise FilterError(f"campo no soportado: {field}")


# ── Tokenizador ───────────────────────────────────────────────────────────────
@dataclass
class Tok:
    kind: str   # 'op' | 'bool' | 'lparen' | 'rparen' | 'word' | 'str'
    value: str


_TWO = {"==", "!=", ">=", "<=", "&&", "||"}
_WORD_DELIM = set(" \t()&|!<>=\"")


def tokenize(text: str) -> list[Tok]:
    toks: list[Tok] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c == "(":
            toks.append(Tok("lparen", c)); i += 1; continue
        if c == ")":
            toks.append(Tok("rparen", c)); i += 1; continue
        if text[i:i + 2] in _TWO:
            two = text[i:i + 2]
            if two in ("&&", "||"):
                toks.append(Tok("bool", two))
            else:
                toks.append(Tok("op", two))
            i += 2
            continue
        if c in "<>":
            toks.append(Tok("op", c)); i += 1; continue
        if c == "!":
            toks.append(Tok("bool", "!")); i += 1; continue
        if c == '"':
            j = i + 1
            buf = []
            while j < n and text[j] != '"':
                buf.append(text[j]); j += 1
            if j >= n:
                raise FilterError("cadena sin cerrar")
            toks.append(Tok("str", "".join(buf)))
            i = j + 1
            continue
        # palabra: campo, valor (IP/MAC/número) o palabra clave
        j = i
        while j < n and text[j] not in _WORD_DELIM:
            j += 1
        word = text[i:j]
        low = word.lower()
        if low in ("and", "or"):
            toks.append(Tok("bool", "&&" if low == "and" else "||"))
        elif low == "not":
            toks.append(Tok("bool", "!"))
        elif low == "contains":
            toks.append(Tok("op", "contains"))
        else:
            toks.append(Tok("word", word))
        i = j
    return toks


# ── Parser (descenso recursivo) ───────────────────────────────────────────────
Predicate = Callable[[Event], bool]


class _Parser:
    def __init__(self, toks: list[Tok]):
        self.toks = toks
        self.pos = 0

    def peek(self) -> Tok | None:
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def next(self) -> Tok:
        t = self.toks[self.pos]
        self.pos += 1
        return t

    def parse(self) -> Predicate:
        pred = self.parse_or()
        if self.pos != len(self.toks):
            raise FilterError(f"token inesperado: {self.toks[self.pos].value!r}")
        return pred

    def parse_or(self) -> Predicate:
        left = self.parse_and()
        while (t := self.peek()) and t.kind == "bool" and t.value == "||":
            self.next()
            right = self.parse_and()
            l, r = left, right
            left = lambda ev, l=l, r=r: l(ev) or r(ev)
        return left

    def parse_and(self) -> Predicate:
        left = self.parse_not()
        while (t := self.peek()) and t.kind == "bool" and t.value == "&&":
            self.next()
            right = self.parse_not()
            l, r = left, right
            left = lambda ev, l=l, r=r: l(ev) and r(ev)
        return left

    def parse_not(self) -> Predicate:
        t = self.peek()
        if t and t.kind == "bool" and t.value == "!":
            self.next()
            inner = self.parse_not()
            return lambda ev, inner=inner: not inner(ev)
        return self.parse_primary()

    def parse_primary(self) -> Predicate:
        t = self.peek()
        if t is None:
            raise FilterError("expresión incompleta")
        if t.kind == "lparen":
            self.next()
            pred = self.parse_or()
            if not (self.peek() and self.peek().kind == "rparen"):
                raise FilterError("falta ')'")
            self.next()
            return pred
        if t.kind != "word":
            raise FilterError(f"se esperaba un campo, no {t.value!r}")
        field = self.next().value
        nxt = self.peek()
        if nxt and nxt.kind == "op":
            op = self.next().value
            vtok = self.peek()
            if vtok is None or vtok.kind not in ("word", "str"):
                raise FilterError(f"falta el valor tras {op!r}")
            value = self.next().value
            return _make_comparison(field, op, value)
        # presencia de protocolo / campo (truthy)
        return lambda ev, field=field: bool(_truthy(_resolve(field, ev)))


def _truthy(val) -> bool:
    """Para pruebas de presencia (campo sin operador): ¿el campo existe?"""
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, list):
        return any(v is not None for v in val)
    return True  # escalar presente (p. ej. un puerto o TTL concreto)


def _coerce(value: str):
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


def _cmp_scalar(op: str, actual, literal) -> bool:
    if actual is None:
        return False
    # Coerción numérica si ambos parecen números.
    if isinstance(actual, int) and isinstance(literal, int):
        a, b = actual, literal
    elif isinstance(actual, (int, float)) and isinstance(literal, str) and re.fullmatch(r"-?\d+", literal):
        a, b = actual, int(literal)
    else:
        a, b = str(actual), str(literal)
    if op == "==":
        return a == b
    if op == "!=":
        return a != b
    if op == ">":
        return a > b
    if op == "<":
        return a < b
    if op == ">=":
        return a >= b
    if op == "<=":
        return a <= b
    if op == "contains":
        return str(literal) in str(actual)
    raise FilterError(f"operador no soportado: {op}")


def _make_comparison(field: str, op: str, value: str) -> Predicate:
    literal = _coerce(value)

    def pred(ev: Event) -> bool:
        actual = _resolve(field, ev)
        if isinstance(actual, list):
            if op == "!=":
                # verdadero solo si el campo existe y ningún elemento iguala
                present = [v for v in actual if v is not None]
                return bool(present) and all(_cmp_scalar("!=", v, literal) for v in present)
            return any(_cmp_scalar(op, v, literal) for v in actual if v is not None)
        return _cmp_scalar(op, actual, literal)

    return pred


# ── API pública ───────────────────────────────────────────────────────────────
@dataclass
class DisplayFilter:
    text: str
    _pred: Predicate

    def __call__(self, ev: Event) -> bool:
        return self._pred(ev)

    def matches(self, ev: Event) -> bool:
        return self._pred(ev)


def compile_filter(text: str) -> DisplayFilter:
    """Compila un filtro de visualización. Una cadena vacía acepta todo."""
    text = (text or "").strip()
    if not text:
        return DisplayFilter("", lambda ev: True)
    toks = tokenize(text)
    if not toks:
        return DisplayFilter("", lambda ev: True)
    pred = _Parser(toks).parse()
    return DisplayFilter(text, pred)
