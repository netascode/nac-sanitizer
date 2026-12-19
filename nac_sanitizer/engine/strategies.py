# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Christopher Hart

"""Redaction strategies for sanitizing values."""

import hashlib
from typing import Any, Protocol


class RedactionStrategy(Protocol):
    """Protocol defining the interface for all redaction strategies."""

    def redact(self, value: str, category: str | None = None) -> str: ...


class TokenStrategy:
    """Replace values with category-prefixed sequential tokens.

    The separator between the category and the number is ``-`` by default.
    Some target fields reject a hyphen, so a second instance with another
    separator can share the counters and the value cache of the first
    (see :meth:`with_separator`): the same original value always maps to the
    same token, whichever instance sees it first.

    Issuing is idempotent: a value that is itself a token this strategy handed
    out is returned unchanged. Two packs can list the same path, and the second
    rule would otherwise tokenize the first rule's output, leaving a reference
    with a token that matches no definition.
    """

    def __init__(self, separator: str = "-") -> None:
        self._separator = separator
        self._counters: dict[str, int] = {}
        self._seen: dict[str, str] = {}
        self._issued: set[str] = set()

    def with_separator(self, separator: str) -> "TokenStrategy":
        """Return a strategy that shares this one's state but joins with *separator*."""
        other = TokenStrategy(separator)
        other._counters = self._counters
        other._seen = self._seen
        other._issued = self._issued
        return other

    def redact(self, value: str, category: str | None = None) -> str:
        if value in self._seen:
            return self._seen[value]
        if value in self._issued:
            return value
        prefix = category or "REDACTED"
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        token = f"{prefix}{self._separator}{self._counters[prefix]:03d}"
        self._seen[value] = token
        self._issued.add(token)
        return token


class HierarchyTokenStrategy:
    """Tokenize each ``#``-separated segment, keeping the hierarchy intact.

    ISE encodes network device group paths as ``Root#Parent#Child``. Tokenizing
    the whole string loses the parent/child structure, so each segment is
    tokenized on its own (via the shared token strategy, so equal segments get
    equal tokens everywhere) and the ``#`` separators are preserved.
    """

    SEPARATOR = "#"

    def __init__(self, token_strategy: TokenStrategy) -> None:
        self._token = token_strategy

    def redact(self, value: str, category: str | None = None) -> str:
        return self.SEPARATOR.join(
            self._token.redact(segment, category) if segment else segment
            for segment in value.split(self.SEPARATOR)
        )


class HostnameMapStrategy:
    """Map hostnames to generic sequential identifiers.

    Handles both bare hostnames (``switch01``) and FQDNs
    (``switch01.corp.example.com``).  For FQDNs the hostname portion is
    mapped through the same counter so that a bare hostname and its FQDN
    variant share the same ``DEVICE-NNN`` identifier; the domain portion
    is replaced with ``redacted.local``.
    """

    _FQDN_DOMAIN_REPLACEMENT = "redacted.local"

    def __init__(self) -> None:
        self._counter = 0
        self._seen: dict[str, str] = {}
        self._host_seen: dict[str, str] = {}

    def redact(self, value: str, category: str | None = None) -> str:
        if value in self._seen:
            return self._seen[value]

        hostname = self._extract_hostname(value)
        if hostname is not None:
            device_id = self._map_hostname(hostname)
            sanitized = f"{device_id}.{self._FQDN_DOMAIN_REPLACEMENT}"
        else:
            sanitized = self._map_hostname(value)

        self._seen[value] = sanitized
        return sanitized

    def _extract_hostname(self, value: str) -> str | None:
        """Return the hostname portion if *value* looks like an FQDN, else None."""
        from nac_sanitizer.engine.ip_scanner import is_ip_like

        if "." not in value or is_ip_like(value):
            return None
        return value.split(".", 1)[0]

    def _map_hostname(self, hostname: str) -> str:
        if hostname in self._host_seen:
            return self._host_seen[hostname]
        self._counter += 1
        device_id = f"DEVICE-{self._counter:03d}"
        self._host_seen[hostname] = device_id
        return device_id


class ConstantStrategy:
    """Replace all matched values with a fixed string."""

    def __init__(self, replacement: str = "***REDACTED***") -> None:
        self._replacement = replacement

    def redact(self, value: str, category: str | None = None) -> str:
        return self._replacement


class HashStrategy:
    """One-way hash preserving equality checks."""

    def __init__(self, length: int = 8) -> None:
        self._length = length

    def redact(self, value: str, category: str | None = None) -> str:
        digest = hashlib.sha256(value.encode()).hexdigest()
        return digest[: self._length]


class PreserveFormatStrategy:
    """Replace characters while preserving structural patterns."""

    def __init__(self) -> None:
        self._counter = 0
        self._seen: dict[str, str] = {}

    def redact(self, value: str, category: str | None = None) -> str:
        if value in self._seen:
            return self._seen[value]
        self._counter += 1
        sanitized = self._replace_preserving_format(value, self._counter)
        self._seen[value] = sanitized
        return sanitized

    def _replace_preserving_format(self, value: str, seq: int) -> str:
        seq_hex = f"{seq:012x}"
        seq_idx = 0
        result: list[str] = []
        for char in value:
            if char.isalnum():
                if seq_idx < len(seq_hex):
                    if char.isupper():
                        result.append(seq_hex[seq_idx].upper())
                    else:
                        result.append(seq_hex[seq_idx])
                    seq_idx += 1
                else:
                    result.append("X" if char.isupper() else "x")
            else:
                result.append(char)
        return "".join(result)


class StrategyRegistry:
    """Registry for looking up and applying redaction strategies by name."""

    def __init__(self) -> None:
        self._strategies: dict[str, RedactionStrategy] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        token = TokenStrategy()
        self._strategies["token"] = token
        # Same counters and cache as "token", but "_" instead of "-" for target
        # fields that do not accept a hyphen.
        self._strategies["safe_token"] = token.with_separator("_")
        self._strategies["hierarchy_token"] = HierarchyTokenStrategy(token)
        self._strategies["hostname_map"] = HostnameMapStrategy()
        self._strategies["constant"] = ConstantStrategy()
        self._strategies["hash"] = HashStrategy()
        self._strategies["preserve_format"] = PreserveFormatStrategy()

    def get(self, name: str) -> RedactionStrategy:
        """Get a strategy by name."""
        if name not in self._strategies:
            raise KeyError(f"Unknown redaction strategy: '{name}'")
        return self._strategies[name]

    def register(self, name: str, strategy: RedactionStrategy) -> None:
        """Register a custom strategy."""
        self._strategies[name] = strategy

    def apply(self, strategy_name: str, value: Any, category: str | None) -> str:
        """Apply a named strategy to a value."""
        strategy = self.get(strategy_name)
        return strategy.redact(str(value), category)
