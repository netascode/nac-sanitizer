# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Christopher Hart

"""Pydantic models for nac-sanitizer configuration."""

from pydantic import BaseModel

from nac_sanitizer.constants import (
    DEFAULT_IPV4_MULTICAST_POOLS,
    DEFAULT_IPV4_POOLS,
    DEFAULT_IPV4_PREFIX,
    DEFAULT_IPV6_POOLS,
    DEFAULT_IPV6_PREFIX,
)


class SiblingCondition(BaseModel):
    """Leave a value alone when a sibling field holds one of the given values."""

    field: str
    values: list[str]


class RedactionRule(BaseModel):
    """A single redaction rule mapping a JSONPath to a strategy."""

    path: str
    strategy: str
    tier: str = "default"
    category: str | None = None
    # Exact values this rule leaves alone, such as a product's built-in object
    # names, which carry no customer data and which the target data model
    # refers to by name without defining them.
    preserve: list[str] = []
    # Leave the value alone when a sibling field (such as ``name``) is one of
    # these values. Used for the description of a built-in object, which the
    # downstream tooling recognizes it by.
    preserve_when: SiblingCondition | None = None


class PackConfig(BaseModel):
    """User-specified pack activation and deactivation."""

    enable: list[str] = []
    disable: list[str] = []


class OverrideRule(BaseModel):
    """User override for a specific path's tier or strategy."""

    path: str
    tier: str
    strategy: str | None = None


class IPPoolSettings(BaseModel):
    """Configuration for IP address sanitization pools."""

    ipv4_pools: list[str] = list(DEFAULT_IPV4_POOLS)
    ipv4_multicast_pools: list[str] = list(DEFAULT_IPV4_MULTICAST_POOLS)
    ipv6_pools: list[str] = list(DEFAULT_IPV6_POOLS)
    preserve_prefix_length: bool = True
    default_ipv4_prefix: int = DEFAULT_IPV4_PREFIX
    default_ipv6_prefix: int = DEFAULT_IPV6_PREFIX
    skip_large_ipv4_subnets: bool = True


class GlobalSettings(BaseModel):
    """Top-level settings block."""

    ip_pools: IPPoolSettings = IPPoolSettings()


class SanitizerConfig(BaseModel):
    """Complete sanitizer configuration assembled from all layers."""

    profiles: list[str] = []
    packs: PackConfig = PackConfig()
    overrides: list[OverrideRule] = []
    custom_rules: list[RedactionRule] = []
    settings: GlobalSettings = GlobalSettings()
