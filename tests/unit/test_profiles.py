# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Christopher Hart

"""Tests for product profile loading and integration."""

import json
import re

import pytest

from nac_sanitizer.config.models import PackConfig, RedactionRule, SanitizerConfig
from nac_sanitizer.engine.resolver import PathResolver
from nac_sanitizer.profiles.registry import ProfileNotFoundError, ProfileRegistry
from nac_sanitizer.sanitizer import Sanitizer


@pytest.mark.unit
class TestProfileRegistry:
    def test_sdwan_profile_available(self) -> None:
        available = ProfileRegistry.available()
        assert "sdwan" in available

    def test_load_sdwan_profile(self) -> None:
        profile = ProfileRegistry.load("sdwan")
        assert profile["name"] == "sdwan"
        assert "packs" in profile

    def test_load_nonexistent_raises_error(self) -> None:
        with pytest.raises(ProfileNotFoundError, match="not a recognized profile"):
            ProfileRegistry.load("nonexistent_profile")

    def test_load_rules_returns_redaction_rules(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        assert len(rules) > 0
        assert all(isinstance(r, RedactionRule) for r in rules)

    def test_sdwan_rules_have_valid_paths(self) -> None:
        """All paths in the SD-WAN profile should be parseable by jsonpath_ng."""
        rules = ProfileRegistry.load_rules("sdwan")
        resolver = PathResolver()
        for rule in rules:
            resolver.parse(rule.path)

    def test_sdwan_rules_have_valid_strategies(self) -> None:
        """All strategies referenced in the profile should be known."""
        valid_strategies = {
            "token",
            "ip_map",
            "hostname_map",
            "constant",
            "hash",
            "preserve_format",
        }
        rules = ProfileRegistry.load_rules("sdwan")
        for rule in rules:
            assert rule.strategy in valid_strategies, (
                f"Unknown strategy '{rule.strategy}' in path {rule.path}"
            )

    def test_sdwan_credentials_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        cred_rules = [r for r in rules if r.category == "CREDENTIALS"]
        assert len(cred_rules) > 0
        assert all(r.tier == "default" for r in cred_rules)

    def test_sdwan_hostnames_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        host_rules = [r for r in rules if r.category == "HOSTNAMES"]
        assert len(host_rules) > 0
        assert all(r.tier == "optional" for r in host_rules)

    def test_sdwan_url_filter_patterns_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        url_rules = [r for r in rules if r.category == "URL_FILTER_PATTERNS"]
        assert len(url_rules) > 0
        assert all(r.tier == "default" for r in url_rules)

    def test_sdwan_configuration_group_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        config_group_rules = [
            r for r in rules if r.category == "CONFIGURATION_GROUP_NAMES"
        ]
        assert len(config_group_rules) > 0
        assert all(r.tier == "optional" for r in config_group_rules)

    def test_sdwan_configuration_group_names_excluded_by_default(
        self, tmp_path
    ) -> None:
        """Configuration group descriptions should NOT be redacted by default."""
        data = {
            "configuration_group": [
                {
                    "data": {
                        "id": "b4add882-52df-4d6d-af52-76302dfe7d7b",
                        "name": "GOLD-BRANCHTYPE2",
                        "description": "Gold tier branch type 2 configuration for ACME Corp",
                        "source": None,
                        "solution": "sdwan",
                        "lastUpdatedBy": "admin@example.com",
                        "lastUpdatedOn": 1779119653498,
                        "profiles": [
                            {
                                "id": "cdd24eec-a424-4867-9890-6b9b5dd47270",
                                "name": "GOLD-SERVICE-BT2-PROFILE",
                                "type": "service",
                            }
                        ],
                    },
                    "endpoint": "/dataservice/v1/config-group/b4add882-52df-4d6d-af52-76302dfe7d7b",
                }
            ]
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        # Optional tier pack - should NOT be redacted by default
        assert (
            sanitized["configuration_group"][0]["data"]["description"]
            == "Gold tier branch type 2 configuration for ACME Corp"
        )

    def test_sdwan_configuration_group_names_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """Configuration group descriptions should be redacted when pack is enabled."""
        data = {
            "configuration_group": [
                {
                    "data": {
                        "id": "b4add882-52df-4d6d-af52-76302dfe7d7b",
                        "name": "GOLD-BRANCHTYPE2",
                        "description": "Gold tier branch type 2 configuration for ACME Corp",
                        "source": None,
                        "solution": "sdwan",
                        "lastUpdatedBy": "admin@example.com",
                        "lastUpdatedOn": 1779119653498,
                        "profiles": [
                            {
                                "id": "cdd24eec-a424-4867-9890-6b9b5dd47270",
                                "name": "GOLD-SERVICE-BT2-PROFILE",
                                "type": "service",
                            }
                        ],
                    },
                    "endpoint": "/dataservice/v1/config-group/b4add882-52df-4d6d-af52-76302dfe7d7b",
                },
                {
                    "data": {
                        "id": "a1234567-89ab-cdef-0123-456789abcdef",
                        "name": "SILVER-REMOTE",
                        "description": "Silver tier remote office configuration",
                        "source": None,
                        "solution": "sdwan",
                        "lastUpdatedBy": "netops@example.com",
                        "lastUpdatedOn": 1779119653499,
                        "profiles": [],
                    },
                    "endpoint": "/dataservice/v1/config-group/a1234567-89ab-cdef-0123-456789abcdef",
                },
            ]
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["configuration_group_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        # Description should be redacted to a deterministic token
        assert (
            sanitized["configuration_group"][0]["data"]["description"]
            == "CONFIGURATION_GROUP_NAMES-001"
        )
        assert (
            sanitized["configuration_group"][1]["data"]["description"]
            == "CONFIGURATION_GROUP_NAMES-002"
        )
        # Other fields should be preserved
        assert (
            sanitized["configuration_group"][0]["data"]["id"]
            == "b4add882-52df-4d6d-af52-76302dfe7d7b"
        )
        assert sanitized["configuration_group"][0]["data"]["name"] == "GOLD-BRANCHTYPE2"
        assert sanitized["configuration_group"][0]["data"]["source"] is None
        assert sanitized["configuration_group"][0]["data"]["solution"] == "sdwan"
        assert sanitized["configuration_group"][0]["data"]["profiles"] == [
            {
                "id": "cdd24eec-a424-4867-9890-6b9b5dd47270",
                "name": "GOLD-SERVICE-BT2-PROFILE",
                "type": "service",
            }
        ]

    def test_sdwan_user_identity_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        identity_rules = [r for r in rules if r.category == "USER_IDENTITY"]
        assert len(identity_rules) > 0
        assert all(r.tier == "default" for r in identity_rules)

    def test_sdwan_organization_names_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        org_rules = [r for r in rules if r.category == "ORGANIZATION_NAMES"]
        assert len(org_rules) > 0
        assert all(r.tier == "default" for r in org_rules)

    def test_sdwan_vpn_service_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        vpn_rules = [r for r in rules if r.category == "VPN_SERVICE_NAMES"]
        assert len(vpn_rules) > 0
        assert all(r.tier == "optional" for r in vpn_rules)

    def test_sdwan_template_definition_values_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        template_def_rules = [
            r for r in rules if r.category == "TEMPLATE_DEFINITION_VALUES"
        ]
        assert len(template_def_rules) > 0
        assert all(r.tier == "optional" for r in template_def_rules)

    def test_sdwan_policy_definition_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        policy_rules = [r for r in rules if r.category == "POLICY_DEFINITION_NAMES"]
        assert len(policy_rules) > 0
        assert all(r.tier == "optional" for r in policy_rules)

    def test_sdwan_template_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        template_rules = [r for r in rules if r.category == "TEMPLATE_NAMES"]
        assert len(template_rules) > 0
        assert all(r.tier == "optional" for r in template_rules)

    def test_sdwan_cli_template_configs_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        cli_rules = [r for r in rules if r.category == "CLI_TEMPLATE_CONFIGS"]
        assert len(cli_rules) > 0
        assert all(r.tier == "optional" for r in cli_rules)

    def test_sdwan_policy_profile_descriptions_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        desc_rules = [r for r in rules if r.category == "POLICY_PROFILE_DESCRIPTIONS"]
        assert len(desc_rules) > 0
        assert all(r.tier == "optional" for r in desc_rules)

    def test_sdwan_policy_object_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        policy_object_rules = [r for r in rules if r.category == "POLICY_OBJECT_NAMES"]
        assert len(policy_object_rules) > 0
        assert all(r.tier == "optional" for r in policy_object_rules)

    def test_sdwan_configuration_group_variable_values_pack_is_optional_tier(
        self,
    ) -> None:
        rules = ProfileRegistry.load_rules("sdwan")
        variable_rules = [
            r for r in rules if r.category == "CONFIGURATION_GROUP_VARIABLE_VALUES"
        ]
        assert len(variable_rules) > 0
        assert all(r.tier == "optional" for r in variable_rules)
        assert all(r.strategy == "token" for r in variable_rules)


@pytest.mark.unit
class TestISEProfileRegistry:
    def test_ise_profile_available(self) -> None:
        available = ProfileRegistry.available()
        assert "ise" in available

    def test_load_ise_profile(self) -> None:
        profile = ProfileRegistry.load("ise")
        assert profile["name"] == "ise"
        assert "packs" in profile

    def test_ise_rules_have_valid_paths(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        resolver = PathResolver()
        for rule in rules:
            resolver.parse(rule.path)

    def test_ise_rules_have_valid_strategies(self) -> None:
        valid_strategies = {
            "token",
            "safe_token",
            "hierarchy_token",
            "ip_map",
            "hostname_map",
            "constant",
            "hash",
            "preserve_format",
        }
        rules = ProfileRegistry.load_rules("ise")
        for rule in rules:
            assert rule.strategy in valid_strategies, (
                f"Unknown strategy '{rule.strategy}' in path {rule.path}"
            )

    def test_ise_credentials_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        cred_rules = [r for r in rules if r.category == "CREDENTIALS"]
        assert len(cred_rules) > 0
        assert all(r.tier == "default" for r in cred_rules)

    def test_ise_snmp_communities_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        snmp_rules = [r for r in rules if r.category == "SNMP_COMMUNITIES"]
        assert len(snmp_rules) > 0
        assert all(r.tier == "default" for r in snmp_rules)

    def test_ise_usernames_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        user_rules = [r for r in rules if r.category == "USERNAMES"]
        assert len(user_rules) > 0
        assert all(r.tier == "optional" for r in user_rules)

    def test_ise_tacacs_profiles_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        tacacs_rules = [r for r in rules if r.category == "TACACS_PROFILES"]
        assert len(tacacs_rules) > 0
        assert all(r.tier == "optional" for r in tacacs_rules)

    def test_ise_tacacs_profiles_pack_strategies(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        tacacs_rules = [r for r in rules if r.category == "TACACS_PROFILES"]
        assert len(tacacs_rules) > 0
        # ISE rejects a hyphen in a TACACS profile name, so the name uses
        # safe_token; every other path in the pack keeps token.
        for r in tacacs_rules:
            expected = (
                "safe_token" if r.path == "$.tacacs_profile[*].data.name" else "token"
            )
            assert r.strategy == expected, r.path

    def test_ise_tacacs_profiles_pack_paths(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        tacacs_paths = {r.path for r in rules if r.category == "TACACS_PROFILES"}
        assert tacacs_paths == {
            "$.tacacs_profile[*].data.name",
            "$.tacacs_profile[*].data.description",
            "$.tacacs_profile[*].data.sessionAttributes.sessionAttributeList[*].name",
            "$.tacacs_profile[*].data.sessionAttributes.sessionAttributeList[*].value",
            "$.tacacs_command_set[*].data.name",
            "$.tacacs_command_set[*].data.description",
        }

    def test_ise_repository_config_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        repo_rules = [r for r in rules if r.category == "REPOSITORY_CONFIG"]
        assert len(repo_rules) > 0
        assert all(r.tier == "optional" for r in repo_rules)

    def test_ise_policy_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        policy_rules = [r for r in rules if r.category == "POLICY_NAMES"]
        assert len(policy_rules) > 0
        assert all(r.tier == "optional" for r in policy_rules)

    def test_ise_downloadable_acl_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        acl_rules = [r for r in rules if r.category == "DOWNLOADABLE_ACL_NAMES"]
        assert len(acl_rules) > 0
        assert all(r.tier == "optional" for r in acl_rules)

    def test_ise_identity_sources_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        src_rules = [r for r in rules if r.category == "IDENTITY_SOURCES"]
        assert len(src_rules) > 0
        assert all(r.tier == "optional" for r in src_rules)

    def test_ise_has_no_license_rules(self) -> None:
        """License names are five fixed product names: nothing to hide."""
        rules = ProfileRegistry.load_rules("ise")
        assert not [r for r in rules if "license" in r.path.lower()]
        assert not [r for r in rules if r.category == "LICENSE_TIER_NAMES"]

    def test_ise_security_groups_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        sg_rules = [r for r in rules if r.category == "SECURITY_GROUPS"]
        assert len(sg_rules) > 0
        assert all(r.tier == "optional" for r in sg_rules)

    def test_ise_sxp_config_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        sxp_rules = [r for r in rules if r.category == "SXP_CONFIG"]
        assert len(sxp_rules) > 0
        assert all(r.tier == "optional" for r in sxp_rules)

    def test_ise_device_trustsec_credentials_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        trustsec_rules = [
            r for r in rules if r.category == "DEVICE_TRUSTSEC_CREDENTIALS"
        ]
        assert len(trustsec_rules) > 0
        assert all(r.tier == "default" for r in trustsec_rules)

    def test_ise_network_device_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        name_rules = [r for r in rules if r.category == "NETWORK_DEVICE_NAMES"]
        assert len(name_rules) > 0
        assert all(r.tier == "optional" for r in name_rules)

    def test_ise_network_device_groups_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        group_rules = [r for r in rules if r.category == "NETWORK_DEVICE_GROUPS"]
        assert len(group_rules) > 0
        assert all(r.tier == "optional" for r in group_rules)

    def test_ise_authorization_profiles_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        authz_rules = [r for r in rules if r.category == "AUTHORIZATION_PROFILES"]
        assert len(authz_rules) > 0
        assert all(r.tier == "optional" for r in authz_rules)

    def test_ise_identity_source_sequences_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        seq_rules = [r for r in rules if r.category == "IDENTITY_SOURCE_SEQUENCES"]
        assert len(seq_rules) > 0
        assert all(r.tier == "optional" for r in seq_rules)

    def test_ise_active_directory_groups_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        ad_rules = [r for r in rules if r.category == "ACTIVE_DIRECTORY_GROUPS"]
        assert len(ad_rules) > 0
        assert all(r.tier == "optional" for r in ad_rules)

    def test_ise_personal_info_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        pi_rules = [r for r in rules if r.category == "PERSONAL_INFO"]
        assert len(pi_rules) > 0
        assert all(r.tier == "default" for r in pi_rules)

    def test_ise_user_personal_info_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        personal_info_rules = [r for r in rules if r.category == "USER_PERSONAL_INFO"]
        assert len(personal_info_rules) > 0
        assert all(r.tier == "default" for r in personal_info_rules)

    def test_ise_user_identity_groups_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        identity_group_rules = [
            r for r in rules if r.category == "USER_IDENTITY_GROUPS"
        ]
        assert len(identity_group_rules) > 0
        assert all(r.tier == "optional" for r in identity_group_rules)

    def test_ise_endpoint_identities_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        identity_rules = [r for r in rules if r.category == "ENDPOINT_IDENTITIES"]
        assert len(identity_rules) > 0
        assert all(r.tier == "optional" for r in identity_rules)

    def test_ise_endpoint_custom_pii_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        pii_rules = [r for r in rules if r.category == "ENDPOINT_CUSTOM_PII"]
        assert len(pii_rules) > 0
        assert all(r.tier == "default" for r in pii_rules)

    def test_ise_device_admin_policy_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        policy_name_rules = [
            r for r in rules if r.category == "DEVICE_ADMIN_POLICY_NAMES"
        ]
        assert len(policy_name_rules) > 0
        assert all(r.tier == "optional" for r in policy_name_rules)
        assert all(r.strategy == "token" for r in policy_name_rules)

    def test_ise_device_admin_condition_values_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        condition_rules = [
            r for r in rules if r.category == "DEVICE_ADMIN_CONDITION_VALUES"
        ]
        assert len(condition_rules) > 0
        assert all(r.tier == "optional" for r in condition_rules)
        assert all(r.strategy == "token" for r in condition_rules)

    def test_ise_device_admin_authz_refs_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        authz_rules = [r for r in rules if r.category == "DEVICE_ADMIN_AUTHZ_REFS"]
        assert len(authz_rules) > 0
        assert all(r.tier == "optional" for r in authz_rules)
        # The TACACS profile reference must tokenize like the profile name.
        for r in authz_rules:
            expected = "safe_token" if r.path.endswith(".data.profile") else "token"
            assert r.strategy == expected, r.path

    def test_ise_network_access_policy_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        name_rules = [r for r in rules if r.category == "NETWORK_ACCESS_POLICY_NAMES"]
        assert len(name_rules) > 0
        assert all(r.tier == "optional" for r in name_rules)
        assert all(r.strategy == "token" for r in name_rules)

    def test_ise_network_access_condition_values_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        cond_rules = [
            r for r in rules if r.category == "NETWORK_ACCESS_CONDITION_VALUES"
        ]
        assert len(cond_rules) > 0
        assert all(r.tier == "optional" for r in cond_rules)
        assert all(r.strategy == "token" for r in cond_rules)

    def test_ise_network_access_authz_refs_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        authz_rules = [r for r in rules if r.category == "NETWORK_ACCESS_AUTHZ_REFS"]
        assert len(authz_rules) > 0
        assert all(r.tier == "optional" for r in authz_rules)
        # identitySourceName can name an identity source sequence, which ISE
        # does not allow a hyphen in, so it tokenizes like the sequence name.
        for r in authz_rules:
            expected = "safe_token" if r.path == "$..identitySourceName" else "token"
            assert r.strategy == expected, r.path

    def test_ise_network_access_api_links_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("ise")
        link_rules = [r for r in rules if r.category == "NETWORK_ACCESS_API_LINKS"]
        assert len(link_rules) > 0
        assert all(r.tier == "optional" for r in link_rules)
        assert all(r.strategy == "token" for r in link_rules)


@pytest.mark.unit
class TestProfileIntegration:
    def test_sanitize_with_sdwan_profile(self, tmp_path) -> None:
        """End-to-end: SD-WAN profile redacts known sensitive fields."""
        data = {
            "device": [
                {
                    "data": {
                        "host-name": "vEdge-01",
                        "system-ip": "10.255.0.1",
                        "vipPasskey": "cisco123",
                    }
                }
            ]
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        raw = json.dumps(sanitized)
        assert "cisco123" not in raw
        assert "10.255.0.1" not in raw

    def test_optional_packs_excluded_by_default(self, tmp_path) -> None:
        """Optional-tier packs (hostnames, etc.) are not applied unless enabled."""
        data = {"device": {"host-name": "my-router", "system-ip": "10.1.1.1"}}
        input_file = tmp_path / "test.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "test.json").read_text())
        # Hostname is optional tier - should NOT be redacted
        assert sanitized["device"]["host-name"] == "my-router"
        # IP addresses is default tier - should be redacted
        assert sanitized["device"]["system-ip"] != "10.1.1.1"

    def test_optional_packs_included_when_enabled(self, tmp_path) -> None:
        """Optional-tier packs are applied when explicitly enabled."""
        data = {"device": {"host-name": "my-router", "system-ip": "10.1.1.1"}}
        input_file = tmp_path / "test.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["hostnames"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "test.json").read_text())
        # Hostname should now be redacted (optional pack enabled)
        assert sanitized["device"]["host-name"] != "my-router"

    def test_default_packs_disabled_when_specified(self, tmp_path) -> None:
        """Default-tier packs can be disabled by the user."""
        data = {"device": {"vipPasskey": "admin", "system-ip": "10.1.1.1"}}
        input_file = tmp_path / "test.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(disable=["credentials"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "test.json").read_text())
        # Credentials disabled - vipPasskey should NOT be redacted
        assert sanitized["device"]["vipPasskey"] == "admin"
        # IP addresses still default - should be redacted
        assert sanitized["device"]["system-ip"] != "10.1.1.1"

    def test_sdwan_url_filter_patterns_redacted_by_default(self, tmp_path) -> None:
        """SD-WAN profile default-tier url_filter_patterns pack redacts URL patterns."""
        data = {
            "allow_url_list_policy_object": [
                {
                    "data": {
                        "name": "Corp-Allow-List",
                        "type": "urlWhiteList",
                        "entries": [
                            {"pattern": "*.internal.corp.example.com"},
                            {"pattern": "sharepoint.example.com"},
                        ],
                    },
                    "endpoint": "/dataservice/template/policy/list/urlwhitelist/abc-123",
                }
            ],
            "block_url_list_policy_object": [
                {
                    "data": {
                        "name": "Security-Block-List",
                        "type": "urlBlackList",
                        "entries": [
                            {"pattern": "*.malware-domain.com"},
                            {"pattern": "phishing-site.net"},
                        ],
                    },
                    "endpoint": "/dataservice/template/policy/list/urlblacklist/def-456",
                }
            ],
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        # URL patterns should be redacted to deterministic tokens
        allow_entries = sanitized["allow_url_list_policy_object"][0]["data"]["entries"]
        block_entries = sanitized["block_url_list_policy_object"][0]["data"]["entries"]
        assert allow_entries[0]["pattern"] == "URL_FILTER_PATTERNS-001"
        assert allow_entries[1]["pattern"] == "URL_FILTER_PATTERNS-002"
        assert block_entries[0]["pattern"] == "URL_FILTER_PATTERNS-003"
        assert block_entries[1]["pattern"] == "URL_FILTER_PATTERNS-004"
        # But names, types, and endpoints should be preserved
        assert (
            sanitized["allow_url_list_policy_object"][0]["data"]["name"]
            == "Corp-Allow-List"
        )
        assert (
            sanitized["allow_url_list_policy_object"][0]["data"]["type"]
            == "urlWhiteList"
        )
        assert (
            sanitized["allow_url_list_policy_object"][0]["endpoint"]
            == "/dataservice/template/policy/list/urlwhitelist/abc-123"
        )
        assert (
            sanitized["block_url_list_policy_object"][0]["data"]["name"]
            == "Security-Block-List"
        )

    def test_sdwan_url_filter_patterns_can_be_disabled(self, tmp_path) -> None:
        """SD-WAN url_filter_patterns can be disabled via PackConfig."""
        data = {
            "allow_url_list_policy_object": [
                {
                    "data": {
                        "name": "Corp-Allow-List",
                        "entries": [
                            {"pattern": "*.internal.corp.example.com"},
                            {"pattern": "sharepoint.example.com"},
                        ],
                    },
                    "endpoint": "/dataservice/template/policy/list/urlwhitelist/abc-123",
                }
            ]
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(disable=["url_filter_patterns"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        # URL patterns should NOT be redacted when disabled
        assert (
            sanitized["allow_url_list_policy_object"][0]["data"]["entries"][0][
                "pattern"
            ]
            == "*.internal.corp.example.com"
        )
        assert (
            sanitized["allow_url_list_policy_object"][0]["data"]["entries"][1][
                "pattern"
            ]
            == "sharepoint.example.com"
        )

    @staticmethod
    def _sdwan_identity_org_data() -> dict:
        return {
            "feature_templates": [
                {
                    "data": {
                        "templateId": "ft-001",
                        "templateName": "GOLD-BRANCH-SYSTEM",
                        "templateType": "system-vsmart",
                        "lastUpdatedBy": "admin@cisco.com",
                        "lastUpdatedOn": 1779119653498,
                        "createdBy": "netops@cisco.com",
                        "createdOn": 1773939469900,
                        "owner": "admin@cisco.com",
                    },
                    "endpoint": "/dataservice/template/feature/ft-001",
                }
            ],
            "cli_device_template": [
                {
                    "data": {
                        "csv-templateId": "dt-001",
                        "csv-deviceId": "dev-001",
                        "csv-host-name": "branch-router-01",
                        "sp-org-name": "ACME Corp - Fabric 610415",
                        "tenant-org-name": "ACME-Corp-Tenant",
                        "//system/host-name": "branch-router-01",
                        "//system/gps-location/latitude": "40.7128",
                        "//system/gps-location/longitude": "-74.0060",
                    },
                    "endpoint": "/dataservice/template/device/config/attached/dt-001",
                }
            ],
            "policy_object_feature_profile": [
                {
                    "data": {
                        "id": "po-001",
                        "name": "GLOBAL-POLICY-OBJECTS",
                        "description": "Global policy objects profile",
                        "createdBy": "netops@cisco.com",
                        "lastUpdatedBy": "admin@cisco.com",
                        "lastUpdatedOn": 1778254411575,
                        "solution": "sdwan",
                    },
                    "endpoint": "/dataservice/v1/feature-profile/sdwan/policy-object/po-001",
                }
            ],
        }

    def test_sdwan_user_identity_redacted_by_default(self, tmp_path) -> None:
        """SD-WAN user_identity pack (default tier) redacts owner/createdBy/lastUpdatedBy."""
        data = self._sdwan_identity_org_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())

        ft = sanitized["feature_templates"][0]["data"]
        assert ft["templateId"] == "ft-001"
        assert ft["templateName"] == "GOLD-BRANCH-SYSTEM"
        assert ft["templateType"] == "system-vsmart"
        assert ft["lastUpdatedOn"] == 1779119653498
        assert ft["createdOn"] == 1773939469900
        assert ft["owner"] == "USER_IDENTITY-001"
        assert ft["lastUpdatedBy"] == "USER_IDENTITY-001"
        assert ft["createdBy"] == "USER_IDENTITY-002"

        po = sanitized["policy_object_feature_profile"][0]["data"]
        assert po["solution"] == "sdwan"
        assert po["createdBy"] == "USER_IDENTITY-002"
        assert po["lastUpdatedBy"] == "USER_IDENTITY-001"

    def test_sdwan_organization_names_redacted_by_default(self, tmp_path) -> None:
        """SD-WAN organization_names pack (default tier) redacts sp-org-name/tenant-org-name."""
        data = self._sdwan_identity_org_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())

        dt = sanitized["cli_device_template"][0]["data"]
        assert dt["csv-templateId"] == "dt-001"
        assert dt["csv-deviceId"] == "dev-001"
        assert dt["sp-org-name"] == "ORGANIZATION_NAMES-001"
        assert dt["tenant-org-name"] == "ORGANIZATION_NAMES-002"

    def test_sdwan_user_identity_can_be_disabled(self, tmp_path) -> None:
        """SD-WAN user_identity pack can be disabled by the user."""
        data = self._sdwan_identity_org_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(disable=["user_identity"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        ft = sanitized["feature_templates"][0]["data"]
        assert ft["owner"] == "admin@cisco.com"
        assert ft["createdBy"] == "netops@cisco.com"
        assert ft["lastUpdatedBy"] == "admin@cisco.com"

        po = sanitized["policy_object_feature_profile"][0]["data"]
        assert po["createdBy"] == "netops@cisco.com"
        assert po["lastUpdatedBy"] == "admin@cisco.com"

    def test_sdwan_organization_names_can_be_disabled(self, tmp_path) -> None:
        """SD-WAN organization_names pack can be disabled by the user."""
        data = self._sdwan_identity_org_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(disable=["organization_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        dt = sanitized["cli_device_template"][0]["data"]
        assert dt["sp-org-name"] == "ACME Corp - Fabric 610415"
        assert dt["tenant-org-name"] == "ACME-Corp-Tenant"

    @staticmethod
    def _vpn_service_feature_profile_data() -> dict:
        return {
            "service_feature_profile": [
                {
                    "data": {
                        "profileId": "sfp-001",
                        "profileName": "GOLD-SERVICE-PROFILE",
                        "profileType": "service",
                        "solution": "sdwan",
                        "description": "Gold tier service profile",
                        "associatedProfileParcels": [
                            {
                                "parcelId": "parcel-001",
                                "parcelType": "routing/bgp",
                                "createdBy": "admin",
                                "lastUpdatedBy": "admin",
                                "payload": {
                                    "name": "GOLD_BGP_SVPN1200_ROUTING",
                                    "description": "BGP routing for SVPN 1200 ACME",
                                },
                                "subparcels": [],
                            },
                            {
                                "parcelId": "parcel-002",
                                "parcelType": "vpn",
                                "createdBy": "admin",
                                "lastUpdatedBy": "admin",
                                "payload": {
                                    "name": "SVPN-1100-ACME-VPN",
                                    "description": "Service VPN 1100 for ACME Corp",
                                    "data": {
                                        "name": {"value": "SVPN 1100 ACME"},
                                        "description": {"value": "Service VPN 1100"},
                                        "entries": [
                                            {"vpn": {"value": "ACME-VPN-1100"}}
                                        ],
                                    },
                                },
                                "subparcels": [],
                            },
                        ],
                    },
                    "endpoint": "/dataservice/v1/feature-profile/sdwan/service/sfp-001",
                }
            ]
        }

    def test_sdwan_vpn_service_names_excluded_by_default(self, tmp_path) -> None:
        """SD-WAN vpn_service_names pack (optional tier) is not applied unless enabled."""
        data = self._vpn_service_feature_profile_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        parcels = sanitized["service_feature_profile"][0]["data"][
            "associatedProfileParcels"
        ]
        bgp_payload = parcels[0]["payload"]
        vpn_payload = parcels[1]["payload"]
        assert bgp_payload["name"] == "GOLD_BGP_SVPN1200_ROUTING"
        assert bgp_payload["description"] == "BGP routing for SVPN 1200 ACME"
        assert vpn_payload["name"] == "SVPN-1100-ACME-VPN"
        assert vpn_payload["description"] == "Service VPN 1100 for ACME Corp"
        assert vpn_payload["data"]["name"]["value"] == "SVPN 1100 ACME"
        assert vpn_payload["data"]["description"]["value"] == "Service VPN 1100"
        assert vpn_payload["data"]["entries"][0]["vpn"]["value"] == "ACME-VPN-1100"

    def test_sdwan_vpn_service_names_redacts_when_enabled(self, tmp_path) -> None:
        """SD-WAN vpn_service_names pack redacts parcel payload names/descriptions when enabled."""
        data = self._vpn_service_feature_profile_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["vpn_service_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())

        profile_data = sanitized["service_feature_profile"][0]["data"]
        parcels = profile_data["associatedProfileParcels"]
        bgp_parcel = parcels[0]
        vpn_parcel = parcels[1]

        assert bgp_parcel["payload"]["name"] == "VPN_SERVICE_NAMES-001"
        assert bgp_parcel["payload"]["description"] == "VPN_SERVICE_NAMES-003"
        assert vpn_parcel["payload"]["name"] == "VPN_SERVICE_NAMES-002"
        assert vpn_parcel["payload"]["description"] == "VPN_SERVICE_NAMES-004"
        assert vpn_parcel["payload"]["data"]["name"]["value"] == "VPN_SERVICE_NAMES-005"
        assert (
            vpn_parcel["payload"]["data"]["description"]["value"]
            == "VPN_SERVICE_NAMES-006"
        )
        assert (
            vpn_parcel["payload"]["data"]["entries"][0]["vpn"]["value"]
            == "VPN_SERVICE_NAMES-007"
        )

        # Non-sensitive identifiers/metadata preserved
        assert bgp_parcel["parcelId"] == "parcel-001"
        assert bgp_parcel["parcelType"] == "routing/bgp"
        assert vpn_parcel["parcelId"] == "parcel-002"
        assert vpn_parcel["parcelType"] == "vpn"
        assert profile_data["profileId"] == "sfp-001"
        assert profile_data["profileType"] == "service"
        assert profile_data["solution"] == "sdwan"

    def test_sdwan_template_definition_values_excluded_by_default(
        self, tmp_path
    ) -> None:
        """Optional-tier template_definition_values pack is not applied by default."""
        data = {
            "feature_templates": [
                {
                    "data": {
                        "templateId": "ft-vpn-001",
                        "templateName": "GOLD-VPN-1100",
                        "templateType": "cisco_vpn",
                        "templateDefinition": {
                            "name": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": "SVPN 1100 ACME VPN",
                            },
                            "description": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": "Service VPN 1100 for ACME Corp",
                            },
                            "vpn-id": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": 1100,
                            },
                        },
                    },
                    "endpoint": "/dataservice/template/feature/ft-vpn-001",
                }
            ]
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        template_def = sanitized["feature_templates"][0]["data"]["templateDefinition"]
        assert template_def["name"]["vipValue"] == "SVPN 1100 ACME VPN"
        assert (
            template_def["description"]["vipValue"] == "Service VPN 1100 for ACME Corp"
        )

    def test_sdwan_template_definition_values_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """template_definition_values pack redacts vipValue fields when explicitly enabled."""
        data = {
            "feature_templates": [
                {
                    "data": {
                        "templateId": "ft-vpn-001",
                        "templateName": "GOLD-VPN-1100",
                        "templateType": "cisco_vpn",
                        "templateDefinition": {
                            "name": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": "SVPN 1100 ACME VPN",
                            },
                            "description": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": "Service VPN 1100 for ACME Corp",
                            },
                            "vpn-id": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": 1100,
                            },
                        },
                        "editedTemplateDefinition": {
                            "name": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": "SVPN 1100 ACME VPN v2",
                            },
                            "description": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": "Updated Service VPN for ACME",
                            },
                            "vpn-id": {
                                "vipObjectType": "object",
                                "vipType": "constant",
                                "vipValue": 1100,
                            },
                        },
                    },
                    "endpoint": "/dataservice/template/feature/ft-vpn-001",
                },
                {
                    "data": {
                        "templateId": "ft-pim-001",
                        "templateName": "GOLD-MULTICAST",
                        "templateType": "cisco_pim",
                        "templateDefinition": {
                            "pim": {
                                "rp-addr": {
                                    "vipType": "constant",
                                    "vipValue": [
                                        {
                                            "access-list": {
                                                "vipType": "constant",
                                                "vipValue": "ACME-MULTICAST-GROUPS",
                                            },
                                            "address": {
                                                "vipType": "constant",
                                                "vipValue": "10.0.0.1",
                                            },
                                        }
                                    ],
                                }
                            }
                        },
                    },
                    "endpoint": "/dataservice/template/feature/ft-pim-001",
                },
            ]
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["template_definition_values"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())

        vpn_template = sanitized["feature_templates"][0]["data"]
        template_def = vpn_template["templateDefinition"]
        edited_template_def = vpn_template["editedTemplateDefinition"]
        assert template_def["name"]["vipValue"] == "TEMPLATE_DEFINITION_VALUES-001"
        assert (
            edited_template_def["name"]["vipValue"] == "TEMPLATE_DEFINITION_VALUES-002"
        )
        assert (
            template_def["description"]["vipValue"] == "TEMPLATE_DEFINITION_VALUES-003"
        )
        assert (
            edited_template_def["description"]["vipValue"]
            == "TEMPLATE_DEFINITION_VALUES-004"
        )
        # Non-string / non-targeted values preserved
        assert template_def["vpn-id"]["vipValue"] == 1100
        assert edited_template_def["vpn-id"]["vipValue"] == 1100
        assert template_def["name"]["vipObjectType"] == "object"
        assert template_def["name"]["vipType"] == "constant"
        assert vpn_template["templateId"] == "ft-vpn-001"
        assert vpn_template["templateType"] == "cisco_vpn"

        pim_template = sanitized["feature_templates"][1]["data"]
        rp_addr = pim_template["templateDefinition"]["pim"]["rp-addr"]
        assert (
            rp_addr["vipValue"][0]["access-list"]["vipValue"]
            == "TEMPLATE_DEFINITION_VALUES-005"
        )
        assert rp_addr["vipValue"][0]["address"]["vipValue"] != "10.0.0.1"

    @staticmethod
    def _sdwan_policy_definition_data() -> dict:
        return {
            "custom_control_topology_policy_definition": [
                {
                    "data": {
                        "definitionId": "ctrl-001",
                        "name": "Hub-Spoke-Control",
                        "type": "control",
                        "mode": "global",
                        "optimized": "false",
                    },
                    "endpoint": "/template/policy/definition/control/ctrl-001",
                }
            ],
            "traffic_data_policy_definition": [
                {
                    "data": {
                        "definitionId": "td-001",
                        "name": "CLASSIFIED-TRAFFIC-POLICY",
                        "type": "data",
                        "description": "Classified traffic steering policy",
                        "sequences": [
                            {
                                "sequenceId": 1,
                                "sequenceName": "CLASSIFIED-Traffic",
                                "baseAction": "accept",
                                "sequenceType": "data",
                                "sequenceIpType": "ipv4",
                                "match": {"entries": []},
                                "actions": [],
                            }
                        ],
                        "defaultAction": {"type": "accept"},
                        "lastUpdated": 1774294354326,
                        "optimized": "false",
                        "referenceCount": 1,
                    },
                    "endpoint": "/template/policy/definition/data/td-001",
                }
            ],
            "zone_based_firewall_policy_definition": [
                {
                    "data": {
                        "definitionId": "fw-001",
                        "name": "ACME-DIA-FIREWALL",
                        "type": "zoneBasedFW",
                        "description": "Direct Internet Access firewall policy for ACME",
                        "mode": "security",
                        "optimized": "false",
                    },
                    "endpoint": "/template/policy/definition/zonebasedfw/fw-001",
                }
            ],
            "zone_list_policy_object": [
                {
                    "data": {
                        "listId": "zone-001",
                        "name": "CORP-LAN-ZONE",
                        "type": "zone",
                        "entries": [{"vpn": "1100"}],
                        "lastUpdated": 1774294354326,
                        "readOnly": False,
                    },
                    "endpoint": "/template/policy/list/zone/zone-001",
                }
            ],
        }

    def test_sdwan_policy_definition_names_excluded_by_default(self, tmp_path) -> None:
        """SD-WAN policy_definition_names pack (optional tier) is not applied unless enabled."""
        data = self._sdwan_policy_definition_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())

        ctrl = sanitized["custom_control_topology_policy_definition"][0]["data"]
        assert ctrl["name"] == "Hub-Spoke-Control"

        td = sanitized["traffic_data_policy_definition"][0]["data"]
        assert td["name"] == "CLASSIFIED-TRAFFIC-POLICY"
        assert td["description"] == "Classified traffic steering policy"
        assert td["sequences"][0]["sequenceName"] == "CLASSIFIED-Traffic"

        fw = sanitized["zone_based_firewall_policy_definition"][0]["data"]
        assert fw["name"] == "ACME-DIA-FIREWALL"
        assert fw["description"] == "Direct Internet Access firewall policy for ACME"

        zone = sanitized["zone_list_policy_object"][0]["data"]
        assert zone["name"] == "CORP-LAN-ZONE"

    def test_sdwan_policy_definition_names_redacts_when_enabled(self, tmp_path) -> None:
        """SD-WAN policy_definition_names pack redacts names/descriptions/sequenceNames when enabled."""
        data = self._sdwan_policy_definition_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["policy_definition_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        raw = json.dumps(sanitized)

        # Sensitive fields redacted
        assert "Hub-Spoke-Control" not in raw
        assert "CLASSIFIED-TRAFFIC-POLICY" not in raw
        assert "Classified traffic steering policy" not in raw
        assert "CLASSIFIED-Traffic" not in raw
        assert "ACME-DIA-FIREWALL" not in raw
        assert "Direct Internet Access firewall policy for ACME" not in raw
        assert "CORP-LAN-ZONE" not in raw

        ctrl = sanitized["custom_control_topology_policy_definition"][0]["data"]
        assert ctrl["name"] == "POLICY_DEFINITION_NAMES-001"
        assert ctrl["definitionId"] == "ctrl-001"
        assert ctrl["type"] == "control"
        assert ctrl["mode"] == "global"
        assert ctrl["optimized"] == "false"

        td = sanitized["traffic_data_policy_definition"][0]["data"]
        assert td["name"] == "POLICY_DEFINITION_NAMES-002"
        assert td["description"] == "POLICY_DEFINITION_NAMES-003"
        seq = td["sequences"][0]
        assert seq["sequenceName"] == "POLICY_DEFINITION_NAMES-007"
        assert seq["sequenceId"] == 1
        assert seq["baseAction"] == "accept"
        assert seq["sequenceType"] == "data"
        assert seq["sequenceIpType"] == "ipv4"
        assert td["defaultAction"] == {"type": "accept"}
        assert td["referenceCount"] == 1

        fw = sanitized["zone_based_firewall_policy_definition"][0]["data"]
        assert fw["name"] == "POLICY_DEFINITION_NAMES-004"
        assert fw["description"] == "POLICY_DEFINITION_NAMES-005"

        zone = sanitized["zone_list_policy_object"][0]["data"]
        assert zone["name"] == "POLICY_DEFINITION_NAMES-006"
        assert zone["listId"] == "zone-001"
        assert zone["readOnly"] is False
        assert zone["entries"] == [{"vpn": "1100"}]

    @staticmethod
    def _sdwan_template_data() -> dict:
        return {
            "feature_device_template": [
                {
                    "data": {
                        "templateId": "fdt-001",
                        "templateName": "GOLD-BRANCH-WAN-ROUTER",
                        "templateDescription": "Gold tier branch WAN router template for ACME",
                        "deviceType": "vedge-cloud",
                        "deviceRole": "sdwan-edge",
                        "lastUpdatedBy": "admin@cisco.com",
                        "lastUpdatedOn": 1779119653498,
                    },
                    "endpoint": "/dataservice/template/device/fdt-001",
                }
            ],
            "device": [
                {
                    "data": {
                        "uuid": "dev-001",
                        "deviceId": "10.255.0.1",
                        "templateName": "GOLD-BRANCH-WAN-ROUTER",
                        "host-name": "branch-01",
                        "system-ip": "10.255.0.1",
                        "site-id": "100",
                    },
                    "endpoint": "/dataservice/device",
                }
            ],
            "feature_templates": [
                {
                    "data": {
                        "templateId": "ft-001",
                        "templateName": "GOLD-SYSTEM-TEMPLATE",
                        "templateDescription": "Gold tier system feature template",
                        "templateType": "cisco_system",
                        "lastUpdatedBy": "admin",
                        "templateConfiguration": (
                            "system\n host-name branch-01\n "
                            "system-ip 10.255.0.1\n site-id 100\n!"
                        ),
                        "templateConfigurationEdited": (
                            "system\n host-name branch-02\n system-ip 10.255.0.2\n!"
                        ),
                    },
                    "endpoint": "/dataservice/template/feature/ft-001",
                }
            ],
        }

    def test_sdwan_template_names_excluded_by_default(self, tmp_path) -> None:
        """SD-WAN template_names pack is optional-tier - not applied by default."""
        data = self._sdwan_template_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        fdt = sanitized["feature_device_template"][0]["data"]
        assert fdt["templateName"] == "GOLD-BRANCH-WAN-ROUTER"
        assert (
            fdt["templateDescription"]
            == "Gold tier branch WAN router template for ACME"
        )
        assert sanitized["device"][0]["data"]["templateName"] == (
            "GOLD-BRANCH-WAN-ROUTER"
        )
        ft = sanitized["feature_templates"][0]["data"]
        assert ft["templateName"] == "GOLD-SYSTEM-TEMPLATE"
        assert ft["templateDescription"] == "Gold tier system feature template"

    def test_sdwan_template_names_redacts_when_enabled(self, tmp_path) -> None:
        """SD-WAN template_names pack redacts templateName/templateDescription/profileName when enabled."""
        data = self._sdwan_template_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["template_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        raw = json.dumps(sanitized)
        assert "GOLD-BRANCH-WAN-ROUTER" not in raw
        assert "Gold tier branch WAN router template for ACME" not in raw
        assert "GOLD-SYSTEM-TEMPLATE" not in raw
        assert "Gold tier system feature template" not in raw

        fdt = sanitized["feature_device_template"][0]["data"]
        assert fdt["templateName"] == "TEMPLATE_NAMES-001"
        assert fdt["templateDescription"] == "TEMPLATE_NAMES-002"
        assert fdt["templateId"] == "fdt-001"
        assert fdt["deviceType"] == "vedge-cloud"
        assert fdt["deviceRole"] == "sdwan-edge"

        assert sanitized["device"][0]["data"]["templateName"] == "TEMPLATE_NAMES-001"

        ft = sanitized["feature_templates"][0]["data"]
        assert ft["templateName"] == "TEMPLATE_NAMES-003"
        assert ft["templateDescription"] == "TEMPLATE_NAMES-004"
        assert ft["templateId"] == "ft-001"
        assert ft["templateType"] == "cisco_system"

    def test_sdwan_cli_template_configs_excluded_by_default(self, tmp_path) -> None:
        """SD-WAN cli_template_configs pack is optional-tier - not applied by default."""
        data = self._sdwan_template_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        ft = sanitized["feature_templates"][0]["data"]
        # cli_template_configs pack disabled - the CLI blob is not wholesale
        # tokenized (embedded IPs are still redacted by the always-on IP
        # scanner, which is independent of this pack).
        assert ft["templateConfiguration"].startswith("system\n host-name branch-01\n")
        assert "site-id 100" in ft["templateConfiguration"]
        assert ft["templateConfigurationEdited"].startswith(
            "system\n host-name branch-02\n"
        )

    def test_sdwan_cli_template_configs_redacts_when_enabled(self, tmp_path) -> None:
        """SD-WAN cli_template_configs pack redacts CLI blobs when enabled."""
        data = self._sdwan_template_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["cli_template_configs"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        ft = sanitized["feature_templates"][0]["data"]
        assert ft["templateConfiguration"] == "CLI_TEMPLATE_CONFIGS-001"
        assert ft["templateConfigurationEdited"] == "CLI_TEMPLATE_CONFIGS-002"
        assert ft["templateId"] == "ft-001"
        assert ft["templateType"] == "cisco_system"

    def test_sdwan_policy_profile_descriptions_excluded_by_default(
        self, tmp_path
    ) -> None:
        """Profile-level description fields are not redacted unless enabled."""
        data = {
            "policy_object_feature_profile": [
                {
                    "data": {
                        "profileId": "po-001",
                        "profileName": "GLOBAL-POLICY-OBJECTS",
                        "description": "Global policy objects profile for ACME network",
                        "profileType": "policy-object",
                        "solution": "sdwan",
                        "profileParcelCount": 35,
                        "createdBy": "admin",
                        "lastUpdatedBy": "admin",
                    },
                    "endpoint": "/dataservice/v1/feature-profile/sdwan/policy-object/po-001",
                }
            ],
            "policy_object_feature_profile_parcels": [
                {
                    "data": {
                        "profileId": "po-001",
                        "profileName": "GLOBAL-POLICY-OBJECTS",
                        "description": "Global policy objects for branch security zones",
                        "profileType": "policy-object",
                        "solution": "sdwan",
                        "profileParcelCount": 35,
                        "associatedProfileParcels": [
                            {
                                "parcelId": "parcel-001",
                                "parcelType": "app-list",
                                "payload": {
                                    "name": "box_net_apps",
                                    "description": "",
                                },
                                "referenceCount": 0,
                            }
                        ],
                    },
                    "endpoint": "/dataservice/v1/feature-profile/sdwan/policy-object/po-001/parcels",
                }
            ],
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        profile = sanitized["policy_object_feature_profile"][0]["data"]
        parcels = sanitized["policy_object_feature_profile_parcels"][0]["data"]
        assert (
            profile["description"] == "Global policy objects profile for ACME network"
        )
        assert (
            parcels["description"] == "Global policy objects for branch security zones"
        )

    def test_sdwan_policy_profile_descriptions_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """When enabled, profile-level description fields are redacted."""
        data = {
            "policy_object_feature_profile": [
                {
                    "data": {
                        "profileId": "po-001",
                        "profileName": "GLOBAL-POLICY-OBJECTS",
                        "description": "Global policy objects profile for ACME network",
                        "profileType": "policy-object",
                        "solution": "sdwan",
                        "profileParcelCount": 35,
                        "createdBy": "admin",
                        "lastUpdatedBy": "admin",
                    },
                    "endpoint": "/dataservice/v1/feature-profile/sdwan/policy-object/po-001",
                }
            ],
            "policy_object_feature_profile_parcels": [
                {
                    "data": {
                        "profileId": "po-001",
                        "profileName": "GLOBAL-POLICY-OBJECTS",
                        "description": "Global policy objects for branch security zones",
                        "profileType": "policy-object",
                        "solution": "sdwan",
                        "profileParcelCount": 35,
                        "associatedProfileParcels": [
                            {
                                "parcelId": "parcel-001",
                                "parcelType": "app-list",
                                "payload": {
                                    "name": "box_net_apps",
                                    "description": "",
                                },
                                "referenceCount": 0,
                            }
                        ],
                    },
                    "endpoint": "/dataservice/v1/feature-profile/sdwan/policy-object/po-001/parcels",
                }
            ],
        }
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["policy_profile_descriptions"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        profile = sanitized["policy_object_feature_profile"][0]["data"]
        parcels = sanitized["policy_object_feature_profile_parcels"][0]["data"]

        # description fields redacted
        assert profile["description"] == "POLICY_PROFILE_DESCRIPTIONS-001"
        assert parcels["description"] == "POLICY_PROFILE_DESCRIPTIONS-002"

        # unrelated fields preserved
        assert profile["profileId"] == "po-001"
        assert profile["profileName"] == "GLOBAL-POLICY-OBJECTS"
        assert profile["profileType"] == "policy-object"
        assert profile["solution"] == "sdwan"
        assert profile["profileParcelCount"] == 35
        assert parcels["profileId"] == "po-001"
        assert parcels["profileName"] == "GLOBAL-POLICY-OBJECTS"
        assert parcels["profileType"] == "policy-object"
        assert parcels["solution"] == "sdwan"
        assert parcels["profileParcelCount"] == 35
        assert parcels["associatedProfileParcels"] == [
            {
                "parcelId": "parcel-001",
                "parcelType": "app-list",
                "payload": {"name": "box_net_apps", "description": ""},
                "referenceCount": 0,
            }
        ]

    @staticmethod
    def _policy_object_data() -> dict:
        return {
            "vpn_list_policy_object": [
                {
                    "data": {
                        "listId": "vpn-001",
                        "name": "CLASSIFIED",
                        "type": "vpn",
                        "entries": [{"vpn": "200"}],
                        "readOnly": False,
                        "referenceCount": 5,
                    },
                    "endpoint": "/template/policy/list/vpn//CLASSIFIED",
                },
                {
                    "data": {
                        "listId": "vpn-002",
                        "name": "CORPORATE-VPN",
                        "type": "vpn",
                        "entries": [{"vpn": "1100"}],
                        "readOnly": False,
                        "referenceCount": 3,
                    },
                    "endpoint": "/template/policy/list/vpn//CORPORATE-VPN",
                },
            ],
            "site_list_policy_object": [
                {
                    "data": {
                        "listId": "site-001",
                        "name": "ALL-DATACENTERS",
                        "type": "site",
                        "entries": [{"siteId": "1-9"}],
                        "readOnly": False,
                        "referenceCount": 0,
                    },
                    "endpoint": "/template/policy/list/site//ALL-DATACENTERS",
                }
            ],
            "ipv4_prefix_list_policy_object": [
                {
                    "data": {
                        "listId": "pfx-001",
                        "name": "DC-MGMT-PREFIXES",
                        "type": "dataPrefix",
                        "entries": [{"ipPrefix": "10.10.0.0/16"}],
                        "readOnly": False,
                    },
                    "endpoint": "/template/policy/list/dataprefix//DC-MGMT-PREFIXES",
                }
            ],
            "data_ipv4_prefix_list_policy_object": [
                {
                    "data": {
                        "listId": "dpfx-001",
                        "name": "BRANCH-SUBNETS",
                        "type": "dataPrefix",
                        "entries": [{"ipPrefix": "172.16.20.0/24"}],
                        "readOnly": False,
                    },
                    "endpoint": "/template/policy/list/dataprefix//BRANCH-SUBNETS",
                }
            ],
            "preferred_color_group_policy_object": [
                {
                    "data": {
                        "listId": "pcg-001",
                        "name": "PREFER-MPLS-BKUP-INET",
                        "type": "preferredColorGroup",
                        "entries": [
                            {
                                "primaryColor": "mpls",
                                "secondaryColor": "biz-internet",
                            }
                        ],
                        "readOnly": False,
                    },
                    "endpoint": "/template/policy/list/preferredcolorgroup//PREFER-MPLS-BKUP-INET",
                }
            ],
            "standard_community_list_policy_object": [
                {
                    "data": {
                        "listId": "comm-001",
                        "name": "BACKBONE-COMMUNITIES",
                        "type": "community",
                        "entries": [{"community": "65000:100"}],
                        "readOnly": False,
                    },
                    "endpoint": "/template/policy/list/community//BACKBONE-COMMUNITIES",
                }
            ],
        }

    def test_sdwan_policy_object_names_excluded_by_default(self, tmp_path) -> None:
        """SD-WAN policy_object_names pack (optional tier) is not applied by default."""
        data = self._policy_object_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        for key, expected in data.items():
            for expected_item, actual_item in zip(
                expected, sanitized[key], strict=True
            ):
                assert actual_item["data"]["name"] == expected_item["data"]["name"]
                assert actual_item["endpoint"] == expected_item["endpoint"]

    def test_sdwan_policy_object_names_redacts_when_enabled(self, tmp_path) -> None:
        """SD-WAN policy_object_names pack redacts names/endpoints when enabled."""
        data = self._policy_object_data()
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=["policy_object_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "sdwan.json").read_text())
        raw = json.dumps(sanitized)

        # All object names redacted
        assert "CLASSIFIED" not in raw
        assert "CORPORATE-VPN" not in raw
        assert "ALL-DATACENTERS" not in raw
        assert "DC-MGMT-PREFIXES" not in raw
        assert "BRANCH-SUBNETS" not in raw
        assert "PREFER-MPLS-BKUP-INET" not in raw
        assert "BACKBONE-COMMUNITIES" not in raw

        expected_names = {
            "vpn_list_policy_object": [
                "POLICY_OBJECT_NAMES-001",
                "POLICY_OBJECT_NAMES-002",
            ],
            "site_list_policy_object": ["POLICY_OBJECT_NAMES-003"],
            "ipv4_prefix_list_policy_object": ["POLICY_OBJECT_NAMES-004"],
            "data_ipv4_prefix_list_policy_object": ["POLICY_OBJECT_NAMES-005"],
            "preferred_color_group_policy_object": ["POLICY_OBJECT_NAMES-006"],
            "standard_community_list_policy_object": ["POLICY_OBJECT_NAMES-007"],
        }
        expected_endpoints = {
            "vpn_list_policy_object": [
                "POLICY_OBJECT_NAMES-008",
                "POLICY_OBJECT_NAMES-009",
            ],
            "site_list_policy_object": ["POLICY_OBJECT_NAMES-010"],
            "ipv4_prefix_list_policy_object": ["POLICY_OBJECT_NAMES-011"],
            "data_ipv4_prefix_list_policy_object": ["POLICY_OBJECT_NAMES-012"],
            "preferred_color_group_policy_object": ["POLICY_OBJECT_NAMES-013"],
            "standard_community_list_policy_object": ["POLICY_OBJECT_NAMES-014"],
        }
        for key in data:
            for i, actual_item in enumerate(sanitized[key]):
                assert actual_item["data"]["name"] == expected_names[key][i]
                assert actual_item["endpoint"] == expected_endpoints[key][i]

        # Non-sensitive fields preserved
        vpn_0 = sanitized["vpn_list_policy_object"][0]["data"]
        assert vpn_0["listId"] == "vpn-001"
        assert vpn_0["type"] == "vpn"
        assert vpn_0["entries"] == [{"vpn": "200"}]
        assert vpn_0["readOnly"] is False
        assert vpn_0["referenceCount"] == 5

        site_0 = sanitized["site_list_policy_object"][0]["data"]
        assert site_0["listId"] == "site-001"
        assert site_0["type"] == "site"
        assert site_0["entries"] == [{"siteId": "1-9"}]

        # Note: the "ipPrefix" entry values are IP-shaped strings, so the
        # sanitizer's separate, always-on IP scanner redacts them too. That
        # is expected, unrelated behavior - independent of the
        # policy_object_names pack under test here. We only assert that the
        # entries structure (keys) is preserved, not the literal IP value.
        pfx_0 = sanitized["ipv4_prefix_list_policy_object"][0]["data"]
        assert pfx_0["listId"] == "pfx-001"
        assert pfx_0["type"] == "dataPrefix"
        assert list(pfx_0["entries"][0].keys()) == ["ipPrefix"]

        dpfx_0 = sanitized["data_ipv4_prefix_list_policy_object"][0]["data"]
        assert dpfx_0["listId"] == "dpfx-001"
        assert dpfx_0["type"] == "dataPrefix"
        assert list(dpfx_0["entries"][0].keys()) == ["ipPrefix"]

        pcg_0 = sanitized["preferred_color_group_policy_object"][0]["data"]
        assert pcg_0["listId"] == "pcg-001"
        assert pcg_0["type"] == "preferredColorGroup"
        assert pcg_0["entries"] == [
            {"primaryColor": "mpls", "secondaryColor": "biz-internet"}
        ]

        comm_0 = sanitized["standard_community_list_policy_object"][0]["data"]
        assert comm_0["listId"] == "comm-001"
        assert comm_0["type"] == "community"
        assert comm_0["entries"] == [{"community": "65000:100"}]

    def test_profiles_list_shows_sdwan(self) -> None:
        """CLI profiles list should show sdwan."""
        from typer.testing import CliRunner

        from nac_sanitizer.cli.main import app

        runner = CliRunner()
        result = runner.invoke(app, ["profiles", "list"])
        assert result.exit_code == 0
        assert "sdwan" in result.output

    def test_sanitize_with_ise_profile_redacts_credentials(self, tmp_path) -> None:
        """ISE profile default-tier credentials pack redacts RADIUS shared secrets."""
        data = {
            "network_device": [
                {
                    "data": {
                        "NetworkDevice": {
                            "name": "lab-switch-01",
                            "authenticationSettings": {
                                "networkProtocol": "RADIUS",
                                "radiusSharedSecret": "S3cur3R@dius!",
                                "enableKeyWrap": False,
                            },
                            "profileName": "Cisco",
                            "coaPort": 1700,
                        }
                    },
                    "endpoint": "/ers/config/networkdevice/abc-123",
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        raw = json.dumps(sanitized)
        assert "S3cur3R@dius!" not in raw
        # Non-sensitive fields preserved
        assert (
            sanitized["network_device"][0]["data"]["NetworkDevice"]["name"]
            == "lab-switch-01"
        )
        assert (
            sanitized["network_device"][0]["data"]["NetworkDevice"]["coaPort"] == 1700
        )

    def test_sanitize_with_ise_profile_redacts_snmp_communities(self, tmp_path) -> None:
        """ISE profile default-tier snmp_communities pack redacts RO/RW community strings."""
        data = {
            "network_device": [
                {
                    "data": {
                        "NetworkDevice": {
                            "name": "lab-router-02",
                            "snmpsettings": {
                                "version": "TWO_C",
                                "roCommunity": "pub1ic-str1ng",
                                "rwCommunity": "priv@te-str1ng",
                                "pollingInterval": 3600,
                                "linkTrapQuery": True,
                            },
                        }
                    },
                    "endpoint": "/ers/config/networkdevice/def-456",
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        raw = json.dumps(sanitized)
        assert "pub1ic-str1ng" not in raw
        assert "priv@te-str1ng" not in raw
        # Non-sensitive SNMP settings preserved
        nd = sanitized["network_device"][0]["data"]["NetworkDevice"]
        assert nd["snmpsettings"]["pollingInterval"] == 3600
        assert nd["snmpsettings"]["linkTrapQuery"] is True

    def test_sanitize_with_ise_profile_redacts_all_secret_variants(
        self, tmp_path
    ) -> None:
        """ISE profile redacts sharedSecret and previousSharedSecret in addition to radiusSharedSecret."""
        data = {
            "network_device": [
                {
                    "data": {
                        "NetworkDevice": {
                            "name": "lab-wlc-03",
                            "authenticationSettings": {
                                "radiusSharedSecret": "Current$ecret",
                                "previousSharedSecret": "Old$ecret123",
                            },
                            "tacacsSettings": {
                                "sharedSecret": "T@cacs$ecret",
                            },
                        }
                    },
                    "endpoint": "/ers/config/networkdevice/ghi-789",
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        raw = json.dumps(sanitized)
        assert "Current$ecret" not in raw
        assert "Old$ecret123" not in raw
        assert "T@cacs$ecret" not in raw

    def test_sanitize_with_ise_profile_redacts_internal_user_passwords(
        self, tmp_path
    ) -> None:
        """ISE profile default-tier credentials pack redacts password and enablePassword from InternalUser."""
        data = {
            "internal_user": [
                {
                    "data": {
                        "InternalUser": {
                            "id": "950ef99a-7a1a-4806-87f1-e4a0373df036",
                            "name": "jsmith",
                            "enabled": True,
                            "password": "Cl3@rT3xt!",
                            "enablePassword": "En@bl3P@ss!",
                            "changePassword": False,
                            "identityGroups": "b73e0f80-42a9-11f1-8113-00505685e554",
                            "passwordNeverExpires": False,
                        }
                    },
                    "endpoint": "/ers/config/internaluser/950ef99a-7a1a-4806-87f1-e4a0373df036",
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        raw = json.dumps(sanitized)
        assert "Cl3@rT3xt!" not in raw
        assert "En@bl3P@ss!" not in raw
        user = sanitized["internal_user"][0]["data"]["InternalUser"]
        assert user["name"] == "jsmith"
        assert user["enabled"] is True
        assert user["identityGroups"] == "b73e0f80-42a9-11f1-8113-00505685e554"

    def test_ise_optional_packs_excluded_by_default(self, tmp_path) -> None:
        """ISE optional-tier packs (usernames, mac_addresses, domains) are not applied by default."""
        data = {
            "endpoint": [
                {
                    "data": {
                        "ERSEndPoint": {
                            "id": "aaaa-bbbb-cccc",
                            "name": "AA:BB:CC:DD:EE:FF",
                            "mac": "AA:BB:CC:DD:EE:FF",
                            "staticProfileAssignment": False,
                        }
                    },
                    "endpoint": "/ers/config/endpoint/aaaa-bbbb-cccc",
                }
            ],
            "internal_user": [
                {
                    "data": {
                        "InternalUser": {
                            "name": "jsmith",
                            "userName": "jsmith",
                            "domain": "corp.example.com",
                        }
                    },
                    "endpoint": "/ers/config/internaluser/dddd-eeee",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Optional packs should NOT be redacted by default
        ers = sanitized["endpoint"][0]["data"]["ERSEndPoint"]
        assert ers["mac"] == "AA:BB:CC:DD:EE:FF"
        user = sanitized["internal_user"][0]["data"]["InternalUser"]
        assert user["userName"] == "jsmith"
        assert user["domain"] == "corp.example.com"

    def test_ise_optional_packs_applied_when_enabled(self, tmp_path) -> None:
        """ISE optional-tier packs redact when explicitly enabled."""
        data = {
            "endpoint": [
                {
                    "data": {
                        "ERSEndPoint": {
                            "id": "aaaa-bbbb-cccc",
                            "mac": "AA:BB:CC:DD:EE:FF",
                        }
                    },
                    "endpoint": "/ers/config/endpoint/aaaa-bbbb-cccc",
                }
            ],
            "internal_user": [
                {
                    "data": {
                        "InternalUser": {
                            "userName": "jsmith",
                            "domain": "corp.example.com",
                        }
                    },
                    "endpoint": "/ers/config/internaluser/dddd-eeee",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["usernames", "mac_addresses", "domains"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        ers = sanitized["endpoint"][0]["data"]["ERSEndPoint"]
        assert ers["mac"] != "AA:BB:CC:DD:EE:FF"
        user = sanitized["internal_user"][0]["data"]["InternalUser"]
        assert user["userName"] != "jsmith"
        assert user["domain"] != "corp.example.com"

    @staticmethod
    def _tacacs_data() -> dict:
        return {
            "tacacs_profile": [
                {
                    "data": {
                        "id": "73d232c0-f351-11ee-8954-a21daf388194",
                        "name": "Aruba-Root-Shell",
                        "description": "Root Level Privileges for Aruba Controllers Admins",
                        "sessionAttributes": {
                            "sessionAttributeList": [
                                {
                                    "type": "MANDATORY",
                                    "name": "service-type",
                                    "value": "root",
                                }
                            ]
                        },
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacsprofile/73d232c0-f351-11ee-8954-a21daf388194",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacsprofile/73d232c0-f351-11ee-8954-a21daf388194",
                },
                {
                    "data": {
                        "id": "9bad4c20-f36b-11ee-8954-a21daf388194",
                        "name": "AirWaves-Admin-Profile",
                        "description": "Administrator Privileges for AirWaves Admins",
                        "sessionAttributes": {
                            "sessionAttributeList": [
                                {
                                    "type": "MANDATORY",
                                    "name": "priv-lvl",
                                    "value": "15",
                                }
                            ]
                        },
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacsprofile/9bad4c20-f36b-11ee-8954-a21daf388194",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacsprofile/9bad4c20-f36b-11ee-8954-a21daf388194",
                },
            ],
            "tacacs_command_set": [
                {
                    "data": {
                        "id": "96373ea0-9f5a-11ee-94be-faa732630355",
                        "name": "DNAC-Full-Admin",
                        "description": "DNAC Admin",
                        "permitUnmatched": True,
                        "commands": {"commandList": []},
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacscommandsets/96373ea0-9f5a-11ee-94be-faa732630355",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacscommandsets/96373ea0-9f5a-11ee-94be-faa732630355",
                },
                {
                    "data": {
                        "id": "b672bd70-9f5a-11ee-94be-faa732630355",
                        "name": "DNAC-ReadOnly",
                        "description": "DNAC Observer (Read Only)",
                        "permitUnmatched": False,
                        "commands": {"commandList": []},
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacscommandsets/b672bd70-9f5a-11ee-94be-faa732630355",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacscommandsets/b672bd70-9f5a-11ee-94be-faa732630355",
                },
            ],
        }

    def test_ise_tacacs_profiles_pack_excluded_by_default(self, tmp_path) -> None:
        """ISE tacacs_profiles pack (optional tier) is not applied unless enabled."""
        data = self._tacacs_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        profile = sanitized["tacacs_profile"][0]["data"]
        assert profile["name"] == "Aruba-Root-Shell"
        assert (
            profile["description"]
            == "Root Level Privileges for Aruba Controllers Admins"
        )
        attr = profile["sessionAttributes"]["sessionAttributeList"][0]
        assert attr["name"] == "service-type"
        assert attr["value"] == "root"
        cmd_set = sanitized["tacacs_command_set"][0]["data"]
        assert cmd_set["name"] == "DNAC-Full-Admin"
        assert cmd_set["description"] == "DNAC Admin"

    def test_ise_tacacs_profiles_pack_applied_when_enabled(self, tmp_path) -> None:
        """ISE tacacs_profiles pack redacts names/descriptions/session attrs when enabled."""
        data = self._tacacs_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["tacacs_profiles"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        raw = json.dumps(sanitized)

        # Sensitive fields redacted
        assert "Aruba-Root-Shell" not in raw
        assert "AirWaves-Admin-Profile" not in raw
        assert "Root Level Privileges for Aruba Controllers Admins" not in raw
        assert "Administrator Privileges for AirWaves Admins" not in raw
        assert "service-type" not in raw
        assert "priv-lvl" not in raw
        assert "DNAC-Full-Admin" not in raw
        assert "DNAC-ReadOnly" not in raw
        assert "DNAC Admin" not in raw
        assert "DNAC Observer (Read Only)" not in raw

        profile_0 = sanitized["tacacs_profile"][0]["data"]
        profile_1 = sanitized["tacacs_profile"][1]["data"]
        attr_0 = profile_0["sessionAttributes"]["sessionAttributeList"][0]
        attr_1 = profile_1["sessionAttributes"]["sessionAttributeList"][0]

        # Non-sensitive fields preserved
        assert profile_0["id"] == "73d232c0-f351-11ee-8954-a21daf388194"
        assert profile_1["id"] == "9bad4c20-f36b-11ee-8954-a21daf388194"
        assert attr_0["type"] == "MANDATORY"
        assert attr_1["type"] == "MANDATORY"
        assert "10.0.0.140" not in profile_0["link"]["href"]

        cmd_set_0 = sanitized["tacacs_command_set"][0]["data"]
        cmd_set_1 = sanitized["tacacs_command_set"][1]["data"]
        assert cmd_set_0["id"] == "96373ea0-9f5a-11ee-94be-faa732630355"
        assert cmd_set_1["id"] == "b672bd70-9f5a-11ee-94be-faa732630355"
        assert cmd_set_0["permitUnmatched"] is True
        assert cmd_set_1["permitUnmatched"] is False
        assert cmd_set_0["commands"] == {"commandList": []}

    def test_ise_repository_config_excluded_by_default(self, tmp_path) -> None:
        """ISE repository_config pack (name, path) NOT redacted by default."""
        data = {
            "repository": [
                {
                    "data": {
                        "name": "ISE-Backup-SFTP",
                        "protocol": "SFTP",
                        "serverName": "10.0.0.206",
                        "path": "/backups/ise/nightly",
                        "enablePki": False,
                        "userName": "backup-svc",
                        "password": "",
                    },
                    "endpoint": "/api/v1/repository/ISE-Backup",
                },
                {
                    "data": {
                        "name": "Config-Archive-FTP",
                        "protocol": "FTP",
                        "serverName": "10.0.0.171",
                        "path": "/archive/configs",
                        "userName": "ftpuser",
                        "password": "",
                    },
                    "endpoint": "/api/v1/repository/WIN-19",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        assert sanitized["repository"][0]["data"]["name"] == "ISE-Backup-SFTP"
        assert sanitized["repository"][0]["data"]["path"] == "/backups/ise/nightly"
        assert sanitized["repository"][1]["data"]["name"] == "Config-Archive-FTP"
        assert sanitized["repository"][1]["data"]["path"] == "/archive/configs"

    def test_ise_repository_config_redacts_when_enabled(self, tmp_path) -> None:
        """ISE repository_config pack redacts name/path when enabled; other fields preserved."""
        data = {
            "repository": [
                {
                    "data": {
                        "name": "ISE-Backup-SFTP",
                        "protocol": "SFTP",
                        "serverName": "10.0.0.206",
                        "path": "/backups/ise/nightly",
                        "enablePki": False,
                        "userName": "backup-svc",
                        "password": "",
                    },
                    "endpoint": "/api/v1/repository/ISE-Backup",
                },
                {
                    "data": {
                        "name": "Config-Archive-FTP",
                        "protocol": "FTP",
                        "serverName": "10.0.0.171",
                        "path": "/archive/configs",
                        "userName": "ftpuser",
                        "password": "",
                    },
                    "endpoint": "/api/v1/repository/WIN-19",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["repository_config"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        assert sanitized["repository"][0]["data"]["name"] == "REPOSITORY_CONFIG-001"
        assert sanitized["repository"][1]["data"]["name"] == "REPOSITORY_CONFIG-002"
        assert sanitized["repository"][0]["data"]["path"] == "REPOSITORY_CONFIG-003"
        assert sanitized["repository"][1]["data"]["path"] == "REPOSITORY_CONFIG-004"
        assert sanitized["repository"][0]["data"]["protocol"] == "SFTP"
        assert sanitized["repository"][0]["data"]["enablePki"] is False
        assert sanitized["repository"][1]["data"]["protocol"] == "FTP"

    def test_ise_policy_names_excluded_by_default(self, tmp_path) -> None:
        """ISE policy_names pack (optional tier) is not redacted by default."""
        data = {
            "allowed_protocols": [
                {
                    "data": {
                        "id": "926901b0-8c01-11e6-996c-525400b48521",
                        "name": "Default-Device-Admin-Protocols",
                        "description": "Default Allowed Protocol Service Device Admin",
                        "allowPapAscii": True,
                        "allowChap": True,
                        "allowMsChapV1": True,
                    },
                    "endpoint": "/ers/config/allowedprotocols/926901b0-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "92613980-8c01-11e6-996c-525400b48521",
                        "name": "EAP-TLS-Corp-Wireless",
                        "description": "Default Allowed Protocol Service",
                        "allowPapAscii": False,
                        "allowEapTls": True,
                    },
                    "endpoint": "/ers/config/allowedprotocols/92613980-8c01-11e6-996c-525400b48521",
                },
            ],
            "allowed_protocols_tacacs": [
                {
                    "data": {
                        "id": "a1b2c3d4-1234-5678-9abc-def012345678",
                        "name": "TACACS-Default-Protocols",
                        "description": "Default TACACS Protocol Service",
                        "allowPapAscii": True,
                        "allowChap": True,
                    },
                    "endpoint": "/ers/config/allowedprotocolstacacs/a1b2c3d4-1234-5678-9abc-def012345678",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Policy names should NOT be redacted by default (optional tier)
        assert (
            sanitized["allowed_protocols"][0]["data"]["name"]
            == "Default-Device-Admin-Protocols"
        )
        assert (
            sanitized["allowed_protocols"][1]["data"]["name"] == "EAP-TLS-Corp-Wireless"
        )
        assert (
            sanitized["allowed_protocols_tacacs"][0]["data"]["name"]
            == "TACACS-Default-Protocols"
        )
        # But other fields should remain
        assert (
            sanitized["allowed_protocols"][0]["data"]["id"]
            == "926901b0-8c01-11e6-996c-525400b48521"
        )
        assert (
            sanitized["allowed_protocols"][0]["data"]["description"]
            == "Default Allowed Protocol Service Device Admin"
        )
        assert sanitized["allowed_protocols"][0]["data"]["allowPapAscii"] is True

    def test_ise_policy_names_redacts_when_enabled(self, tmp_path) -> None:
        """ISE policy_names pack redacts policy names when explicitly enabled."""
        data = {
            "allowed_protocols": [
                {
                    "data": {
                        "id": "926901b0-8c01-11e6-996c-525400b48521",
                        "name": "Default-Device-Admin-Protocols",
                        "description": "Default Allowed Protocol Service Device Admin",
                        "allowPapAscii": True,
                        "allowChap": True,
                        "allowMsChapV1": True,
                    },
                    "endpoint": "/ers/config/allowedprotocols/926901b0-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "92613980-8c01-11e6-996c-525400b48521",
                        "name": "EAP-TLS-Corp-Wireless",
                        "description": "Default Allowed Protocol Service",
                        "allowPapAscii": False,
                        "allowEapTls": True,
                    },
                    "endpoint": "/ers/config/allowedprotocols/92613980-8c01-11e6-996c-525400b48521",
                },
            ],
            "allowed_protocols_tacacs": [
                {
                    "data": {
                        "id": "a1b2c3d4-1234-5678-9abc-def012345678",
                        "name": "TACACS-Default-Protocols",
                        "description": "Default TACACS Protocol Service",
                        "allowPapAscii": True,
                        "allowChap": True,
                    },
                    "endpoint": "/ers/config/allowedprotocolstacacs/a1b2c3d4-1234-5678-9abc-def012345678",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["policy_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Policy names should be redacted
        assert sanitized["allowed_protocols"][0]["data"]["name"] == "POLICY_NAMES_001"
        assert sanitized["allowed_protocols"][1]["data"]["name"] == "POLICY_NAMES_002"
        assert (
            sanitized["allowed_protocols_tacacs"][0]["data"]["name"]
            == "POLICY_NAMES_003"
        )
        # But other fields should be preserved
        assert (
            sanitized["allowed_protocols"][0]["data"]["id"]
            == "926901b0-8c01-11e6-996c-525400b48521"
        )
        assert (
            sanitized["allowed_protocols"][0]["data"]["description"]
            == "Default Allowed Protocol Service Device Admin"
        )
        assert sanitized["allowed_protocols"][0]["data"]["allowPapAscii"] is True
        assert sanitized["allowed_protocols"][1]["data"]["allowEapTls"] is True
        assert sanitized["allowed_protocols_tacacs"][0]["data"]["allowChap"] is True

    def test_ise_downloadable_acl_names_excluded_by_default(self, tmp_path) -> None:
        """ISE downloadable_acl_names pack is not applied by default."""
        data = {
            "downloadable_acl": [
                {
                    "data": {
                        "id": "9825aa40-8c01-11e6-996c-525400b48521",
                        "name": "DENY_ALL_IPV4",
                        "description": "Deny all ipv4 traffic",
                        "dacl": "deny ip any any",
                        "daclType": "IPV4",
                    },
                    "endpoint": "/ers/config/downloadableacl/9825aa40-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "d51e3b40-f945-11eb-953e-0050568fa723",
                        "name": "QUARANTINE_ACL",
                        "description": "Deny all ipv6 traffic",
                        "dacl": "deny ipv6 any any",
                        "daclType": "IPV6",
                    },
                    "endpoint": "/ers/config/downloadableacl/d51e3b40-f945-11eb-953e-0050568fa723",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Names should NOT be redacted by default (optional tier)
        assert sanitized["downloadable_acl"][0]["data"]["name"] == "DENY_ALL_IPV4"
        assert sanitized["downloadable_acl"][1]["data"]["name"] == "QUARANTINE_ACL"
        # Other fields should be preserved
        assert (
            sanitized["downloadable_acl"][0]["data"]["id"]
            == "9825aa40-8c01-11e6-996c-525400b48521"
        )
        assert (
            sanitized["downloadable_acl"][0]["data"]["description"]
            == "Deny all ipv4 traffic"
        )
        assert sanitized["downloadable_acl"][0]["data"]["dacl"] == "deny ip any any"
        assert sanitized["downloadable_acl"][0]["data"]["daclType"] == "IPV4"

    def test_ise_downloadable_acl_names_redacts_when_enabled(self, tmp_path) -> None:
        """ISE downloadable_acl_names pack redacts ACL names when explicitly enabled."""
        data = {
            "downloadable_acl": [
                {
                    "data": {
                        "id": "9825aa40-8c01-11e6-996c-525400b48521",
                        "name": "DENY_ALL_IPV4",
                        "description": "Deny all ipv4 traffic",
                        "dacl": "deny ip any any",
                        "daclType": "IPV4",
                    },
                    "endpoint": "/ers/config/downloadableacl/9825aa40-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "d51e3b40-f945-11eb-953e-0050568fa723",
                        "name": "QUARANTINE_ACL",
                        "description": "Deny all ipv6 traffic",
                        "dacl": "deny ipv6 any any",
                        "daclType": "IPV6",
                    },
                    "endpoint": "/ers/config/downloadableacl/d51e3b40-f945-11eb-953e-0050568fa723",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["downloadable_acl_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Names should be redacted when enabled
        assert (
            sanitized["downloadable_acl"][0]["data"]["name"]
            == "DOWNLOADABLE_ACL_NAMES-001"
        )
        assert (
            sanitized["downloadable_acl"][1]["data"]["name"]
            == "DOWNLOADABLE_ACL_NAMES-002"
        )
        # Other sensitive fields should NOT be redacted (id, description, dacl, daclType)
        assert (
            sanitized["downloadable_acl"][0]["data"]["id"]
            == "9825aa40-8c01-11e6-996c-525400b48521"
        )
        assert (
            sanitized["downloadable_acl"][0]["data"]["description"]
            == "Deny all ipv4 traffic"
        )
        assert sanitized["downloadable_acl"][0]["data"]["dacl"] == "deny ip any any"
        assert sanitized["downloadable_acl"][0]["data"]["daclType"] == "IPV4"
        assert (
            sanitized["downloadable_acl"][1]["data"]["id"]
            == "d51e3b40-f945-11eb-953e-0050568fa723"
        )
        assert (
            sanitized["downloadable_acl"][1]["data"]["description"]
            == "Deny all ipv6 traffic"
        )
        assert sanitized["downloadable_acl"][1]["data"]["dacl"] == "deny ipv6 any any"
        assert sanitized["downloadable_acl"][1]["data"]["daclType"] == "IPV6"

    def test_ise_identity_sources_excluded_by_default(self, tmp_path) -> None:
        """ISE identity_sources optional pack is not applied by default."""
        data = {
            "certificate_authentication_profile": [
                {
                    "data": {
                        "id": "167942e0-dbea-11ee-94be-faa732630355",
                        "name": "Azure-TLS-Cert-Profile",
                        "description": "Azure_TLS_Certificate_Profile",
                        "externalIdentityStoreName": "[not applicable]",
                        "certificateAttributeName": "SUBJECT_COMMON_NAME",
                        "allowedAsUserName": False,
                        "matchMode": "NEVER",
                        "usernameFrom": "CERTIFICATE",
                    },
                    "endpoint": "/ers/config/certificateprofile/167942e0-dbea-11ee-94be-faa732630355",
                },
                {
                    "data": {
                        "id": "d59cd630-985d-11ee-94be-faa732630355",
                        "name": "Corp-Machine-Cert-Profile",
                        "description": "",
                        "externalIdentityStoreName": "CORP_AD_wan.example.com",
                        "certificateAttributeName": "SUBJECT_ALTERNATIVE_NAME",
                        "allowedAsUserName": False,
                        "matchMode": "RESOLVE_IDENTITY_AMBIGUITY",
                        "usernameFrom": "CERTIFICATE",
                    },
                    "endpoint": "/ers/config/certificateprofile/d59cd630-985d-11ee-94be-faa732630355",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Optional pack NOT enabled - names and externalIdentityStoreName should NOT be redacted
        cert1 = sanitized["certificate_authentication_profile"][0]["data"]
        assert cert1["name"] == "Azure-TLS-Cert-Profile"
        assert cert1["externalIdentityStoreName"] == "[not applicable]"
        cert2 = sanitized["certificate_authentication_profile"][1]["data"]
        assert cert2["name"] == "Corp-Machine-Cert-Profile"
        assert cert2["externalIdentityStoreName"] == "CORP_AD_wan.example.com"
        # Other fields should still be preserved
        assert cert1["id"] == "167942e0-dbea-11ee-94be-faa732630355"
        assert cert1["certificateAttributeName"] == "SUBJECT_COMMON_NAME"

    def test_ise_identity_sources_redacts_when_enabled(self, tmp_path) -> None:
        """ISE identity_sources pack redacts name and externalIdentityStoreName when enabled."""
        data = {
            "certificate_authentication_profile": [
                {
                    "data": {
                        "id": "167942e0-dbea-11ee-94be-faa732630355",
                        "name": "Azure-TLS-Cert-Profile",
                        "description": "Azure_TLS_Certificate_Profile",
                        "externalIdentityStoreName": "[not applicable]",
                        "certificateAttributeName": "SUBJECT_COMMON_NAME",
                        "allowedAsUserName": False,
                        "matchMode": "NEVER",
                        "usernameFrom": "CERTIFICATE",
                    },
                    "endpoint": "/ers/config/certificateprofile/167942e0-dbea-11ee-94be-faa732630355",
                },
                {
                    "data": {
                        "id": "d59cd630-985d-11ee-94be-faa732630355",
                        "name": "Corp-Machine-Cert-Profile",
                        "description": "",
                        "externalIdentityStoreName": "CORP_AD_wan.example.com",
                        "certificateAttributeName": "SUBJECT_ALTERNATIVE_NAME",
                        "allowedAsUserName": False,
                        "matchMode": "RESOLVE_IDENTITY_AMBIGUITY",
                        "usernameFrom": "CERTIFICATE",
                    },
                    "endpoint": "/ers/config/certificateprofile/d59cd630-985d-11ee-94be-faa732630355",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["identity_sources"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # identity_sources enabled - names and externalIdentityStoreName should be redacted
        cert1 = sanitized["certificate_authentication_profile"][0]["data"]
        assert cert1["name"] == "IDENTITY_SOURCES-003"
        assert cert1["externalIdentityStoreName"] == "IDENTITY_SOURCES-001"
        cert2 = sanitized["certificate_authentication_profile"][1]["data"]
        assert cert2["name"] == "IDENTITY_SOURCES-004"
        assert cert2["externalIdentityStoreName"] == "IDENTITY_SOURCES-002"
        # Non-identity_sources fields should be preserved
        assert cert1["id"] == "167942e0-dbea-11ee-94be-faa732630355"
        assert cert1["description"] == "Azure_TLS_Certificate_Profile"
        assert cert1["certificateAttributeName"] == "SUBJECT_COMMON_NAME"
        assert cert1["allowedAsUserName"] is False
        assert cert1["matchMode"] == "NEVER"
        assert cert2["id"] == "d59cd630-985d-11ee-94be-faa732630355"
        assert cert2["description"] == ""
        assert cert2["certificateAttributeName"] == "SUBJECT_ALTERNATIVE_NAME"

    def test_ise_license_tier_names_excluded_by_default(self, tmp_path) -> None:
        """ISE optional-tier license_tier_names pack is not applied by default."""
        data = {
            "license_tier_state": [
                {
                    "data": [
                        {
                            "name": "ESSENTIAL",
                            "status": "ENABLED",
                            "compliance": "COMPLIANT",
                            "consumptionCounter": 25664,
                            "daysOutOfCompliance": "-",
                            "lastAuthorization": "May 27,2026 19:38:38 PM",
                        },
                        {
                            "name": "ADVANTAGE",
                            "status": "ENABLED",
                            "compliance": "COMPLIANT",
                            "consumptionCounter": 9243,
                            "daysOutOfCompliance": "-",
                            "lastAuthorization": "May 27,2026 19:38:38 PM",
                        },
                        {
                            "name": "PREMIER",
                            "status": "ENABLED",
                            "compliance": "COMPLIANT",
                            "consumptionCounter": 2856,
                            "daysOutOfCompliance": "-",
                            "lastAuthorization": "May 27,2026 19:38:38 PM",
                        },
                    ]
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Optional pack should NOT be redacted by default
        assert sanitized["license_tier_state"][0]["data"][0]["name"] == "ESSENTIAL"
        assert sanitized["license_tier_state"][0]["data"][1]["name"] == "ADVANTAGE"
        assert sanitized["license_tier_state"][0]["data"][2]["name"] == "PREMIER"

    def test_ise_license_names_kept_even_when_old_pack_enabled(self, tmp_path) -> None:
        """License names are fixed product names; the profile no longer tokenizes them.

        A tokenized name is not one of the five values ISE accepts, so the old
        license_tier_names pack was removed. Enabling it by name is a no-op.
        """
        data = {
            "license_tier_state": [
                {
                    "data": [
                        {
                            "name": "ESSENTIAL",
                            "status": "ENABLED",
                            "compliance": "COMPLIANT",
                            "consumptionCounter": 25664,
                            "daysOutOfCompliance": "-",
                            "lastAuthorization": "May 27,2026 19:38:38 PM",
                        },
                        {
                            "name": "ADVANTAGE",
                            "status": "ENABLED",
                            "compliance": "COMPLIANT",
                            "consumptionCounter": 9243,
                            "daysOutOfCompliance": "-",
                            "lastAuthorization": "May 27,2026 19:38:38 PM",
                        },
                        {
                            "name": "PREMIER",
                            "status": "ENABLED",
                            "compliance": "COMPLIANT",
                            "consumptionCounter": 2856,
                            "daysOutOfCompliance": "-",
                            "lastAuthorization": "May 27,2026 19:38:38 PM",
                        },
                    ]
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["license_tier_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Tier names are unchanged
        assert sanitized["license_tier_state"][0]["data"][0]["name"] == "ESSENTIAL"
        assert sanitized["license_tier_state"][0]["data"][1]["name"] == "ADVANTAGE"
        assert sanitized["license_tier_state"][0]["data"][2]["name"] == "PREMIER"
        # And so are the other fields
        assert sanitized["license_tier_state"][0]["data"][0]["status"] == "ENABLED"
        assert (
            sanitized["license_tier_state"][0]["data"][0]["compliance"] == "COMPLIANT"
        )
        assert (
            sanitized["license_tier_state"][0]["data"][0]["consumptionCounter"] == 25664
        )
        assert (
            sanitized["license_tier_state"][0]["data"][0]["daysOutOfCompliance"] == "-"
        )
        assert (
            sanitized["license_tier_state"][0]["data"][0]["lastAuthorization"]
            == "May 27,2026 19:38:38 PM"
        )

    def test_ise_security_groups_excluded_by_default(self, tmp_path) -> None:
        """ISE security_groups optional-tier pack is not applied by default."""
        data = {
            "trustsec_security_group": [
                {
                    "data": {
                        "id": "fba9f273-839e-4b95-9764-61b24315132e",
                        "name": "Aruba_Wireless_APs",
                        "description": "Aruba Wireless Access Points",
                        "value": 902,
                        "generationId": "10",
                        "propogateToApic": False,
                    },
                    "endpoint": "/ers/config/sgt/fba9f273-839e-4b95-9764-61b24315132e",
                }
            ],
            "trustsec_security_group_acl": [
                {
                    "data": {
                        "id": "e05e3fb0-0a18-11ee-adf3-76129057aa4e",
                        "name": "Allow_DHCP_DNS",
                        "description": "Sample contract to allow DHCP and DNS",
                        "generationId": "0",
                        "aclcontent": "permit udp dst eq 67\npermit udp dst eq 68\npermit tcp dst eq 53\ndeny ip",
                    },
                    "endpoint": "/ers/config/sgacl/e05e3fb0-0a18-11ee-adf3-76129057aa4e",
                }
            ],
            "trustsec_egress_matrix_cell": [
                {
                    "data": {
                        "id": "92c1a900-8c01-11e6-996c-525400b48521",
                        "name": "Auditors-to-Servers",
                        "description": "Default egress rule",
                        "sourceSgtId": "92bb1950-8c01-11e6-996c-525400b48521",
                        "destinationSgtId": "92bb1950-8c01-11e6-996c-525400b48521",
                        "matrixCellStatus": "ENABLED",
                        "defaultRule": "PERMIT_IP",
                        "sgacls": ["92951ac0-8c01-11e6-996c-525400b48521"],
                    },
                    "endpoint": "/ers/config/egressmatrixcell/92c1a900-8c01-11e6-996c-525400b48521",
                }
            ],
            "trustsec_egress_matrix_cell_default": [
                {
                    "data": {
                        "id": "09543131-192d-11ef-91f1-4a5b331df49b",
                        "name": "Default-Cell-Deny",
                        "sourceSgtId": "fba9f273-839e-4b95-9764-61b24315132e",
                        "destinationSgtId": "63860f29-2aac-4759-a3e6-260d3d227ef5",
                        "matrixCellStatus": "ENABLED",
                        "defaultRule": "DENY_IP",
                        "sgacls": ["92919850-8c01-11e6-996c-525400b48521"],
                    },
                    "endpoint": "/ers/config/egressmatrixcell/09543131-192d-11ef-91f1-4a5b331df49b",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        sg = sanitized["trustsec_security_group"][0]["data"]
        assert sg["name"] == "Aruba_Wireless_APs"
        assert sg["description"] == "Aruba Wireless Access Points"
        acl = sanitized["trustsec_security_group_acl"][0]["data"]
        assert acl["name"] == "Allow_DHCP_DNS"
        cell = sanitized["trustsec_egress_matrix_cell"][0]["data"]
        assert cell["name"] == "Auditors-to-Servers"
        default_cell = sanitized["trustsec_egress_matrix_cell_default"][0]["data"]
        assert default_cell["name"] == "Default-Cell-Deny"

    def test_ise_security_groups_redacts_when_enabled(self, tmp_path) -> None:
        """ISE security_groups pack redacts SGT/SGACL/matrix cell names when enabled."""
        data = {
            "trustsec_security_group": [
                {
                    "data": {
                        "id": "fba9f273-839e-4b95-9764-61b24315132e",
                        "name": "Aruba_Wireless_APs",
                        "description": "Aruba Wireless Access Points",
                        "value": 902,
                        "generationId": "10",
                        "propogateToApic": False,
                    },
                    "endpoint": "/ers/config/sgt/fba9f273-839e-4b95-9764-61b24315132e",
                }
            ],
            "trustsec_security_group_acl": [
                {
                    "data": {
                        "id": "e05e3fb0-0a18-11ee-adf3-76129057aa4e",
                        "name": "Allow_DHCP_DNS",
                        "description": "Sample contract to allow DHCP and DNS",
                        "generationId": "0",
                        "aclcontent": "permit udp dst eq 67\npermit udp dst eq 68\npermit tcp dst eq 53\ndeny ip",
                    },
                    "endpoint": "/ers/config/sgacl/e05e3fb0-0a18-11ee-adf3-76129057aa4e",
                }
            ],
            "trustsec_egress_matrix_cell": [
                {
                    "data": {
                        "id": "92c1a900-8c01-11e6-996c-525400b48521",
                        "name": "Auditors-to-Servers",
                        "description": "Default egress rule",
                        "sourceSgtId": "92bb1950-8c01-11e6-996c-525400b48521",
                        "destinationSgtId": "92bb1950-8c01-11e6-996c-525400b48521",
                        "matrixCellStatus": "ENABLED",
                        "defaultRule": "PERMIT_IP",
                        "sgacls": ["92951ac0-8c01-11e6-996c-525400b48521"],
                    },
                    "endpoint": "/ers/config/egressmatrixcell/92c1a900-8c01-11e6-996c-525400b48521",
                }
            ],
            "trustsec_egress_matrix_cell_default": [
                {
                    "data": {
                        "id": "09543131-192d-11ef-91f1-4a5b331df49b",
                        "name": "Default-Cell-Deny",
                        "sourceSgtId": "fba9f273-839e-4b95-9764-61b24315132e",
                        "destinationSgtId": "63860f29-2aac-4759-a3e6-260d3d227ef5",
                        "matrixCellStatus": "ENABLED",
                        "defaultRule": "DENY_IP",
                        "sgacls": ["92919850-8c01-11e6-996c-525400b48521"],
                    },
                    "endpoint": "/ers/config/egressmatrixcell/09543131-192d-11ef-91f1-4a5b331df49b",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["security_groups"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        sg = sanitized["trustsec_security_group"][0]["data"]
        assert sg["name"] == "SECURITY_GROUPS-001"
        assert sg["description"] == "SECURITY_GROUPS-002"
        assert sg["id"] == "fba9f273-839e-4b95-9764-61b24315132e"
        assert sg["value"] == 902
        assert sg["generationId"] == "10"

        acl = sanitized["trustsec_security_group_acl"][0]["data"]
        assert acl["name"] == "SECURITY_GROUPS-003"
        assert (
            acl["aclcontent"]
            == "permit udp dst eq 67\npermit udp dst eq 68\npermit tcp dst eq 53\ndeny ip"
        )

        cell = sanitized["trustsec_egress_matrix_cell"][0]["data"]
        assert cell["name"] == "SECURITY_GROUPS-004"
        assert cell["sgacls"] == ["92951ac0-8c01-11e6-996c-525400b48521"]
        assert cell["matrixCellStatus"] == "ENABLED"
        assert cell["defaultRule"] == "PERMIT_IP"

        default_cell = sanitized["trustsec_egress_matrix_cell_default"][0]["data"]
        assert default_cell["name"] == "SECURITY_GROUPS-005"
        assert default_cell["sgacls"] == ["92919850-8c01-11e6-996c-525400b48521"]
        assert default_cell["matrixCellStatus"] == "ENABLED"
        assert default_cell["defaultRule"] == "DENY_IP"

    def test_ise_sxp_config_excluded_by_default(self, tmp_path) -> None:
        """ISE sxp_config optional-tier pack is not applied by default."""
        data = {
            "sxp_domain_filter": [
                {
                    "data": {
                        "id": "25cae136-f670-46bc-8e6f-14badb95b94b",
                        "subnet": "",
                        "domains": "sda-infra-vn",
                        "sgt": "",
                        "vn": "INFRA_VN",
                    },
                    "endpoint": "/ers/config/filterpolicy/25cae136-f670-46bc-8e6f-14badb95b94b",
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        filt = sanitized["sxp_domain_filter"][0]["data"]
        assert filt["vn"] == "INFRA_VN"
        assert filt["domains"] == "sda-infra-vn"

    def test_ise_sxp_config_redacts_when_enabled(self, tmp_path) -> None:
        """ISE sxp_config pack redacts vn and domains when enabled."""
        data = {
            "sxp_domain_filter": [
                {
                    "data": {
                        "id": "25cae136-f670-46bc-8e6f-14badb95b94b",
                        "subnet": "",
                        "domains": "sda-infra-vn",
                        "sgt": "",
                        "vn": "INFRA_VN",
                    },
                    "endpoint": "/ers/config/filterpolicy/25cae136-f670-46bc-8e6f-14badb95b94b",
                }
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["sxp_config"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        filt = sanitized["sxp_domain_filter"][0]["data"]
        assert filt["vn"] == "SXP_CONFIG-001"
        assert filt["domains"] == "SXP_CONFIG-002"
        assert filt["id"] == "25cae136-f670-46bc-8e6f-14badb95b94b"
        assert filt["subnet"] == ""
        assert filt["sgt"] == ""

    @staticmethod
    def _network_device_fixture() -> dict:
        """Fixture mirroring real ISE network_device/network_device_group collector output."""
        return {
            "network_device": [
                {
                    "data": {
                        "id": "d9c6e490-34b9-11f0-b6a6-96c23bf9c01f",
                        "name": "core-switch-01.example.com",
                        "description": "",
                        "authenticationSettings": {
                            "networkProtocol": "RADIUS",
                            "radiusSharedSecret": "RadiusSecret123",
                        },
                        "NetworkDeviceGroupList": [
                            "Location#All Locations#Building-A#Floor-3",
                            "Device Type#All Device Types#Switch#Catalyst",
                        ],
                        "trustsecsettings": {
                            "sgaNotificationAndUpdates": {
                                "downlaodEnvironmentDataEveryXSeconds": 86400,
                                "otherSGADevicesToTrustThisDevice": True,
                                "sendConfigurationToDevice": True,
                                "coaSourceHost": "ise-pan-01.corp.local",
                            },
                            "deviceConfigurationDeployment": {
                                "includeWhenDeployingSGTUpdates": True,
                                "enableModePassword": "En@bl3Secret!",
                                "execModePassword": "Ex3cSecret!",
                                "execModeUsername": "ise-deploy-svc",
                            },
                        },
                        "profileName": "Cisco",
                        "coaPort": 1700,
                    },
                    "endpoint": "/ers/config/networkdevice/d9c6e490-34b9-11f0-b6a6-96c23bf9c01f",
                }
            ],
            "network_device_group": [
                {
                    "data": {
                        "id": "394f7b70-08d2-11f0-b6a6-96c23bf9c01f",
                        "name": "Location#All Locations#Building-A",
                        "description": "Network Device Group for Building A devices",
                        "othername": "Location",
                    },
                    "endpoint": "/ers/config/networkdevicegroup/394f7b70-08d2-11f0-b6a6-96c23bf9c01f",
                },
                {
                    "data": {
                        "id": "70c79c30-8bff-11e6-996c-525400b48521",
                        "name": "Device Type#All Device Types",
                        "description": "All Device Types",
                        "othername": "Device Type",
                    },
                    "endpoint": "/ers/config/networkdevicegroup/70c79c30-8bff-11e6-996c-525400b48521",
                },
            ],
        }

    def test_ise_trustsec_credentials_redacted_by_default(self, tmp_path) -> None:
        """TrustSec device deployment credentials are redacted by default (default tier)."""
        data = self._network_device_fixture()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        raw = json.dumps(sanitized)
        # TrustSec device deployment credentials redacted
        assert "En@bl3Secret!" not in raw
        assert "Ex3cSecret!" not in raw
        assert "ise-deploy-svc" not in raw
        # Existing credentials pack still redacts RADIUS shared secret
        assert "RadiusSecret123" not in raw

        device = sanitized["network_device"][0]["data"]
        deploy = device["trustsecsettings"]["deviceConfigurationDeployment"]
        assert deploy["enableModePassword"] == "DEVICE_TRUSTSEC_CREDENTIALS-001"
        assert deploy["execModePassword"] == "DEVICE_TRUSTSEC_CREDENTIALS-002"
        assert deploy["execModeUsername"] == "DEVICE_TRUSTSEC_CREDENTIALS-003"
        # Non-sensitive fields preserved
        assert device["profileName"] == "Cisco"
        assert device["coaPort"] == 1700
        assert deploy["includeWhenDeployingSGTUpdates"] is True

    def test_ise_network_device_names_excluded_by_default(self, tmp_path) -> None:
        """Device name and CoA source host are optional-tier and untouched by default."""
        data = self._network_device_fixture()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        device = sanitized["network_device"][0]["data"]
        assert device["name"] == "core-switch-01.example.com"
        assert (
            device["trustsecsettings"]["sgaNotificationAndUpdates"]["coaSourceHost"]
            == "ise-pan-01.corp.local"
        )

    def test_ise_network_device_names_redacts_when_enabled(self, tmp_path) -> None:
        """Enabling network_device_names maps device name and coaSourceHost via hostname_map."""
        data = self._network_device_fixture()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_device_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        device = sanitized["network_device"][0]["data"]
        assert device["name"] == "DEVICE-001.redacted.local"
        coa_host = device["trustsecsettings"]["sgaNotificationAndUpdates"][
            "coaSourceHost"
        ]
        assert coa_host == "DEVICE-002.redacted.local"

    def test_ise_network_device_groups_redacts_when_enabled(self, tmp_path) -> None:
        """Enabling network_device_groups redacts group list entries, name, and description."""
        data = self._network_device_fixture()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_device_groups"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        device = sanitized["network_device"][0]["data"]
        assert device["NetworkDeviceGroupList"] == [
            "NETWORK_DEVICE_GROUPS-001#NETWORK_DEVICE_GROUPS-002"
            "#NETWORK_DEVICE_GROUPS-003#NETWORK_DEVICE_GROUPS-004",
            "NETWORK_DEVICE_GROUPS-005#NETWORK_DEVICE_GROUPS-006"
            "#NETWORK_DEVICE_GROUPS-007#NETWORK_DEVICE_GROUPS-008",
        ]

        groups = sanitized["network_device_group"]
        # Same segments as the device reference: Location#All Locations#Building-A
        assert groups[0]["data"]["name"] == (
            "NETWORK_DEVICE_GROUPS-001#NETWORK_DEVICE_GROUPS-002"
            "#NETWORK_DEVICE_GROUPS-003"
        )
        assert groups[0]["data"]["description"] == "NETWORK_DEVICE_GROUPS-009"
        # Non-sensitive identifiers preserved
        assert groups[0]["data"]["id"] == "394f7b70-08d2-11f0-b6a6-96c23bf9c01f"
        assert groups[0]["data"]["othername"] == "Location"
        assert groups[1]["data"]["id"] == "70c79c30-8bff-11e6-996c-525400b48521"
        assert groups[1]["data"]["othername"] == "Device Type"

    def test_ise_network_device_groups_keep_hierarchy(self, tmp_path) -> None:
        """hierarchy_token keeps '#' so group names and device references stay linked.

        ``HierarchyTokenStrategy.redact`` splits on '#' and tokenizes each
        segment, so a group name and a device's NetworkDeviceGroupList entry
        for the same path produce the same string, and a child's name extends
        its parent's name.
        """
        data = self._network_device_fixture()
        data["network_device_group"].append(
            {
                "data": {
                    "id": "11111111-2222-3333-4444-555555555555",
                    "name": "Location#All Locations#Building-A#Floor-3",
                    "description": "",
                    "othername": "Location",
                }
            }
        )
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_device_groups"]),
        )
        Sanitizer(config).run(input_file, tmp_path / "output")

        sanitized = json.loads((tmp_path / "output" / "ise.json").read_text())
        device_refs = sanitized["network_device"][0]["data"]["NetworkDeviceGroupList"]
        names = [g["data"]["name"] for g in sanitized["network_device_group"]]

        # Depth is preserved: 4, 2 and 3 segments in, 4, 2 and 3 out
        assert [n.count("#") for n in names] == [2, 1, 3]
        assert [r.count("#") for r in device_refs] == [3, 3]
        # Child group name matches the device's reference to it
        assert names[2] == device_refs[0]
        # Parent group name is a prefix of the child's name
        assert names[2].startswith(names[0] + "#")
        # No original segment survives
        raw = json.dumps(
            [
                device_refs,
                names,
                [g["data"]["description"] for g in sanitized["network_device_group"]],
            ]
        )
        for original in (
            "Building-A",
            "Floor-3",
            "All Locations",
            "Switch",
            "Catalyst",
        ):
            assert original not in raw

    def test_ise_authorization_profiles_excluded_by_default(self, tmp_path) -> None:
        """ISE authorization_profiles pack (optional tier) is not applied unless enabled."""
        data = {
            "authorization_profile": [
                {
                    "data": {
                        "id": "a1b2c3d4-1234-5678-abcd-111111111111",
                        "name": "VLAN1210-Employee-Access",
                        "description": "Standard employee network access with VLAN 1210",
                        "accessType": "ACCESS_ACCEPT",
                        "authzProfileType": "SWITCH",
                        "vlan": {
                            "nameID": "EMPLOYEE_VLAN_1210",
                            "tagID": 1,
                        },
                        "trackMovement": False,
                        "agentlessPosture": False,
                    },
                    "endpoint": "/ers/config/authorizationprofile/a1b2c3d4-1234-5678-abcd-111111111111",
                },
                {
                    "data": {
                        "id": "e5f6g7h8-9012-3456-efgh-222222222222",
                        "name": "VPN-IPSec-Pool-Profile",
                        "description": "Remote access VPN authorization",
                        "accessType": "ACCESS_ACCEPT",
                        "authzProfileType": "SWITCH",
                        "advancedAttributes": [
                            {
                                "leftHandSideDictionaryAttribue": {
                                    "AdvancedAttributeValueType": "AdvancedDictionaryAttribute",
                                    "dictionaryName": "Cisco",
                                    "attributeName": "cisco-av-pair",
                                },
                                "rightHandSideAttribueValue": {
                                    "AdvancedAttributeValueType": "AttributeValue",
                                    "value": "ipsec:addr-pool=CORP_VPN_POOL",
                                },
                            }
                        ],
                        "trackMovement": False,
                    },
                    "endpoint": "/ers/config/authorizationprofile/e5f6g7h8-9012-3456-efgh-222222222222",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        # Optional pack NOT applied by default - sensitive fields preserved
        profile = sanitized["authorization_profile"][0]["data"]
        assert profile["name"] == "VLAN1210-Employee-Access"
        assert (
            profile["description"] == "Standard employee network access with VLAN 1210"
        )
        assert profile["vlan"]["nameID"] == "EMPLOYEE_VLAN_1210"

        profile2 = sanitized["authorization_profile"][1]["data"]
        assert profile2["name"] == "VPN-IPSec-Pool-Profile"
        attr = profile2["advancedAttributes"][0]
        assert (
            attr["rightHandSideAttribueValue"]["value"]
            == "ipsec:addr-pool=CORP_VPN_POOL"
        )

    def test_ise_authorization_profiles_redacts_when_enabled(self, tmp_path) -> None:
        """ISE authorization_profiles pack redacts names, descriptions, vlan names, and attributes when enabled."""
        data = {
            "authorization_profile": [
                {
                    "data": {
                        "id": "a1b2c3d4-1234-5678-abcd-111111111111",
                        "name": "VLAN1210-Employee-Access",
                        "description": "Standard employee network access with VLAN 1210",
                        "accessType": "ACCESS_ACCEPT",
                        "authzProfileType": "SWITCH",
                        "vlan": {
                            "nameID": "EMPLOYEE_VLAN_1210",
                            "tagID": 1,
                        },
                        "trackMovement": False,
                        "agentlessPosture": False,
                    },
                    "endpoint": "/ers/config/authorizationprofile/a1b2c3d4-1234-5678-abcd-111111111111",
                },
                {
                    "data": {
                        "id": "e5f6g7h8-9012-3456-efgh-222222222222",
                        "name": "VPN-IPSec-Pool-Profile",
                        "description": "Remote access VPN authorization",
                        "accessType": "ACCESS_ACCEPT",
                        "authzProfileType": "SWITCH",
                        "advancedAttributes": [
                            {
                                "leftHandSideDictionaryAttribue": {
                                    "AdvancedAttributeValueType": "AdvancedDictionaryAttribute",
                                    "dictionaryName": "Cisco",
                                    "attributeName": "cisco-av-pair",
                                },
                                "rightHandSideAttribueValue": {
                                    "AdvancedAttributeValueType": "AttributeValue",
                                    "value": "ipsec:addr-pool=CORP_VPN_POOL",
                                },
                            }
                        ],
                        "trackMovement": False,
                    },
                    "endpoint": "/ers/config/authorizationprofile/e5f6g7h8-9012-3456-efgh-222222222222",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["authorization_profiles"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        profile = sanitized["authorization_profile"][0]["data"]
        profile2 = sanitized["authorization_profile"][1]["data"]
        attr = profile2["advancedAttributes"][0]

        # Sensitive fields redacted
        assert profile["name"] == "AUTHORIZATION_PROFILES-001"
        assert profile["description"] == "AUTHORIZATION_PROFILES-003"
        assert profile["vlan"]["nameID"] == "AUTHORIZATION_PROFILES-005"
        assert profile2["name"] == "AUTHORIZATION_PROFILES-002"
        assert profile2["description"] == "AUTHORIZATION_PROFILES-004"
        assert (
            attr["rightHandSideAttribueValue"]["value"] == "AUTHORIZATION_PROFILES-006"
        )

        # Non-sensitive fields preserved
        assert profile["id"] == "a1b2c3d4-1234-5678-abcd-111111111111"
        assert profile["accessType"] == "ACCESS_ACCEPT"
        assert profile["authzProfileType"] == "SWITCH"
        assert profile["vlan"]["tagID"] == 1
        assert profile["trackMovement"] is False
        assert profile["agentlessPosture"] is False

        assert profile2["id"] == "e5f6g7h8-9012-3456-efgh-222222222222"
        assert profile2["accessType"] == "ACCESS_ACCEPT"
        assert profile2["trackMovement"] is False
        assert (
            attr["leftHandSideDictionaryAttribue"]["AdvancedAttributeValueType"]
            == "AdvancedDictionaryAttribute"
        )

    def test_ise_identity_source_sequences_excluded_by_default(self, tmp_path) -> None:
        """ISE identity_source_sequences pack (optional tier) is not applied unless enabled."""
        data = {
            "identity_source_sequence": [
                {
                    "data": {
                        "id": "93246270-8c01-11e6-996c-525400b48521",
                        "name": "All_User_ID_Stores",
                        "description": "A built-in Identity Sequence to include all User Identity Stores",
                        "idSeqItem": [
                            {"idstore": "Internal Users", "order": 1},
                            {"idstore": "CORP_AD_wan.example.com", "order": 2},
                            {"idstore": "RSA SecurID", "order": 3},
                        ],
                        "certificateAuthenticationProfile": "Preloaded_Certificate_Profile",
                        "breakOnStoreFail": False,
                    },
                    "endpoint": "/ers/config/idstoresequence/93246270-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "9c6fb000-8c01-11e6-996c-525400b48521",
                        "name": "Certificate-Request-Sequence",
                        "description": "A built-in Identity Sequence for Certificate Request APIs",
                        "idSeqItem": [
                            {"idstore": "Internal Users", "order": 1},
                            {"idstore": "All_AD_Join_Points", "order": 2},
                        ],
                        "certificateAuthenticationProfile": "",
                        "breakOnStoreFail": False,
                    },
                    "endpoint": "/ers/config/idstoresequence/9c6fb000-8c01-11e6-996c-525400b48521",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        seq_0 = sanitized["identity_source_sequence"][0]["data"]
        seq_1 = sanitized["identity_source_sequence"][1]["data"]

        # Sensitive fields should NOT be redacted by default
        assert seq_0["name"] == "All_User_ID_Stores"
        assert (
            seq_0["description"]
            == "A built-in Identity Sequence to include all User Identity Stores"
        )
        assert seq_0["idSeqItem"][0]["idstore"] == "Internal Users"
        assert seq_0["idSeqItem"][1]["idstore"] == "CORP_AD_wan.example.com"
        assert seq_0["idSeqItem"][2]["idstore"] == "RSA SecurID"

        assert seq_1["name"] == "Certificate-Request-Sequence"
        assert (
            seq_1["description"]
            == "A built-in Identity Sequence for Certificate Request APIs"
        )
        assert seq_1["idSeqItem"][0]["idstore"] == "Internal Users"
        assert seq_1["idSeqItem"][1]["idstore"] == "All_AD_Join_Points"

    def test_ise_identity_source_sequences_redacts_when_enabled(self, tmp_path) -> None:
        """ISE identity_source_sequences pack redacts names, descriptions, and idstore when enabled."""
        data = {
            "identity_source_sequence": [
                {
                    "data": {
                        "id": "93246270-8c01-11e6-996c-525400b48521",
                        "name": "All_User_ID_Stores",
                        "description": "A built-in Identity Sequence to include all User Identity Stores",
                        "idSeqItem": [
                            {"idstore": "Internal Users", "order": 1},
                            {"idstore": "CORP_AD_wan.example.com", "order": 2},
                            {"idstore": "RSA SecurID", "order": 3},
                        ],
                        "certificateAuthenticationProfile": "Preloaded_Certificate_Profile",
                        "breakOnStoreFail": False,
                    },
                    "endpoint": "/ers/config/idstoresequence/93246270-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "9c6fb000-8c01-11e6-996c-525400b48521",
                        "name": "Certificate-Request-Sequence",
                        "description": "A built-in Identity Sequence for Certificate Request APIs",
                        "idSeqItem": [
                            {"idstore": "Internal Users", "order": 1},
                            {"idstore": "All_AD_Join_Points", "order": 2},
                        ],
                        "certificateAuthenticationProfile": "",
                        "breakOnStoreFail": False,
                    },
                    "endpoint": "/ers/config/idstoresequence/9c6fb000-8c01-11e6-996c-525400b48521",
                },
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["identity_source_sequences"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        seq_0 = sanitized["identity_source_sequence"][0]["data"]
        seq_1 = sanitized["identity_source_sequence"][1]["data"]

        # Sensitive fields should be redacted
        # A built-in sequence keeps its name and description, which is how the
        # downstream converter recognizes and skips it. The second sequence's
        # name is not ISE's (it uses hyphens), so it is tokenized.
        assert seq_0["name"] == "All_User_ID_Stores"
        assert (
            seq_0["description"]
            == "A built-in Identity Sequence to include all User Identity Stores"
        )
        assert seq_1["name"] == "IDENTITY_SOURCE_SEQUENCES_001"
        assert seq_1["description"] == "IDENTITY_SOURCE_SEQUENCES-002"
        # ISE's built-in identity stores are not objects in the export, so they
        # keep their names; customer-specific stores are tokenized.
        assert seq_0["idSeqItem"][0]["idstore"] == "Internal Users"
        assert seq_0["idSeqItem"][1]["idstore"] == "IDENTITY_SOURCE_SEQUENCES-003"
        assert seq_0["idSeqItem"][2]["idstore"] == "IDENTITY_SOURCE_SEQUENCES-004"
        assert seq_1["idSeqItem"][0]["idstore"] == "Internal Users"
        assert seq_1["idSeqItem"][1]["idstore"] == "All_AD_Join_Points"

        # Non-sensitive fields should be preserved
        assert seq_0["id"] == "93246270-8c01-11e6-996c-525400b48521"
        assert seq_1["id"] == "9c6fb000-8c01-11e6-996c-525400b48521"
        assert seq_0["idSeqItem"][0]["order"] == 1
        assert seq_0["idSeqItem"][1]["order"] == 2
        assert seq_0["idSeqItem"][2]["order"] == 3
        assert seq_1["idSeqItem"][0]["order"] == 1
        assert seq_1["idSeqItem"][1]["order"] == 2
        assert (
            seq_0["certificateAuthenticationProfile"] == "Preloaded_Certificate_Profile"
        )
        assert seq_1["certificateAuthenticationProfile"] == ""
        assert seq_0["breakOnStoreFail"] is False
        assert seq_1["breakOnStoreFail"] is False

    @staticmethod
    def _tacacs_data() -> dict:
        return {
            "tacacs_profile": [
                {
                    "data": {
                        "id": "73d232c0-f351-11ee-8954-a21daf388194",
                        "name": "Aruba-Root-Shell",
                        "description": "Root Level Privileges for Aruba Controllers Admins",
                        "sessionAttributes": {
                            "sessionAttributeList": [
                                {
                                    "type": "MANDATORY",
                                    "name": "service-type",
                                    "value": "root",
                                }
                            ]
                        },
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacsprofile/73d232c0-f351-11ee-8954-a21daf388194",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacsprofile/73d232c0-f351-11ee-8954-a21daf388194",
                },
                {
                    "data": {
                        "id": "9bad4c20-f36b-11ee-8954-a21daf388194",
                        "name": "AirWaves-Admin-Profile",
                        "description": "Administrator Privileges for AirWaves Admins",
                        "sessionAttributes": {
                            "sessionAttributeList": [
                                {
                                    "type": "MANDATORY",
                                    "name": "priv-lvl",
                                    "value": "15",
                                }
                            ]
                        },
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacsprofile/9bad4c20-f36b-11ee-8954-a21daf388194",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacsprofile/9bad4c20-f36b-11ee-8954-a21daf388194",
                },
            ],
            "tacacs_command_set": [
                {
                    "data": {
                        "id": "96373ea0-9f5a-11ee-94be-faa732630355",
                        "name": "DNAC-Full-Admin",
                        "description": "DNAC Admin",
                        "permitUnmatched": True,
                        "commands": {"commandList": []},
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacscommandsets/96373ea0-9f5a-11ee-94be-faa732630355",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacscommandsets/96373ea0-9f5a-11ee-94be-faa732630355",
                },
                {
                    "data": {
                        "id": "b672bd70-9f5a-11ee-94be-faa732630355",
                        "name": "DNAC-ReadOnly",
                        "description": "DNAC Observer (Read Only)",
                        "permitUnmatched": False,
                        "commands": {"commandList": []},
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/tacacscommandsets/b672bd70-9f5a-11ee-94be-faa732630355",
                            "type": "application/json",
                        },
                    },
                    "endpoint": "/ers/config/tacacscommandsets/b672bd70-9f5a-11ee-94be-faa732630355",
                },
            ],
        }

    @staticmethod
    def _active_directory_data() -> dict:
        return {
            "active_directory_join_point": [
                {
                    "data": {
                        "id": "ae1e4320-8d6b-11ee-8e9d-c6c118414b7e",
                        "name": "CORP_AD_wan.example.com",
                        "description": "",
                        "domain": "wan.example.com",
                        "enableDomainAllowedList": True,
                        "adgroups": {
                            "groups": [
                                {"name": "IT-Admins-NYC", "sid": "S-1-5-32-555"},
                                {
                                    "name": "VPN-Users-Remote",
                                    "sid": "S-1-5-21-309816-515",
                                },
                                {
                                    "name": "Finance-Dept-All",
                                    "sid": "S-1-5-21-309816-516",
                                },
                            ]
                        },
                        "advancedSettings": {
                            "enablePassChange": True,
                            "enableMachineAuth": True,
                            "firstName": "givenName",
                            "lastName": "sn",
                            "email": "mail",
                            "department": "department",
                        },
                    },
                    "endpoint": "/ers/config/activedirectory/ae1e4320-8d6b-11ee-8e9d-c6c118414b7e",
                }
            ]
        }

    def test_ise_personal_info_redacted_by_default(self, tmp_path) -> None:
        """ISE personal_info pack (default tier) redacts firstName/lastName under advancedSettings."""
        data = self._active_directory_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        settings = sanitized["active_directory_join_point"][0]["data"][
            "advancedSettings"
        ]
        assert settings["firstName"] == "PERSONAL_INFO-001"
        assert settings["lastName"] == "PERSONAL_INFO-002"
        assert settings["enablePassChange"] is True
        assert settings["enableMachineAuth"] is True
        assert settings["department"] == "department"
        # "email" maps to the AD attribute name "mail", not actual PII here
        assert settings["email"] == "mail"

    def test_ise_active_directory_groups_excluded_by_default(self, tmp_path) -> None:
        """ISE active_directory_groups pack (optional tier) is not applied unless enabled."""
        data = self._active_directory_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        join_point = sanitized["active_directory_join_point"][0]["data"]
        assert join_point["name"] == "CORP_AD_wan.example.com"
        groups = join_point["adgroups"]["groups"]
        assert {g["name"] for g in groups} == {
            "IT-Admins-NYC",
            "VPN-Users-Remote",
            "Finance-Dept-All",
        }

    def test_ise_active_directory_groups_redacts_when_enabled(self, tmp_path) -> None:
        """ISE active_directory_groups pack redacts join point name and AD group names when enabled."""
        data = self._active_directory_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["active_directory_groups"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        join_point = sanitized["active_directory_join_point"][0]["data"]
        assert join_point["name"] == "ACTIVE_DIRECTORY_GROUPS-001"
        groups = join_point["adgroups"]["groups"]
        assert groups[0]["name"] == "ACTIVE_DIRECTORY_GROUPS-002"
        assert groups[1]["name"] == "ACTIVE_DIRECTORY_GROUPS-003"
        assert groups[2]["name"] == "ACTIVE_DIRECTORY_GROUPS-004"

        assert join_point["id"] == "ae1e4320-8d6b-11ee-8e9d-c6c118414b7e"
        assert join_point["domain"] == "wan.example.com"
        assert join_point["enableDomainAllowedList"] is True
        assert join_point["description"] == ""
        assert {g["sid"] for g in groups} == {
            "S-1-5-32-555",
            "S-1-5-21-309816-515",
            "S-1-5-21-309816-516",
        }

    @staticmethod
    def _user_identity_data() -> dict:
        return {
            "internal_user": [
                {
                    "data": {
                        "id": "f49babbd-5a20-4fdb-9c58-9ab1477162ca",
                        "name": "jsmith",
                        "description": "Network Operations Engineer",
                        "enabled": True,
                        "email": "john.smith@example.com",
                        "firstName": "John",
                        "lastName": "Smith",
                        "changePassword": False,
                        "identityGroups": "bd6d88b0-679e-11ee-8e9d-c6c118414b7e",
                        "expiryDateEnabled": False,
                        "passwordIDStore": "Internal Users",
                    },
                    "endpoint": "/ers/config/internaluser/f49babbd-5a20-4fdb-9c58-9ab1477162ca",
                },
                {
                    "data": {
                        "id": "32147735-ec63-4829-acbf-00854d66baeb",
                        "name": "mjones",
                        "description": "",
                        "enabled": True,
                        "email": "mary.jones@example.com",
                        "firstName": "Mary",
                        "lastName": "Jones",
                        "changePassword": False,
                        "identityGroups": "46f8f460-1eb1-11ef-91f1-4a5b331df49b",
                        "expiryDateEnabled": False,
                        "passwordIDStore": "Internal Users",
                    },
                    "endpoint": "/ers/config/internaluser/32147735-ec63-4829-acbf-00854d66baeb",
                },
            ],
            "user_identity_group": [
                {
                    "data": {
                        "id": "a176c430-8c01-11e6-996c-525400b48521",
                        "name": "ALL_ACCOUNTS",
                        "description": "Default ALL_ACCOUNTS (default) User Group",
                        "parent": "NAC Group:NAC:IdentityGroups:User Identity Groups",
                    },
                    "endpoint": "/ers/config/identitygroup/a176c430-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "043f1380-f8d1-11ee-8954-a21daf388194",
                        "name": "Aruba_Helpdesk",
                        "description": "Aruba helpdesk operators group",
                        "parent": "NAC Group:NAC:IdentityGroups:User Identity Groups",
                    },
                    "endpoint": "/ers/config/identitygroup/043f1380-f8d1-11ee-8954-a21daf388194",
                },
            ],
        }

    def test_ise_user_personal_info_redacted_by_default(self, tmp_path) -> None:
        """ISE user_personal_info pack (default tier) redacts internal user PII."""
        data = self._user_identity_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        user_0 = sanitized["internal_user"][0]["data"]
        user_1 = sanitized["internal_user"][1]["data"]

        # Personal info redacted by default
        assert user_0["name"] == "USER_PERSONAL_INFO-001"
        assert user_1["name"] == "USER_PERSONAL_INFO-002"
        assert user_0["firstName"] == "USER_PERSONAL_INFO-003"
        assert user_1["firstName"] == "USER_PERSONAL_INFO-004"
        assert user_0["lastName"] == "USER_PERSONAL_INFO-005"
        assert user_1["lastName"] == "USER_PERSONAL_INFO-006"
        assert user_0["email"] == "USER_PERSONAL_INFO-007"
        assert user_1["email"] == "USER_PERSONAL_INFO-008"

        # Non-personal-info fields preserved
        assert user_0["id"] == "f49babbd-5a20-4fdb-9c58-9ab1477162ca"
        assert user_1["id"] == "32147735-ec63-4829-acbf-00854d66baeb"
        assert user_0["enabled"] is True
        assert user_0["identityGroups"] == "bd6d88b0-679e-11ee-8e9d-c6c118414b7e"
        assert user_1["identityGroups"] == "46f8f460-1eb1-11ef-91f1-4a5b331df49b"
        assert user_0["expiryDateEnabled"] is False
        assert user_0["passwordIDStore"] == "Internal Users"
        assert user_1["passwordIDStore"] == "Internal Users"

    def test_ise_user_identity_groups_excluded_by_default(self, tmp_path) -> None:
        """ISE user_identity_groups pack (optional tier) is not applied unless enabled."""
        data = self._user_identity_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        group_0 = sanitized["user_identity_group"][0]["data"]
        group_1 = sanitized["user_identity_group"][1]["data"]
        assert group_0["name"] == "ALL_ACCOUNTS"
        assert group_0["description"] == "Default ALL_ACCOUNTS (default) User Group"
        assert group_1["name"] == "Aruba_Helpdesk"
        assert group_1["description"] == "Aruba helpdesk operators group"

        user_0 = sanitized["internal_user"][0]["data"]
        assert user_0["description"] == "Network Operations Engineer"

    def test_ise_user_identity_groups_redacts_when_enabled(self, tmp_path) -> None:
        """ISE user_identity_groups pack redacts group names/descriptions and internal user description when enabled."""
        data = self._user_identity_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["user_identity_groups"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        group_0 = sanitized["user_identity_group"][0]["data"]
        group_1 = sanitized["user_identity_group"][1]["data"]

        # Sensitive fields redacted
        assert group_0["name"] == "USER_IDENTITY_GROUPS-002"
        assert group_1["name"] == "USER_IDENTITY_GROUPS-003"
        assert group_0["description"] == "USER_IDENTITY_GROUPS-004"
        assert group_1["description"] == "USER_IDENTITY_GROUPS-005"
        assert (
            sanitized["internal_user"][0]["data"]["description"]
            == "USER_IDENTITY_GROUPS-001"
        )

        # Non-sensitive fields preserved
        assert group_0["id"] == "a176c430-8c01-11e6-996c-525400b48521"
        assert group_1["id"] == "043f1380-f8d1-11ee-8954-a21daf388194"
        assert group_0["parent"] == "NAC Group:NAC:IdentityGroups:User Identity Groups"
        assert group_1["parent"] == "NAC Group:NAC:IdentityGroups:User Identity Groups"

    @staticmethod
    def _endpoint_identity_data() -> dict:
        return {
            "endpoint": [
                {
                    "data": {
                        "id": "aabb-ccdd-eeff-0011",
                        "name": "AA:BB:CC:DD:EE:FF",
                        "description": "",
                        "mac": "AA:BB:CC:DD:EE:FF",
                        "staticProfileAssignment": False,
                        "identityStore": "Internal Users",
                        "customAttributes": {
                            "customAttributes": {
                                "UserEmail": "jsmith@example.com",
                                "MDAVCompliant": "Yes",
                            }
                        },
                    },
                    "endpoint": "/ers/config/endpoint/aabb-ccdd-eeff-0011",
                },
                {
                    "data": {
                        "id": "1122-3344-5566-7788",
                        "name": "11:22:33:44:55:66",
                        "description": "",
                        "mac": "11:22:33:44:55:66",
                        "staticProfileAssignment": True,
                        "identityStore": "",
                    },
                    "endpoint": "/ers/config/endpoint/1122-3344-5566-7788",
                },
            ],
            "endpoint_identity_group": [
                {
                    "data": {
                        "id": "a176c430-8c01-11e6-996c-525400b48521",
                        "name": "Profiled",
                        "description": "Endpoint Identity Group for profiled endpoints",
                        "systemDefined": True,
                        "parent": "NAC Group:NAC:IdentityGroups:Endpoint Identity Groups",
                    },
                    "endpoint": "/ers/config/endpointgroup/a176c430-8c01-11e6-996c-525400b48521",
                },
                {
                    "data": {
                        "id": "b287d541-9d02-22f7-aa7d-636622c49622",
                        "name": "BYOD-Registered",
                        "description": "Endpoints registered through BYOD portal",
                        "systemDefined": False,
                        "parent": "NAC Group:NAC:IdentityGroups:Endpoint Identity Groups",
                    },
                    "endpoint": "/ers/config/endpointgroup/b287d541-9d02-22f7-aa7d-636622c49622",
                },
            ],
        }

    def test_ise_endpoint_custom_pii_redacted_by_default(self, tmp_path) -> None:
        """ISE endpoint_custom_pii pack (default tier) redacts UserEmail custom attribute."""
        data = self._endpoint_identity_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        custom_attrs = sanitized["endpoint"][0]["data"]["customAttributes"][
            "customAttributes"
        ]
        assert custom_attrs["UserEmail"] == "ENDPOINT_CUSTOM_PII-001"
        # Non-PII custom attributes preserved
        assert custom_attrs["MDAVCompliant"] == "Yes"

    def test_ise_endpoint_identities_excluded_by_default(self, tmp_path) -> None:
        """ISE endpoint_identities pack (optional tier) is not applied unless enabled."""
        data = self._endpoint_identity_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        endpoints = sanitized["endpoint"]
        assert endpoints[0]["data"]["name"] == "AA:BB:CC:DD:EE:FF"
        assert endpoints[1]["data"]["name"] == "11:22:33:44:55:66"

        groups = sanitized["endpoint_identity_group"]
        assert groups[0]["data"]["name"] == "Profiled"
        assert (
            groups[0]["data"]["description"]
            == "Endpoint Identity Group for profiled endpoints"
        )
        assert groups[1]["data"]["name"] == "BYOD-Registered"
        assert (
            groups[1]["data"]["description"]
            == "Endpoints registered through BYOD portal"
        )

    def test_ise_endpoint_identities_redacts_when_enabled(self, tmp_path) -> None:
        """ISE endpoint_identities pack redacts endpoint/group names when enabled."""
        data = self._endpoint_identity_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["endpoint_identities"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        endpoint_0 = sanitized["endpoint"][0]["data"]
        endpoint_1 = sanitized["endpoint"][1]["data"]
        group_0 = sanitized["endpoint_identity_group"][0]["data"]
        group_1 = sanitized["endpoint_identity_group"][1]["data"]

        # Sensitive fields redacted to deterministic preserve_format tokens
        # (name is targeted by the pack; mac is not)
        assert endpoint_0["name"] == "00:00:00:00:00:01"
        assert endpoint_1["name"] == "00:00:00:00:00:02"
        # Group names are tokens, not format-preserved: ISE accepts only letters,
        # digits, "-" and "_" in them, and a preserved space or dot would fail.
        # ("Profiled" is one of ISE's own groups and keeps its name.)
        assert group_0["name"] == "Profiled"
        assert group_1["name"] == "ENDPOINT_IDENTITIES-001"
        assert (
            group_0["description"] == "00000000 0003xxxx Xxxxx xxx xxxxxxxx xxxxxxxxx"
        )
        assert group_1["description"] == "000000000 004xxxxxxx xxxxxxx XXXX xxxxxx"

        # preserve_format strategy: MAC-formatted names keep their delimiter pattern
        assert re.fullmatch(
            r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:"
            r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}",
            endpoint_0["name"],
        )
        assert re.fullmatch(
            r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:"
            r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}",
            endpoint_1["name"],
        )

        # Non-sensitive fields preserved
        assert endpoint_0["id"] == "aabb-ccdd-eeff-0011"
        assert endpoint_0["mac"] == "AA:BB:CC:DD:EE:FF"
        assert endpoint_0["staticProfileAssignment"] is False
        assert endpoint_0["identityStore"] == "Internal Users"
        assert endpoint_1["id"] == "1122-3344-5566-7788"
        assert endpoint_1["mac"] == "11:22:33:44:55:66"
        assert endpoint_1["staticProfileAssignment"] is True
        assert endpoint_1["identityStore"] == ""

        assert group_0["id"] == "a176c430-8c01-11e6-996c-525400b48521"
        assert group_0["systemDefined"] is True
        assert (
            group_0["parent"] == "NAC Group:NAC:IdentityGroups:Endpoint Identity Groups"
        )
        assert group_1["id"] == "b287d541-9d02-22f7-aa7d-636622c49622"
        assert group_1["systemDefined"] is False
        assert (
            group_1["parent"] == "NAC Group:NAC:IdentityGroups:Endpoint Identity Groups"
        )

    @staticmethod
    def _device_admin_data() -> dict:
        return {
            "device_admin_policy_set": [
                {
                    "data": {
                        "default": False,
                        "id": "8d4c8d67-53c2-477a-bd8d-4803f3604529",
                        "name": "WLC-Admin-Access",
                        "hitCounts": 163,
                        "rank": 0,
                        "state": "enabled",
                        "condition": {
                            "conditionType": "ConditionAttributes",
                            "isNegate": False,
                            "dictionaryName": "DEVICE",
                            "attributeName": "Device Type",
                            "operator": "equals",
                            "attributeValue": "WLC-Controllers",
                        },
                        "serviceName": "Default Device Admin",
                    },
                    "endpoint": "/api/v1/policy/device-admin/policy-set/8d4c8d67",
                    "children": {
                        "device_admin_authentication_rule": [
                            {
                                "data": {
                                    "rule": {
                                        "default": False,
                                        "id": "e981e926-40e9-43ff-94d2-30fb1e0a7233",
                                        "name": "AD-Auth-Rule",
                                        "hitCounts": 91,
                                        "rank": 0,
                                        "state": "enabled",
                                        "condition": {
                                            "conditionType": "ConditionAttributes",
                                            "isNegate": False,
                                            "dictionaryName": "DEVICE",
                                            "attributeName": "Location",
                                            "operator": "equals",
                                            "attributeValue": "Building-A",
                                        },
                                    },
                                    "identitySourceName": "All_User_ID_Stores",
                                    "ifAuthFail": "REJECT",
                                    "ifUserNotFound": "REJECT",
                                    "ifProcessFail": "DROP",
                                },
                                "endpoint": "/authentication/e981e926",
                            }
                        ],
                        "device_admin_authorization_rule": [
                            {
                                "data": {
                                    "rule": {
                                        "default": False,
                                        "id": "f123g456-78hi-90jk-lmno-pqrstuvwxyz",
                                        "name": "Admin-Priv15-Rule",
                                        "hitCounts": 50,
                                        "rank": 0,
                                        "state": "enabled",
                                        "condition": {
                                            "conditionType": "ConditionAttributes",
                                            "isNegate": False,
                                            "dictionaryName": "IdentityGroup",
                                            "attributeName": "Name",
                                            "operator": "equals",
                                            "attributeValue": "Network-Admins",
                                        },
                                    },
                                    "profile": "Priv15-Shell-Profile",
                                    "commands": ["PermitAll-Commands"],
                                },
                                "endpoint": "/authorization/f123g456",
                            }
                        ],
                    },
                }
            ],
            "device_admin_condition": [
                {
                    "data": {
                        "id": "cond-001",
                        "name": "Is-Wireless-Controller",
                        "conditionType": "LibraryConditionAttributes",
                        "dictionaryName": "DEVICE",
                        "attributeName": "Device Type",
                        "operator": "equals",
                        "attributeValue": "Wireless-LAN-Controller",
                    },
                    "endpoint": "/api/v1/policy/device-admin/condition/cond-001",
                }
            ],
        }

    def test_ise_device_admin_policy_names_excluded_by_default(self, tmp_path) -> None:
        """ISE device_admin_policy_names pack (optional tier) is not applied unless enabled."""
        data = self._device_admin_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        policy_set = sanitized["device_admin_policy_set"][0]["data"]
        assert policy_set["name"] == "WLC-Admin-Access"

        condition = sanitized["device_admin_condition"][0]["data"]
        assert condition["name"] == "Is-Wireless-Controller"

        children = sanitized["device_admin_policy_set"][0]["children"]
        authn_rule = children["device_admin_authentication_rule"][0]["data"]["rule"]
        authz_rule = children["device_admin_authorization_rule"][0]["data"]["rule"]
        assert authn_rule["name"] == "AD-Auth-Rule"
        assert authz_rule["name"] == "Admin-Priv15-Rule"

    def test_ise_device_admin_policy_names_redacts_when_enabled(self, tmp_path) -> None:
        """ISE device_admin_policy_names pack redacts policy set/rule/condition names when enabled."""
        data = self._device_admin_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["device_admin_policy_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        policy_set = sanitized["device_admin_policy_set"][0]["data"]
        children = sanitized["device_admin_policy_set"][0]["children"]
        authn_rule = children["device_admin_authentication_rule"][0]["data"]["rule"]
        authz_rule = children["device_admin_authorization_rule"][0]["data"]["rule"]
        condition_entry = sanitized["device_admin_condition"][0]["data"]

        # Sensitive names redacted to deterministic tokens
        assert policy_set["name"] == "DEVICE_ADMIN_POLICY_NAMES-001"
        assert condition_entry["name"] == "DEVICE_ADMIN_POLICY_NAMES-002"
        assert authn_rule["name"] == "DEVICE_ADMIN_POLICY_NAMES-003"
        assert authz_rule["name"] == "DEVICE_ADMIN_POLICY_NAMES-004"

        # Non-sensitive fields preserved
        assert policy_set["id"] == "8d4c8d67-53c2-477a-bd8d-4803f3604529"
        assert policy_set["hitCounts"] == 163
        assert policy_set["rank"] == 0
        assert policy_set["state"] == "enabled"
        assert policy_set["serviceName"] == "Default Device Admin"
        assert policy_set["condition"]["operator"] == "equals"
        assert authn_rule["id"] == "e981e926-40e9-43ff-94d2-30fb1e0a7233"
        assert authn_rule["hitCounts"] == 91
        assert authn_rule["state"] == "enabled"
        assert authz_rule["id"] == "f123g456-78hi-90jk-lmno-pqrstuvwxyz"
        assert authz_rule["hitCounts"] == 50
        assert authz_rule["state"] == "enabled"

    def test_ise_device_admin_condition_values_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """ISE device_admin_condition_values pack redacts condition attributes when enabled."""
        data = self._device_admin_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["device_admin_condition_values"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        policy_set = sanitized["device_admin_policy_set"][0]["data"]
        children = sanitized["device_admin_policy_set"][0]["children"]
        authn_rule = children["device_admin_authentication_rule"][0]["data"]["rule"]
        authz_rule = children["device_admin_authorization_rule"][0]["data"]["rule"]

        # Values that occur only within a "condition" wrapper are redacted to
        # deterministic tokens. (Device Type / DEVICE also appear unwrapped in
        # device_admin_condition, which this pack intentionally does not
        # target, so they are checked per-field below.)
        assert (
            policy_set["condition"]["attributeValue"]
            == "DEVICE_ADMIN_CONDITION_VALUES-001"
        )
        assert (
            policy_set["condition"]["attributeName"]
            == "DEVICE_ADMIN_CONDITION_VALUES-004"
        )
        assert (
            policy_set["condition"]["dictionaryName"]
            == "DEVICE_ADMIN_CONDITION_VALUES-007"
        )
        assert (
            authn_rule["condition"]["attributeValue"]
            == "DEVICE_ADMIN_CONDITION_VALUES-002"
        )
        assert (
            authn_rule["condition"]["attributeName"]
            == "DEVICE_ADMIN_CONDITION_VALUES-005"
        )
        assert (
            authn_rule["condition"]["dictionaryName"]
            == "DEVICE_ADMIN_CONDITION_VALUES-007"
        )
        assert (
            authz_rule["condition"]["attributeValue"]
            == "DEVICE_ADMIN_CONDITION_VALUES-003"
        )
        assert (
            authz_rule["condition"]["dictionaryName"]
            == "DEVICE_ADMIN_CONDITION_VALUES-008"
        )

        # Non-sensitive fields preserved
        assert policy_set["condition"]["conditionType"] == "ConditionAttributes"
        assert policy_set["condition"]["isNegate"] is False
        assert policy_set["condition"]["operator"] == "equals"
        assert authn_rule["condition"]["conditionType"] == "ConditionAttributes"
        assert authn_rule["condition"]["isNegate"] is False
        assert authn_rule["condition"]["operator"] == "equals"

        # device_admin_condition entries are not wrapped in a "condition" key,
        # so this pack does not touch them.
        condition_entry = sanitized["device_admin_condition"][0]["data"]
        assert condition_entry["attributeValue"] == "Wireless-LAN-Controller"
        assert condition_entry["attributeName"] == "Device Type"
        assert condition_entry["dictionaryName"] == "DEVICE"

    def test_ise_device_admin_condition_values_redacts_deeply_nested_children(
        self, tmp_path
    ) -> None:
        """ISE device_admin_condition_values pack redacts attributeValue at all nesting depths."""
        data = {
            "device_admin_policy_set": [
                {
                    "data": {
                        "default": False,
                        "id": "deep-nest-policy-001",
                        "name": "Deep-Nested-Policy",
                        "hitCounts": 10,
                        "rank": 0,
                        "state": "enabled",
                        "condition": {
                            "conditionType": "ConditionAttributes",
                            "isNegate": False,
                            "dictionaryName": "DEVICE",
                            "attributeName": "Device Type",
                            "operator": "equals",
                            "attributeValue": "root-level-value",
                        },
                        "serviceName": "Default Device Admin",
                    },
                    "endpoint": "/api/v1/policy/device-admin/policy-set/deep-nest",
                    "children": {
                        "device_admin_authorization_rule": [
                            {
                                "data": {
                                    "rule": {
                                        "default": False,
                                        "id": "deep-authz-001",
                                        "name": "Nested-AND-OR-Rule",
                                        "hitCounts": 5,
                                        "rank": 0,
                                        "state": "enabled",
                                        "condition": {
                                            "conditionType": "ConditionAndBlock",
                                            "isNegate": False,
                                            "children": [
                                                {
                                                    "conditionType": "ConditionOrBlock",
                                                    "isNegate": False,
                                                    "children": [
                                                        {
                                                            "conditionType": "ConditionAttributes",
                                                            "isNegate": False,
                                                            "dictionaryName": "ActiveDirectory",
                                                            "attributeName": "ExternalGroups",
                                                            "operator": "equals",
                                                            "name": "AD-Group-Check",
                                                            "attributeValue": "corp.example.com/Groups/IT/Network-Admins",
                                                        },
                                                        {
                                                            "conditionType": "ConditionAttributes",
                                                            "isNegate": False,
                                                            "dictionaryName": "ActiveDirectory",
                                                            "attributeName": "ExternalGroups",
                                                            "operator": "equals",
                                                            "name": "AD-Backup-Check",
                                                            "attributeValue": "corp.example.com/Groups/IT/Backup-Admins",
                                                        },
                                                    ],
                                                },
                                                {
                                                    "conditionType": "ConditionAndBlock",
                                                    "isNegate": False,
                                                    "children": [
                                                        {
                                                            "conditionType": "ConditionOrBlock",
                                                            "isNegate": False,
                                                            "children": [
                                                                {
                                                                    "conditionType": "ConditionAttributes",
                                                                    "isNegate": False,
                                                                    "dictionaryName": "ActiveDirectory",
                                                                    "attributeName": "ExternalGroups",
                                                                    "operator": "equals",
                                                                    "name": "AD-Deep-Check",
                                                                    "attributeValue": "corp.example.com/Groups/Security/SOC-Analysts",
                                                                },
                                                            ],
                                                        },
                                                    ],
                                                },
                                            ],
                                        },
                                    },
                                    "profile": "Priv15-Shell-Profile",
                                    "commands": ["PermitAll-Commands"],
                                },
                                "endpoint": "/authorization/deep-authz-001",
                            }
                        ],
                    },
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["device_admin_condition_values"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        policy_set = sanitized["device_admin_policy_set"][0]["data"]
        assert (
            policy_set["condition"]["attributeValue"]
            == "DEVICE_ADMIN_CONDITION_VALUES-001"
        )

        authz_rule = sanitized["device_admin_policy_set"][0]["children"][
            "device_admin_authorization_rule"
        ][0]["data"]["rule"]
        top_children = authz_rule["condition"]["children"]

        # Level 2: children[0].children (ConditionOrBlock -> leaf conditions)
        level2_or = top_children[0]["children"]
        assert (
            level2_or[0]["attributeValue"]
            != "corp.example.com/Groups/IT/Network-Admins"
        )
        assert (
            level2_or[1]["attributeValue"] != "corp.example.com/Groups/IT/Backup-Admins"
        )
        assert level2_or[0]["attributeName"] != "ExternalGroups"
        assert level2_or[0]["dictionaryName"] != "ActiveDirectory"
        assert level2_or[0]["name"] != "AD-Group-Check"

        # Level 3: children[1].children[0].children (AND -> OR -> leaf)
        level3_or = top_children[1]["children"][0]["children"]
        assert (
            level3_or[0]["attributeValue"]
            != "corp.example.com/Groups/Security/SOC-Analysts"
        )
        assert level3_or[0]["attributeName"] != "ExternalGroups"
        assert level3_or[0]["dictionaryName"] != "ActiveDirectory"
        assert level3_or[0]["name"] != "AD-Deep-Check"

        # Structural fields preserved at all levels
        assert authz_rule["condition"]["conditionType"] == "ConditionAndBlock"
        assert top_children[0]["conditionType"] == "ConditionOrBlock"
        assert level2_or[0]["operator"] == "equals"
        assert level3_or[0]["operator"] == "equals"

    def test_ise_device_admin_authz_refs_redacts_when_enabled(self, tmp_path) -> None:
        """ISE device_admin_authz_refs pack redacts authorization profile/commands when enabled."""
        data = self._device_admin_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["device_admin_authz_refs"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        children = sanitized["device_admin_policy_set"][0]["children"]
        authz_data = children["device_admin_authorization_rule"][0]["data"]
        authz_rule = authz_data["rule"]

        # Sensitive authorization references redacted to deterministic tokens
        assert authz_data["profile"] == "DEVICE_ADMIN_AUTHZ_REFS_001"
        assert authz_data["commands"][0] == "DEVICE_ADMIN_AUTHZ_REFS-002"

        # Non-sensitive fields preserved
        assert authz_rule["id"] == "f123g456-78hi-90jk-lmno-pqrstuvwxyz"
        assert authz_rule["hitCounts"] == 50
        assert authz_rule["state"] == "enabled"
        assert authz_rule["name"] == "Admin-Priv15-Rule"

    @staticmethod
    def _network_access_data() -> dict:
        return {
            "network_access_policy_set": [
                {
                    "data": {
                        "default": False,
                        "id": "fe420cc0-d304-4d5f-8b90-b8b68b787821",
                        "name": "Wired-802.1X-Policy",
                        "hitCounts": 20185603,
                        "rank": 0,
                        "state": "enabled",
                        "condition": {
                            "conditionType": "ConditionReference",
                            "isNegate": False,
                            "name": "Wired_802.1X",
                            "id": "9ba56b5f-a361-4b6d-bebc-36f55b0c9942",
                        },
                        "serviceName": "Default Network Access",
                    },
                    "endpoint": "/api/v1/policy/network-access/policy-set/fe420cc0",
                    "children": {
                        "network_access_authentication_rule": [
                            {
                                "data": {
                                    "rule": {
                                        "default": False,
                                        "id": "0b4ca6b2-850f-4547-afa2-acb84e0ccfc4",
                                        "name": "Cert-Based-Auth",
                                        "hitCounts": 1327805,
                                        "rank": 0,
                                        "state": "enabled",
                                        "condition": {
                                            "conditionType": "ConditionOrBlock",
                                            "isNegate": False,
                                            "children": [
                                                {
                                                    "conditionType": "ConditionAttributes",
                                                    "isNegate": False,
                                                    "dictionaryName": "CERTIFICATE",
                                                    "attributeName": "Subject Alternative Name",
                                                    "operator": "contains",
                                                    "attributeValue": "ID:Intune:GUID",
                                                },
                                                {
                                                    "conditionType": "ConditionAttributes",
                                                    "isNegate": False,
                                                    "dictionaryName": "CERTIFICATE",
                                                    "attributeName": "Issuer Common Name",
                                                    "operator": "equals",
                                                    "attributeValue": "Corp-Internal-CA",
                                                },
                                            ],
                                        },
                                    },
                                    "identitySourceName": "Corp-AD-Store",
                                    "ifAuthFail": "CONTINUE",
                                    "ifUserNotFound": "CONTINUE",
                                    "ifProcessFail": "CONTINUE",
                                },
                                "endpoint": "/authentication/0b4ca6b2",
                            }
                        ],
                        "network_access_authorization_rule": [
                            {
                                "data": {
                                    "rule": {
                                        "default": False,
                                        "id": "auth-rule-001",
                                        "name": "Employee-Full-Access",
                                        "hitCounts": 500000,
                                        "rank": 0,
                                        "state": "enabled",
                                        "condition": {
                                            "conditionType": "ConditionAttributes",
                                            "isNegate": False,
                                            "dictionaryName": "IdentityGroup",
                                            "attributeName": "Name",
                                            "operator": "equals",
                                            "attributeValue": "Employee",
                                        },
                                    },
                                    "profile": ["PermitAccess", "VLAN1210-Profile"],
                                    "securityGroup": "Employees_SGT",
                                },
                                "endpoint": "/authorization/auth-rule-001",
                            }
                        ],
                    },
                }
            ],
            "network_access_condition": [
                {
                    "data": {
                        "id": "cond-nac-001",
                        "name": "Wired_802.1X",
                        "conditionType": "LibraryConditionAttributes",
                        "dictionaryName": "Radius",
                        "attributeName": "Service-Type",
                        "operator": "equals",
                        "attributeValue": "Framed",
                    },
                    "endpoint": "/api/v1/policy/network-access/condition/cond-nac-001",
                }
            ],
            "network_access_dictionary": [
                {
                    "data": {
                        "id": "dict-001",
                        "name": "CERTIFICATE",
                        "description": "Certificate-based authentication attributes",
                        "version": "1.0",
                        "dictionaryAttrType": "ENTITY_ATTR",
                        "link": {
                            "rel": "self",
                            "href": "https://10.0.0.140/ers/config/allowedprotocols/dict-001",
                        },
                    },
                    "endpoint": "/api/v1/policy/network-access/dictionaries",
                }
            ],
        }

    def test_ise_network_access_policy_names_excluded_by_default(
        self, tmp_path
    ) -> None:
        """ISE network_access_policy_names pack (optional tier) is not applied by default."""
        data = self._network_access_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["ise"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        policy_set = sanitized["network_access_policy_set"][0]["data"]
        assert policy_set["name"] == "Wired-802.1X-Policy"
        condition = sanitized["network_access_condition"][0]["data"]
        assert condition["name"] == "Wired_802.1X"
        dictionary = sanitized["network_access_dictionary"][0]["data"]
        assert dictionary["name"] == "CERTIFICATE"
        assert dictionary["description"] == (
            "Certificate-based authentication attributes"
        )

    def test_ise_network_access_policy_names_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """ISE network_access_policy_names pack redacts names when enabled."""
        data = self._network_access_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_access_policy_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        policy_set = sanitized["network_access_policy_set"][0]["data"]
        assert policy_set["name"] == "NETWORK_ACCESS_POLICY_NAMES-001"

        condition = sanitized["network_access_condition"][0]["data"]
        # Wired_802.1X is one of ISE's library conditions and keeps its name.
        assert condition["name"] == "Wired_802.1X"

        dictionary = sanitized["network_access_dictionary"][0]["data"]
        assert dictionary["name"] == "NETWORK_ACCESS_POLICY_NAMES-002"
        assert dictionary["description"] == "NETWORK_ACCESS_POLICY_NAMES-003"

        # Fields outside the network_access_policy_names pack are untouched,
        # e.g. the nested policy-set condition's own "name" field (that
        # belongs to the network_access_condition_values pack instead).
        assert policy_set["condition"]["name"] == "Wired_802.1X"

        assert policy_set["id"] == "fe420cc0-d304-4d5f-8b90-b8b68b787821"
        assert policy_set["hitCounts"] == 20185603
        assert policy_set["state"] == "enabled"

        assert dictionary["id"] == "dict-001"
        assert dictionary["version"] == "1.0"
        assert dictionary["dictionaryAttrType"] == "ENTITY_ATTR"

    def test_ise_network_access_condition_values_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """ISE network_access_condition_values pack redacts condition attribute data."""
        data = self._network_access_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_access_condition_values"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())
        policy_set = sanitized["network_access_policy_set"][0]
        children = policy_set["children"]

        authz_rule = children["network_access_authorization_rule"][0]["data"]
        authz_condition = authz_rule["rule"]["condition"]
        assert (
            authz_condition["attributeValue"] == "NETWORK_ACCESS_CONDITION_VALUES-001"
        )
        assert authz_condition["attributeName"] == "NETWORK_ACCESS_CONDITION_VALUES-002"
        assert (
            authz_condition["dictionaryName"] == "NETWORK_ACCESS_CONDITION_VALUES-003"
        )
        assert authz_condition["conditionType"] == "ConditionAttributes"
        assert authz_condition["isNegate"] is False
        assert authz_condition["operator"] == "equals"

        authn_rule = children["network_access_authentication_rule"][0]["data"]
        cond_children = authn_rule["rule"]["condition"]["children"]
        assert (
            cond_children[0]["attributeValue"] == "NETWORK_ACCESS_CONDITION_VALUES-004"
        )
        assert (
            cond_children[0]["attributeName"] == "NETWORK_ACCESS_CONDITION_VALUES-006"
        )
        assert (
            cond_children[0]["dictionaryName"] == "NETWORK_ACCESS_CONDITION_VALUES-008"
        )
        assert cond_children[0]["conditionType"] == "ConditionAttributes"
        assert cond_children[0]["operator"] == "contains"
        assert (
            cond_children[1]["attributeValue"] == "NETWORK_ACCESS_CONDITION_VALUES-005"
        )
        assert cond_children[1]["operator"] == "equals"

    def test_ise_network_access_condition_values_redacts_deeply_nested_children(
        self, tmp_path
    ) -> None:
        """ISE network_access_condition_values pack redacts attributeValue at all nesting depths."""
        data = {
            "network_access_authorization_rule": [
                {
                    "data": {
                        "rule": {
                            "default": False,
                            "id": "deep-authz-na-001",
                            "name": "Deep-Nested-Authz",
                            "hitCounts": 100,
                            "rank": 0,
                            "state": "enabled",
                            "condition": {
                                "conditionType": "ConditionAndBlock",
                                "isNegate": False,
                                "children": [
                                    {
                                        "conditionType": "ConditionOrBlock",
                                        "isNegate": False,
                                        "children": [
                                            {
                                                "conditionType": "ConditionAttributes",
                                                "isNegate": False,
                                                "dictionaryName": "ActiveDirectory",
                                                "attributeName": "ExternalGroups",
                                                "operator": "equals",
                                                "name": "AD-Group-Check",
                                                "attributeValue": "corp.example.com/Users and Groups/Employees/IT/Network-Admins",
                                            },
                                        ],
                                    },
                                    {
                                        "conditionType": "ConditionAndBlock",
                                        "isNegate": False,
                                        "children": [
                                            {
                                                "conditionType": "ConditionOrBlock",
                                                "isNegate": False,
                                                "children": [
                                                    {
                                                        "conditionType": "ConditionAttributes",
                                                        "isNegate": False,
                                                        "dictionaryName": "ActiveDirectory",
                                                        "attributeName": "ExternalGroups",
                                                        "operator": "equals",
                                                        "name": "AD-Deep-Check",
                                                        "attributeValue": "corp.example.com/Users and Groups/Employees/Security/SOC-Analysts",
                                                    },
                                                ],
                                            },
                                        ],
                                    },
                                ],
                            },
                        },
                        "profile": ["PermitAccess"],
                        "securityGroup": "Employees_SGT",
                    },
                    "endpoint": "/authorization/deep-authz-na-001",
                }
            ],
            "network_access_authorization_rule_update_ranks": [
                {
                    "data": {
                        "rule": {
                            "default": False,
                            "id": "deep-update-001",
                            "name": "Deep-Nested-Update",
                            "hitCounts": 50,
                            "rank": 1,
                            "state": "enabled",
                            "condition": {
                                "conditionType": "ConditionOrBlock",
                                "isNegate": False,
                                "children": [
                                    {
                                        "conditionType": "ConditionAttributes",
                                        "isNegate": False,
                                        "dictionaryName": "ActiveDirectory",
                                        "attributeName": "ExternalGroups",
                                        "operator": "equals",
                                        "name": "AD-Update-Check",
                                        "attributeValue": "corp.example.com/Groups/IT/Server-Admins",
                                    },
                                ],
                            },
                        },
                    },
                    "endpoint": "/authorization/deep-update-001",
                }
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_access_condition_values"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        authz_rule = sanitized["network_access_authorization_rule"][0]["data"]["rule"]
        top_children = authz_rule["condition"]["children"]

        # Level 2: children[0].children (OR -> leaf)
        level2_or = top_children[0]["children"]
        assert level2_or[0]["attributeValue"] != (
            "corp.example.com/Users and Groups/Employees/IT/Network-Admins"
        )
        assert level2_or[0]["attributeName"] != "ExternalGroups"
        assert level2_or[0]["dictionaryName"] != "ActiveDirectory"
        assert level2_or[0]["name"] != "AD-Group-Check"

        # Level 3: children[1].children[0].children (AND -> OR -> leaf)
        level3_or = top_children[1]["children"][0]["children"]
        assert level3_or[0]["attributeValue"] != (
            "corp.example.com/Users and Groups/Employees/Security/SOC-Analysts"
        )
        assert level3_or[0]["attributeName"] != "ExternalGroups"
        assert level3_or[0]["dictionaryName"] != "ActiveDirectory"
        assert level3_or[0]["name"] != "AD-Deep-Check"

        # update_ranks nested children also redacted (level 1 nesting)
        update_rule = sanitized["network_access_authorization_rule_update_ranks"][0][
            "data"
        ]["rule"]
        update_children = update_rule["condition"]["children"]
        assert update_children[0]["attributeValue"] != (
            "corp.example.com/Groups/IT/Server-Admins"
        )
        assert update_children[0]["name"] != "AD-Update-Check"

        # Structural fields preserved
        assert authz_rule["condition"]["conditionType"] == "ConditionAndBlock"
        assert top_children[0]["conditionType"] == "ConditionOrBlock"
        assert level2_or[0]["operator"] == "equals"
        assert level3_or[0]["operator"] == "equals"

    def test_ise_network_access_authz_refs_redacts_when_enabled(self, tmp_path) -> None:
        """ISE network_access_authz_refs pack redacts profile/SGT/identity source refs."""
        data = self._network_access_data()
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["ise"],
            packs=PackConfig(enable=["network_access_authz_refs"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "ise.json").read_text())

        children = sanitized["network_access_policy_set"][0]["children"]
        authz_data = children["network_access_authorization_rule"][0]["data"]
        rule = authz_data["rule"]
        # PermitAccess is one of ISE's own profiles and keeps its name.
        assert authz_data["profile"] == [
            "PermitAccess",
            "NETWORK_ACCESS_AUTHZ_REFS-002",
        ]
        assert authz_data["securityGroup"] == "NETWORK_ACCESS_AUTHZ_REFS-003"
        assert rule["id"] == "auth-rule-001"
        assert rule["hitCounts"] == 500000

        authn_data = children["network_access_authentication_rule"][0]["data"]
        assert authn_data["identitySourceName"] == "NETWORK_ACCESS_AUTHZ_REFS_001"
        assert authn_data["ifAuthFail"] == "CONTINUE"
        assert authn_data["ifUserNotFound"] == "CONTINUE"
        assert authn_data["ifProcessFail"] == "CONTINUE"


@pytest.mark.unit
class TestSdwanConfigurationGroupVariableValues:
    """Conditional {name, value} redaction for configuration_group_devices.

    See https://github.com/netascode/nac-sanitizer/issues/167.
    """

    @staticmethod
    def _config_group_device_data(variables: list[dict]) -> dict:
        return {
            "configuration_group_devices": [
                {
                    "data": {
                        "device-id": "C8375-E-G2-FLM3008100D",
                        "variables": variables,
                    },
                    "endpoint": "/dataservice/v1/config-group/device",
                }
            ]
        }

    def _sanitize(self, tmp_path, data: dict, enabled_packs: list[str]) -> dict:
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["sdwan"],
            packs=PackConfig(enable=enabled_packs),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)
        return json.loads((output_dir / "sdwan.json").read_text())

    @staticmethod
    def _values_by_name(sanitized: dict) -> dict:
        variables = sanitized["configuration_group_devices"][0]["data"]["variables"]
        return {v["name"]: v.get("value") for v in variables}

    def test_host_name_variable_value_redacted_when_enabled(self, tmp_path) -> None:
        data = self._config_group_device_data(
            [{"name": "host_name", "value": "branch-router-01"}]
        )
        sanitized = self._sanitize(
            tmp_path, data, ["configuration_group_variable_values"]
        )
        by_name = self._values_by_name(sanitized)
        assert by_name["host_name"] != "branch-router-01"
        assert by_name["host_name"].startswith("CONFIGURATION_GROUP_VARIABLE_VALUES-")

    def test_site_id_variable_value_redacted_when_enabled(self, tmp_path) -> None:
        data = self._config_group_device_data([{"name": "site_id", "value": 100200}])
        sanitized = self._sanitize(
            tmp_path, data, ["configuration_group_variable_values"]
        )
        by_name = self._values_by_name(sanitized)
        assert by_name["site_id"] != 100200
        assert str(by_name["site_id"]).startswith(
            "CONFIGURATION_GROUP_VARIABLE_VALUES-"
        )

    def test_ckt_id_suffix_variable_values_redacted_when_enabled(
        self, tmp_path
    ) -> None:
        data = self._config_group_device_data(
            [
                {"name": "wan_ckt_id", "value": "ISP-A CKT-00112233"},
                {"name": "ha_r82_mpls_ckt_id", "value": "AT&T IPWAN BCEC555871"},
            ]
        )
        sanitized = self._sanitize(
            tmp_path, data, ["configuration_group_variable_values"]
        )
        by_name = self._values_by_name(sanitized)
        assert by_name["wan_ckt_id"] != "ISP-A CKT-00112233"
        assert by_name["ha_r82_mpls_ckt_id"] != "AT&T IPWAN BCEC555871"

    def test_non_sensitive_variable_values_not_redacted(self, tmp_path) -> None:
        """Variables whose name doesn't match a sensitive pattern are untouched."""
        data = self._config_group_device_data(
            [
                {"name": "device_timezone", "value": "America/Chicago"},
                {"name": "resource_profile", "value": "medium"},
            ]
        )
        sanitized = self._sanitize(
            tmp_path, data, ["configuration_group_variable_values"]
        )
        by_name = self._values_by_name(sanitized)
        assert by_name["device_timezone"] == "America/Chicago"
        assert by_name["resource_profile"] == "medium"

    def test_excluded_by_default_since_optional_tier(self, tmp_path) -> None:
        """Without enabling the pack, sensitive variable values pass through."""
        data = self._config_group_device_data(
            [
                {"name": "host_name", "value": "branch-router-01"},
                {"name": "site_id", "value": 100200},
                {"name": "wan_ckt_id", "value": "ISP-A CKT-00112233"},
            ]
        )
        sanitized = self._sanitize(tmp_path, data, [])
        by_name = self._values_by_name(sanitized)
        assert by_name["host_name"] == "branch-router-01"
        assert by_name["site_id"] == 100200
        assert by_name["wan_ckt_id"] == "ISP-A CKT-00112233"

    def test_ip_values_still_redacted_by_ip_scanner_without_double_redaction(
        self, tmp_path
    ) -> None:
        """IP-valued variables (e.g. system_ip) are handled by the IP scanner,
        not the conditional variable-value pack, and are redacted exactly once.
        """
        data = self._config_group_device_data(
            [
                {"name": "system_ip", "value": "10.50.1.1"},
                {"name": "host_name", "value": "branch-router-01"},
            ]
        )
        sanitized = self._sanitize(
            tmp_path, data, ["configuration_group_variable_values"]
        )
        by_name = self._values_by_name(sanitized)
        # IP scanner replaces the address with a sanitized IP, not a token
        assert by_name["system_ip"] != "10.50.1.1"
        assert not by_name["system_ip"].startswith(
            "CONFIGURATION_GROUP_VARIABLE_VALUES-"
        )
        assert by_name["host_name"] != "branch-router-01"

    def test_real_fixture_redacts_sensitive_variables(
        self, fixtures_dir, tmp_path
    ) -> None:
        """End-to-end against the real vManage fixture with 82 variables."""
        fixture = fixtures_dir / "sdwan_lab_minimal.json"
        data = json.loads(fixture.read_text())
        sanitized = self._sanitize(
            tmp_path, data, ["configuration_group_variable_values"]
        )

        by_name = self._values_by_name(sanitized)
        assert by_name["host_name"] != "txirvfre-r82"
        assert by_name["site_id"] != 252060
        assert by_name["ha_r81_ili_ckt_id"] != "AT&T ILI BCEC556505"
        assert by_name["ha_r81_mpls_ckt_id"] != "AT&T IPWAN BCEC556505"
        assert by_name["ha_r82_ili_ckt_id"] != "AT&T ILI BCEC555871"
        assert by_name["ha_r82_mpls_ckt_id"] != "AT&T IPWAN BCEC555871"
        # Untouched non-sensitive variable
        assert by_name["device_timezone"] == "America/Chicago"
        # IP-valued variable is redacted by the IP scanner, unaffected by the pack
        assert by_name["system_ip"] != "172.16.252.61"


@pytest.mark.unit
class TestFMCProfileRegistry:
    def test_fmc_profile_available(self) -> None:
        available = ProfileRegistry.available()
        assert "fmc" in available

    def test_load_fmc_profile(self) -> None:
        profile = ProfileRegistry.load("fmc")
        assert profile["name"] == "fmc"
        assert "packs" in profile

    def test_fmc_rules_have_valid_paths(self) -> None:
        rules = ProfileRegistry.load_rules("fmc")
        resolver = PathResolver()
        for rule in rules:
            resolver.parse(rule.path)

    def test_fmc_rules_have_valid_strategies(self) -> None:
        valid_strategies = {
            "token",
            "ip_map",
            "hostname_map",
            "constant",
            "hash",
            "preserve_format",
        }
        rules = ProfileRegistry.load_rules("fmc")
        for rule in rules:
            assert rule.strategy in valid_strategies, (
                f"Unknown strategy '{rule.strategy}' in path {rule.path}"
            )

    def test_fmc_usernames_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("fmc")
        user_rules = [r for r in rules if r.category == "USERNAMES"]
        assert len(user_rules) > 0
        assert all(r.tier == "default" for r in user_rules)

    def test_fmc_object_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("fmc")
        name_rules = [r for r in rules if r.category == "OBJECT_NAMES"]
        assert len(name_rules) > 0
        assert all(r.tier == "optional" for r in name_rules)

    def test_fmc_descriptions_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("fmc")
        desc_rules = [r for r in rules if r.category == "DESCRIPTIONS"]
        assert len(desc_rules) > 0
        assert all(r.tier == "optional" for r in desc_rules)

    def test_fmc_fqdns_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("fmc")
        fqdn_rules = [r for r in rules if r.category == "FQDNS"]
        assert len(fqdn_rules) > 0
        assert all(r.tier == "optional" for r in fqdn_rules)

    def test_fmc_device_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("fmc")
        device_rules = [r for r in rules if r.category == "DEVICE_NAMES"]
        assert len(device_rules) > 0
        assert all(r.tier == "optional" for r in device_rules)


@pytest.mark.unit
class TestFMCProfileIntegration:
    def test_sanitize_with_fmc_profile_redacts_usernames_and_urls(
        self, tmp_path
    ) -> None:
        """FMC profile default-tier packs redact usernames and API URLs."""
        data = {
            "access_control_policy": [
                {
                    "data": {
                        "type": "AccessPolicy",
                        "name": "ACP-Production",
                        "id": "005056BB-0B24-0ed3-0000-004294967565",
                        "links": {
                            "self": "https://198.51.100.10/api/fmc_config/v1/domain/e276abec-e0f2-11e3-8169-6d9ed49b625f/policy/accesspolicies/005056BB-0B24-0ed3-0000-004294967565"
                        },
                        "metadata": {
                            "lastUser": {"name": "camschae"},
                            "timestamp": 1700000000,
                        },
                    },
                    "endpoint": "/api/fmc_config/v1/domain/e276abec/policy/accesspolicies",
                }
            ]
        }
        input_file = tmp_path / "fmc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["fmc"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "fmc.json").read_text())
        raw = json.dumps(sanitized)
        assert "camschae" not in raw
        assert "198.51.100.10" not in raw
        acp = sanitized["access_control_policy"][0]["data"]
        assert acp["type"] == "AccessPolicy"
        assert acp["id"] == "005056BB-0B24-0ed3-0000-004294967565"
        assert acp["metadata"]["timestamp"] == 1700000000

    def test_fmc_optional_packs_excluded_by_default(self, tmp_path) -> None:
        """FMC optional-tier packs (object_names, descriptions, fqdns, device_names) not applied by default."""
        data = {
            "network": [
                {
                    "data": {
                        "name": "Internal-Servers-Subnet",
                        "value": "10.1.0.0/24",
                        "description": "Production server subnet in Building A",
                        "type": "Network",
                        "metadata": {"lastUser": {"name": "admin"}},
                        "links": {
                            "self": "https://198.51.100.10/api/fmc_config/v1/domain/abc/object/networks/123"
                        },
                    },
                    "endpoint": "/api/fmc_config/v1/domain/abc/object/networks",
                }
            ],
            "device": [
                {
                    "data": {
                        "name": "FTD-4100-A-1",
                        "hostName": "fw-prod-01.example.com",
                        "type": "Device",
                        "metadata": {"lastUser": {"name": "admin"}},
                        "links": {
                            "self": "https://198.51.100.10/api/fmc_config/v1/domain/abc/devices/devicerecords/456"
                        },
                    },
                    "endpoint": "/api/fmc_config/v1/domain/abc/devices/devicerecords",
                }
            ],
        }
        input_file = tmp_path / "fmc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["fmc"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "fmc.json").read_text())
        net = sanitized["network"][0]["data"]
        assert net["name"] == "Internal-Servers-Subnet"
        assert net["description"] == "Production server subnet in Building A"
        dev = sanitized["device"][0]["data"]
        assert dev["name"] == "FTD-4100-A-1"
        assert dev["hostName"] == "fw-prod-01.example.com"
        # Default packs should be redacted
        assert "admin" not in json.dumps(sanitized)
        assert "198.51.100.10" not in json.dumps(sanitized)
        # IP scanner catches standalone IP values
        assert net["value"] != "10.1.0.0/24"

    def test_fmc_optional_packs_applied_when_enabled(self, tmp_path) -> None:
        """FMC optional-tier packs redact when explicitly enabled."""
        data = {
            "fqdn": [
                {
                    "data": {
                        "name": "Azure-ODS",
                        "value": "customer.ods.opinsights.azure.com",
                        "type": "FQDN",
                        "metadata": {"lastUser": {"name": "netops"}},
                        "links": {
                            "self": "https://198.51.100.10/api/fmc_config/v1/domain/abc/object/fqdns/789"
                        },
                    },
                    "endpoint": "/api/fmc_config/v1/domain/abc/object/fqdns",
                }
            ],
            "device": [
                {
                    "data": {
                        "name": "FW-PROD-01",
                        "hostName": "fw-prod-01.corp.local",
                        "type": "Device",
                        "metadata": {"lastUser": {"name": "netops"}},
                        "links": {
                            "self": "https://198.51.100.10/api/fmc_config/v1/domain/abc/devices/devicerecords/111"
                        },
                    },
                    "endpoint": "/api/fmc_config/v1/domain/abc/devices/devicerecords",
                }
            ],
        }
        input_file = tmp_path / "fmc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["fmc"],
            packs=PackConfig(enable=["fqdns", "device_names", "object_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "fmc.json").read_text())
        fqdn = sanitized["fqdn"][0]["data"]
        assert fqdn["value"] != "customer.ods.opinsights.azure.com"
        dev = sanitized["device"][0]["data"]
        assert dev["name"] != "FW-PROD-01"
        assert dev["hostName"] != "fw-prod-01.corp.local"
        assert fqdn["name"] != "Azure-ODS"

    def test_profiles_list_shows_fmc(self) -> None:
        """CLI profiles list should show fmc."""
        from typer.testing import CliRunner

        from nac_sanitizer.cli.main import app

        runner = CliRunner()
        result = runner.invoke(app, ["profiles", "list"])
        assert result.exit_code == 0
        assert "fmc" in result.output


@pytest.mark.unit
class TestCatalystCenterProfileRegistry:
    def test_cc_profile_available(self) -> None:
        available = ProfileRegistry.available()
        assert "catalyst_center" in available

    def test_load_cc_profile(self) -> None:
        profile = ProfileRegistry.load("catalyst_center")
        assert profile["name"] == "catalyst_center"
        assert "packs" in profile

    def test_cc_rules_have_valid_paths(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        resolver = PathResolver()
        for rule in rules:
            resolver.parse(rule.path)

    def test_cc_rules_have_valid_strategies(self) -> None:
        valid_strategies = {
            "token",
            "ip_map",
            "hostname_map",
            "constant",
            "hash",
            "preserve_format",
        }
        rules = ProfileRegistry.load_rules("catalyst_center")
        for rule in rules:
            assert rule.strategy in valid_strategies, (
                f"Unknown strategy '{rule.strategy}' in path {rule.path}"
            )

    def test_cc_transit_network_names_pack_is_optional_tier(self) -> None:
        """Catalyst Center transit_network_names pack should be optional tier."""
        rules = ProfileRegistry.load_rules("catalyst_center")
        transit_rules = [r for r in rules if r.category == "TRANSIT_NETWORK_NAMES"]
        assert len(transit_rules) > 0
        assert all(r.tier == "optional" for r in transit_rules)

    def test_cc_authentication_descriptions_pack_is_optional_tier(self) -> None:
        """Load catalyst_center profile, filter by AUTHENTICATION_DESCRIPTIONS category, verify tier is optional."""
        rules = ProfileRegistry.load_rules("catalyst_center")
        auth_rules = [r for r in rules if r.category == "AUTHENTICATION_DESCRIPTIONS"]
        assert len(auth_rules) > 0
        assert all(r.tier == "optional" for r in auth_rules)

    def test_cc_image_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        image_rules = [r for r in rules if r.category == "IMAGE_NAMES"]
        assert len(image_rules) > 0
        assert all(r.tier == "optional" for r in image_rules)

    def test_cc_device_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        device_name_rules = [r for r in rules if r.category == "DEVICE_NAMES"]
        assert len(device_name_rules) > 0
        assert all(r.tier == "optional" for r in device_name_rules)

    def test_cc_device_names_includes_management_ip_address_path(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        device_name_rules = [r for r in rules if r.category == "DEVICE_NAMES"]
        paths = {r.path for r in device_name_rules}
        assert (
            "$.update_device_management_address[*].data[*].managementIpAddress" in paths
        )

    def test_cc_device_descriptions_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        device_desc_rules = [r for r in rules if r.category == "DEVICE_DESCRIPTIONS"]
        assert len(device_desc_rules) > 0
        assert all(r.tier == "optional" for r in device_desc_rules)

    def test_cc_interface_descriptions_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        desc_rules = [r for r in rules if r.category == "INTERFACE_DESCRIPTIONS"]
        assert len(desc_rules) > 0
        assert all(r.tier == "optional" for r in desc_rules)

    def test_cc_fabric_descriptions_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        fabric_rules = [r for r in rules if r.category == "FABRIC_DESCRIPTIONS"]
        assert len(fabric_rules) > 0
        assert all(r.tier == "optional" for r in fabric_rules)

    def test_cc_user_pii_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        user_pii_rules = [r for r in rules if r.category == "USER_PII"]
        assert len(user_pii_rules) > 0
        assert all(r.tier == "default" for r in user_pii_rules)

    def test_cc_credential_descriptions_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        cred_desc_rules = [r for r in rules if r.category == "CREDENTIAL_DESCRIPTIONS"]
        assert len(cred_desc_rules) > 0
        assert all(r.tier == "default" for r in cred_desc_rules)

    def test_cc_credential_descriptions_redacted_by_default(self, tmp_path) -> None:
        """Default tier credential_descriptions pack redacts descriptions in all credential types."""
        data = {
            "credentials_cli": [
                {
                    "data": [
                        {
                            "cliCredential": [
                                {
                                    "password": "secret123",
                                    "username": "netadmin",
                                    "enablePassword": "enable123",
                                    "description": "Primary network device CLI access for Building A switches",
                                    "instanceUuid": "1a8f70b3-984d-438e-896e-2bb199040427",
                                    "id": "1a8f70b3-984d-438e-896e-2bb199040427",
                                }
                            ],
                            "snmpV3": [
                                {
                                    "username": "snmpuser",
                                    "authPassword": "authpass",
                                    "authType": "SHA",
                                    "privacyPassword": "privpass",
                                    "privacyType": "AES128",
                                    "snmpMode": "AUTHPRIV",
                                    "description": "SNMPv3 credentials for core infrastructure monitoring",
                                    "instanceUuid": "63cd4759-5b92-4195-b96e-c64661a8152d",
                                    "id": "63cd4759-5b92-4195-b96e-c64661a8152d",
                                }
                            ],
                            "netconfCredential": [
                                {
                                    "netconfPort": "830",
                                    "description": "NETCONF access for automated config management",
                                    "instanceUuid": "caeb7cae-8329-4bad-b49b-d1a7e0b25eeb",
                                    "id": "caeb7cae-8329-4bad-b49b-d1a7e0b25eeb",
                                }
                            ],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v2/global-credential",
                }
            ]
        }
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())

        # Descriptions should be redacted (default tier)
        cred_data = sanitized["credentials_cli"][0]["data"][0]
        assert (
            cred_data["cliCredential"][0]["description"]
            == "CREDENTIAL_DESCRIPTIONS-001"
        )
        assert cred_data["snmpV3"][0]["description"] == "CREDENTIAL_DESCRIPTIONS-002"
        assert (
            cred_data["netconfCredential"][0]["description"]
            == "CREDENTIAL_DESCRIPTIONS-003"
        )

        # Non-sensitive fields should be preserved
        assert (
            cred_data["cliCredential"][0]["instanceUuid"]
            == "1a8f70b3-984d-438e-896e-2bb199040427"
        )
        assert (
            cred_data["cliCredential"][0]["id"]
            == "1a8f70b3-984d-438e-896e-2bb199040427"
        )
        assert cred_data["snmpV3"][0]["authType"] == "SHA"
        assert cred_data["snmpV3"][0]["snmpMode"] == "AUTHPRIV"
        assert cred_data["netconfCredential"][0]["netconfPort"] == "830"

    def test_cc_credential_descriptions_can_be_disabled(self, tmp_path) -> None:
        """credential_descriptions pack can be disabled to preserve descriptions."""
        data = {
            "credentials_cli": [
                {
                    "data": [
                        {
                            "cliCredential": [
                                {
                                    "password": "secret123",
                                    "username": "netadmin",
                                    "description": "Primary network device CLI access for Building A switches",
                                    "instanceUuid": "1a8f70b3-984d-438e-896e-2bb199040427",
                                }
                            ],
                            "snmpV3": [
                                {
                                    "username": "snmpuser",
                                    "description": "SNMPv3 credentials for core infrastructure monitoring",
                                    "instanceUuid": "63cd4759-5b92-4195-b96e-c64661a8152d",
                                }
                            ],
                            "netconfCredential": [
                                {
                                    "description": "NETCONF access for automated config management",
                                    "instanceUuid": "caeb7cae-8329-4bad-b49b-d1a7e0b25eeb",
                                }
                            ],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v2/global-credential",
                }
            ]
        }
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(disable=["credential_descriptions"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())

        # Descriptions should NOT be redacted when disabled
        cred_data = sanitized["credentials_cli"][0]["data"][0]
        assert (
            cred_data["cliCredential"][0]["description"]
            == "Primary network device CLI access for Building A switches"
        )
        assert (
            cred_data["snmpV3"][0]["description"]
            == "SNMPv3 credentials for core infrastructure monitoring"
        )
        assert (
            cred_data["netconfCredential"][0]["description"]
            == "NETCONF access for automated config management"
        )

    def test_cc_transit_network_names_excluded_by_default(self, tmp_path) -> None:
        """Transit network names should NOT be redacted by default (optional tier)."""
        data = {
            "transit_network": [
                {
                    "data": [
                        {
                            "id": "02db99e6-e565-4419-b9fe-8dd7f2bbe244",
                            "name": "DC-Core-Transit",
                            "type": "IP_BASED_TRANSIT",
                            "ipTransitSettings": {
                                "routingProtocolName": "BGP",
                                "autonomousSystemNumber": "1000",
                            },
                        },
                        {
                            "id": "04f1a0f9-98c3-469e-8c34-1b8d10c48910",
                            "name": "Campus-Edge-Transit",
                            "type": "IP_BASED_TRANSIT",
                            "ipTransitSettings": {
                                "routingProtocolName": "BGP",
                                "autonomousSystemNumber": "5009",
                            },
                        },
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/transit-networks",
                }
            ]
        }
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())
        # Transit network names should NOT be redacted by default (optional tier)
        assert sanitized["transit_network"][0]["data"][0]["name"] == "DC-Core-Transit"
        assert (
            sanitized["transit_network"][0]["data"][1]["name"] == "Campus-Edge-Transit"
        )

    def test_cc_transit_network_names_redacts_when_enabled(self, tmp_path) -> None:
        """Transit network names should be redacted when explicitly enabled."""
        data = {
            "transit_network": [
                {
                    "data": [
                        {
                            "id": "02db99e6-e565-4419-b9fe-8dd7f2bbe244",
                            "name": "DC-Core-Transit",
                            "type": "IP_BASED_TRANSIT",
                            "ipTransitSettings": {
                                "routingProtocolName": "BGP",
                                "autonomousSystemNumber": "1000",
                            },
                        },
                        {
                            "id": "04f1a0f9-98c3-469e-8c34-1b8d10c48910",
                            "name": "Campus-Edge-Transit",
                            "type": "IP_BASED_TRANSIT",
                            "ipTransitSettings": {
                                "routingProtocolName": "BGP",
                                "autonomousSystemNumber": "5009",
                            },
                        },
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/transit-networks",
                }
            ]
        }
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["transit_network_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())
        # Transit network names should be redacted
        assert (
            sanitized["transit_network"][0]["data"][0]["name"]
            == "TRANSIT_NETWORK_NAMES-001"
        )
        assert (
            sanitized["transit_network"][0]["data"][1]["name"]
            == "TRANSIT_NETWORK_NAMES-002"
        )
        # But other fields should be preserved
        assert (
            sanitized["transit_network"][0]["data"][0]["id"]
            == "02db99e6-e565-4419-b9fe-8dd7f2bbe244"
        )

    def test_cc_authentication_descriptions_excluded_by_default(self, tmp_path) -> None:
        """With profiles=['catalyst_center'], verify authentication descriptions NOT redacted by default."""
        data = {
            "authentication_policy_server": [
                {
                    "data": [
                        {
                            "ipAddress": "10.0.0.140",
                            "protocol": "RADI_TACACS",
                            "role": "primary",
                            "port": 49,
                            "isIseEnabled": True,
                            "ciscoIseDtos": [
                                {
                                    "description": "Primary ISE PAN node",
                                    "fqdn": "ise-pan-01.corp.example.com",
                                    "ipAddress": "10.0.0.140",
                                    "subscriberName": "ise-pan-01",
                                    "userName": "admin",
                                }
                            ],
                            "state": "ACTIVE",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/authentication-policy-servers",
                }
            ],
            "update_authentication_profile": [
                {
                    "data": [
                        {
                            "siteNameHierarchy": "Global/US/Building-A",
                            "preAuthAcl": {
                                "description": "Pre-auth ACL for guest captive portal redirect",
                                "enabled": True,
                            },
                            "dot1xToMabFallbackTimeout": 21,
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/authentication-profile",
                }
            ],
        }
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())
        # Descriptions and FQDNs should NOT be redacted (optional tier, not enabled)
        assert (
            sanitized["authentication_policy_server"][0]["data"][0]["ciscoIseDtos"][0][
                "description"
            ]
            == "Primary ISE PAN node"
        )
        assert (
            sanitized["authentication_policy_server"][0]["data"][0]["ciscoIseDtos"][0][
                "fqdn"
            ]
            == "ise-pan-01.corp.example.com"
        )
        assert (
            sanitized["update_authentication_profile"][0]["data"][0]["preAuthAcl"][
                "description"
            ]
            == "Pre-auth ACL for guest captive portal redirect"
        )

    def test_cc_authentication_descriptions_redacts_when_enabled(
        self, tmp_path
    ) -> None:
        """With PackConfig(enable=['authentication_descriptions']), verify descriptions/fqdns are redacted but other fields preserved."""
        data = {
            "authentication_policy_server": [
                {
                    "data": [
                        {
                            "ipAddress": "10.0.0.140",
                            "protocol": "RADI_TACACS",
                            "role": "primary",
                            "port": 49,
                            "isIseEnabled": True,
                            "ciscoIseDtos": [
                                {
                                    "description": "Primary ISE PAN node",
                                    "fqdn": "ise-pan-01.corp.example.com",
                                    "ipAddress": "10.0.0.140",
                                    "subscriberName": "ise-pan-01",
                                    "userName": "admin",
                                }
                            ],
                            "state": "ACTIVE",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/authentication-policy-servers",
                }
            ],
            "update_authentication_profile": [
                {
                    "data": [
                        {
                            "siteNameHierarchy": "Global/US/Building-A",
                            "preAuthAcl": {
                                "description": "Pre-auth ACL for guest captive portal redirect",
                                "enabled": True,
                            },
                            "dot1xToMabFallbackTimeout": 21,
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/authentication-profile",
                }
            ],
        }
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["authentication_descriptions"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())

        # Descriptions and FQDNs should be redacted
        auth_server = sanitized["authentication_policy_server"][0]["data"][0]
        assert (
            auth_server["ciscoIseDtos"][0]["description"]
            == "AUTHENTICATION_DESCRIPTIONS-001"
        )
        assert (
            auth_server["ciscoIseDtos"][0]["fqdn"] == "AUTHENTICATION_DESCRIPTIONS-002"
        )
        auth_profile = sanitized["update_authentication_profile"][0]["data"][0]
        assert (
            auth_profile["preAuthAcl"]["description"]
            == "AUTHENTICATION_DESCRIPTIONS-003"
        )

        # IP addresses should be sanitized (not self-mapped)
        assert auth_server["ipAddress"] != "10.0.0.140"
        assert auth_server["protocol"] == "RADI_TACACS"
        assert auth_server["role"] == "primary"
        assert auth_server["port"] == 49
        assert auth_server["state"] == "ACTIVE"
        assert auth_server["isIseEnabled"] is True

        assert auth_profile["preAuthAcl"]["enabled"] is True
        assert auth_profile["dot1xToMabFallbackTimeout"] == 21
        assert auth_profile["siteNameHierarchy"] == "Global/US/Building-A"

    @staticmethod
    def _image_data() -> dict:
        return {
            "image": [
                {
                    "data": [
                        {
                            "imageUuid": "fe242a27-92a9-4bc9-856b-645c4cd9cc73",
                            "name": "cat9k_iosxe.17.09.03.SPA.bin",
                            "family": "CAT9K",
                            "version": "17.09.03.0.4111",
                            "imageType": "SYSTEM_SW",
                            "fileSize": "1246984471 bytes",
                            "isTaggedGolden": False,
                        },
                        {
                            "imageUuid": "ab123456-78cd-90ef-1234-567890abcdef",
                            "name": "cat9k_iosxe.17.12.01.SPA.bin",
                            "family": "CAT9K",
                            "version": "17.12.01.0.5678",
                            "imageType": "SYSTEM_SW",
                            "fileSize": "1398765432 bytes",
                            "isTaggedGolden": True,
                        },
                    ],
                    "endpoint": "/dna/intent/api/v1/image/importation",
                }
            ]
        }

    def test_cc_image_names_excluded_by_default(self, tmp_path) -> None:
        """Image names are optional tier - should NOT be redacted by default."""
        data = self._image_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        img1 = sanitized["image"][0]["data"][0]
        img2 = sanitized["image"][0]["data"][1]
        # Optional pack not enabled - names should be preserved
        assert img1["name"] == "cat9k_iosxe.17.09.03.SPA.bin"
        assert img2["name"] == "cat9k_iosxe.17.12.01.SPA.bin"

    def test_cc_image_names_redacts_when_enabled(self, tmp_path) -> None:
        """With PackConfig(enable=['image_names']), image names are redacted."""
        data = self._image_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["image_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        img1 = sanitized["image"][0]["data"][0]
        img2 = sanitized["image"][0]["data"][1]

        # Sensitive fields redacted
        assert img1["name"] == "IMAGE_NAMES-001"
        assert img2["name"] == "IMAGE_NAMES-002"

        # Non-sensitive fields preserved
        assert img1["imageUuid"] == "fe242a27-92a9-4bc9-856b-645c4cd9cc73"
        assert img1["family"] == "CAT9K"
        assert img1["version"] == "17.09.03.0.4111"
        assert img1["imageType"] == "SYSTEM_SW"
        assert img1["fileSize"] == "1246984471 bytes"
        assert img1["isTaggedGolden"] is False

        assert img2["imageUuid"] == "ab123456-78cd-90ef-1234-567890abcdef"
        assert img2["family"] == "CAT9K"
        assert img2["version"] == "17.12.01.0.5678"
        assert img2["imageType"] == "SYSTEM_SW"
        assert img2["fileSize"] == "1398765432 bytes"
        assert img2["isTaggedGolden"] is True

    def test_cc_user_pii_redacted_by_default(self, tmp_path) -> None:
        """Catalyst Center profile default-tier user_pii pack redacts email, firstName, lastName."""
        data = {
            "user": [
                {
                    "data": [
                        {
                            "users": [
                                {
                                    "username": "admin",
                                    "email": "john.admin@example.com",
                                    "firstName": "John",
                                    "lastName": "Admin",
                                    "roleList": ["SUPER-ADMIN-ROLE"],
                                    "userId": "abc-123-def",
                                },
                                {
                                    "username": "netops",
                                    "email": "mary.netops@example.com",
                                    "firstName": "Mary",
                                    "lastName": "NetOps",
                                    "roleList": ["NETWORK-ADMIN-ROLE"],
                                    "userId": "ghi-456-jkl",
                                },
                            ]
                        }
                    ],
                    "endpoint": "/dna/system/api/v1/user",
                }
            ]
        }
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())

        # PII fields should be redacted to deterministic tokens
        assert sanitized["user"][0]["data"][0]["users"][0]["email"] == "USER_PII-001"
        assert sanitized["user"][0]["data"][0]["users"][1]["email"] == "USER_PII-002"
        assert (
            sanitized["user"][0]["data"][0]["users"][0]["firstName"] == "USER_PII-003"
        )
        assert (
            sanitized["user"][0]["data"][0]["users"][1]["firstName"] == "USER_PII-004"
        )
        assert sanitized["user"][0]["data"][0]["users"][0]["lastName"] == "USER_PII-005"
        assert sanitized["user"][0]["data"][0]["users"][1]["lastName"] == "USER_PII-006"

        # Non-PII fields should be preserved
        assert sanitized["user"][0]["data"][0]["users"][0]["username"] == "admin"
        assert sanitized["user"][0]["data"][0]["users"][0]["roleList"] == [
            "SUPER-ADMIN-ROLE"
        ]
        assert sanitized["user"][0]["data"][0]["users"][0]["userId"] == "abc-123-def"
        assert sanitized["user"][0]["data"][0]["users"][1]["username"] == "netops"
        assert sanitized["user"][0]["data"][0]["users"][1]["roleList"] == [
            "NETWORK-ADMIN-ROLE"
        ]
        assert sanitized["user"][0]["data"][0]["users"][1]["userId"] == "ghi-456-jkl"

    def test_cc_user_pii_can_be_disabled(self, tmp_path) -> None:
        """Catalyst Center user_pii pack fields NOT redacted when disabled."""
        data = {
            "user": [
                {
                    "data": [
                        {
                            "users": [
                                {
                                    "username": "admin",
                                    "email": "john.admin@example.com",
                                    "firstName": "John",
                                    "lastName": "Admin",
                                    "roleList": ["SUPER-ADMIN-ROLE"],
                                    "userId": "abc-123-def",
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/system/api/v1/user",
                }
            ]
        }
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(disable=["user_pii"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())
        user = sanitized["user"][0]["data"][0]["users"][0]
        assert user["email"] == "john.admin@example.com"
        assert user["firstName"] == "John"
        assert user["lastName"] == "Admin"

    @staticmethod
    def _device_data() -> dict:
        return {
            "network_devices": [
                {
                    "data": [
                        {
                            "family": "Routers",
                            "description": "IDF-3A Floor 3 Wing A Router",
                            "type": "Cisco Catalyst 8300",
                            "softwareVersion": "17.15.4c",
                            "serialNumber": "FDO12345678",
                            "macAddress": "00:11:22:33:44:55",
                            "managementState": "Managed",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/network-device",
                }
            ],
            "update_device_management_address": [
                {
                    "data": [
                        {
                            "deviceId": "abc-123",
                            "description": "DC1-Core-Switch primary management",
                            "newIP": "10.1.1.1",
                            "oldIP": "10.1.1.2",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/device-management-address",
                }
            ],
            "device_replacement": [
                {
                    "data": [
                        {
                            "id": "repl-001",
                            "faultyDeviceName": "sw-floor3-01.corp.example.com",
                            "faultyDeviceSerialNumber": "FDO98765432",
                            "replacementStatus": "READY-FOR-REPLACEMENT",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/device-replacement",
                }
            ],
            "lan_automation": [
                {
                    "data": [
                        {
                            "id": "lan-auto-001",
                            "discoveredDeviceList": [
                                {
                                    "name": "sw-discovered-01.corp.local",
                                    "serialNumber": "FCW1234ABCD",
                                }
                            ],
                            "ipPools": [{"ipPoolName": "LAN-Auto-Pool"}],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/lan-automation/status",
                }
            ],
        }

    def test_cc_device_names_excluded_by_default(self, tmp_path) -> None:
        """Catalyst Center device_names pack (optional tier) is not applied unless enabled."""
        data = self._device_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        replacement = sanitized["device_replacement"][0]["data"][0]
        assert replacement["faultyDeviceName"] == "sw-floor3-01.corp.example.com"
        discovered = sanitized["lan_automation"][0]["data"][0]["discoveredDeviceList"][
            0
        ]
        assert discovered["name"] == "sw-discovered-01.corp.local"

    def test_cc_device_names_redacts_when_enabled(self, tmp_path) -> None:
        """Catalyst Center device_names pack redacts faultyDeviceName and discovered device names when enabled."""
        data = self._device_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["device_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())

        replacement = sanitized["device_replacement"][0]["data"][0]
        assert replacement["faultyDeviceName"] == "DEVICE-001.redacted.local"
        assert replacement["replacementStatus"] == "READY-FOR-REPLACEMENT"
        assert replacement["faultyDeviceSerialNumber"] == "FDO98765432"

        discovered = sanitized["lan_automation"][0]["data"][0]["discoveredDeviceList"][
            0
        ]
        assert discovered["name"] == "DEVICE-002.redacted.local"
        assert discovered["serialNumber"] == "FCW1234ABCD"

    def test_cc_device_descriptions_excluded_by_default(self, tmp_path) -> None:
        """Catalyst Center device_descriptions pack (optional tier) is not applied unless enabled."""
        data = self._device_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        device = sanitized["network_devices"][0]["data"][0]
        assert device["description"] == "IDF-3A Floor 3 Wing A Router"
        mgmt = sanitized["update_device_management_address"][0]["data"][0]
        assert mgmt["description"] == "DC1-Core-Switch primary management"

    def test_cc_device_descriptions_redacts_when_enabled(self, tmp_path) -> None:
        """Catalyst Center device_descriptions pack redacts descriptions in network_devices and update_device_management_address when enabled."""
        data = self._device_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["device_descriptions"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())

        device = sanitized["network_devices"][0]["data"][0]
        assert device["description"] == "DEVICE_DESCRIPTIONS-001"
        assert device["family"] == "Routers"
        assert device["type"] == "Cisco Catalyst 8300"
        assert device["softwareVersion"] == "17.15.4c"
        assert device["managementState"] == "Managed"

        mgmt = sanitized["update_device_management_address"][0]["data"][0]
        assert mgmt["description"] == "DEVICE_DESCRIPTIONS-002"
        assert mgmt["deviceId"] == "abc-123"

    @staticmethod
    def _fabric_data() -> dict:
        return {
            "fabric_port_assignments": [
                {
                    "data": [
                        {
                            "id": "d91d56d8-7c56-435c-b299-ffb00781245f",
                            "fabricId": "04adc497-1f43-40a1-b7f9-8975d15bcc56",
                            "networkDeviceId": "b72b53a7-8c0e-45a7-b6f7-c8d011c79edb",
                            "interfaceName": "GigabitEthernet1/1/2",
                            "connectedDeviceType": "TRUNKING_DEVICE",
                            "authenticateTemplateName": "No Authentication",
                            "interfaceDescription": "JP3-2A-045 / John Smith Desk",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/port-assignments",
                }
            ],
            "fabric_authentication_profile": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "siteNameHierarchy": "Global/US/NYC-HQ",
                                    "description": "Closed auth profile for employee ports",
                                    "authenticationOrder": "dot1x",
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/authentication-profile",
                }
            ],
            "fabric_virtual_network": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "virtualNetworkName": "CORP_VN",
                                    "description": "Corporate overlay network for employees",
                                    "scalableGroupNames": [
                                        "Employees",
                                        "Contractors",
                                        "IoT_Devices",
                                    ],
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/virtual-network",
                }
            ],
        }

    def test_cc_interface_descriptions_excluded_by_default(self, tmp_path) -> None:
        """CC interface_descriptions pack (optional tier) is not applied unless enabled."""
        data = self._fabric_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        port = sanitized["fabric_port_assignments"][0]["data"][0]
        assert port["interfaceDescription"] == "JP3-2A-045 / John Smith Desk"

    def test_cc_interface_descriptions_redacts_when_enabled(self, tmp_path) -> None:
        """CC interface_descriptions pack redacts interfaceDescription when enabled."""
        data = self._fabric_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["interface_descriptions"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        port = sanitized["fabric_port_assignments"][0]["data"][0]
        assert port["interfaceDescription"] == "INTERFACE_DESCRIPTIONS-001"
        # Non-sensitive fields preserved
        assert port["interfaceName"] == "GigabitEthernet1/1/2"
        assert port["connectedDeviceType"] == "TRUNKING_DEVICE"
        assert port["authenticateTemplateName"] == "No Authentication"

    def test_cc_fabric_descriptions_excluded_by_default(self, tmp_path) -> None:
        """CC fabric_descriptions pack (optional tier) is not applied unless enabled."""
        data = self._fabric_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        auth_profile = sanitized["fabric_authentication_profile"][0]["data"][0]["data"][
            0
        ]
        assert auth_profile["description"] == "Closed auth profile for employee ports"
        vn = sanitized["fabric_virtual_network"][0]["data"][0]["data"][0]
        assert vn["description"] == "Corporate overlay network for employees"
        assert vn["scalableGroupNames"] == ["Employees", "Contractors", "IoT_Devices"]

    def test_cc_fabric_descriptions_redacts_when_enabled(self, tmp_path) -> None:
        """CC fabric_descriptions pack redacts fabric auth profile/VN descriptions and scalableGroupNames."""
        data = self._fabric_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["fabric_descriptions"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())

        auth_profile = sanitized["fabric_authentication_profile"][0]["data"][0]["data"][
            0
        ]
        assert auth_profile["description"] == "FABRIC_DESCRIPTIONS-001"
        assert auth_profile["authenticationOrder"] == "dot1x"
        assert auth_profile["siteNameHierarchy"] == "Global/US/NYC-HQ"

        vn = sanitized["fabric_virtual_network"][0]["data"][0]["data"][0]
        assert vn["description"] == "FABRIC_DESCRIPTIONS-002"
        assert vn["scalableGroupNames"] == [
            "FABRIC_DESCRIPTIONS-003",
            "FABRIC_DESCRIPTIONS-004",
            "FABRIC_DESCRIPTIONS-005",
        ]
        assert vn["virtualNetworkName"] == "CORP_VN"

    @staticmethod
    def _anycast_vn_data() -> dict:
        """Anycast gateway, VN-to-fabric-site, and IP pool fixture data (issue #68)."""
        return {
            "anycast_gateway": [
                {
                    "data": [
                        {
                            "id": "00059b31-b7cb-44df-a3ea-73fe1792cd76",
                            "fabricId": "21874c44-380b-45f8-911c-b1b98fd44836",
                            "virtualNetworkName": "CORP_VN_1200",
                            "ipPoolName": "Employee-Data-Pool",
                            "vlanName": "EMPLOYEE_DATA_1110",
                            "vlanId": 1110,
                            "trafficType": "DATA",
                            "securityGroupName": "Employees_SGT",
                            "isGroupBasedPolicyEnforcementEnabled": True,
                        },
                        {
                            "id": "00136ff1-9dec-4854-bd94-93ef8d9248f2",
                            "fabricId": "2059987e-64b0-4ae7-8d9d-e4535f8efb30",
                            "virtualNetworkName": "GUEST_VN",
                            "ipPoolName": "Guest-Wireless-Pool",
                            "vlanName": "GUEST_WIFI_903",
                            "vlanId": 903,
                            "trafficType": "DATA",
                            "isGroupBasedPolicyEnforcementEnabled": False,
                        },
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/hostonboarding/ssid-ippool",
                }
            ],
            "virtual_network_to_fabric_site": [
                {
                    "data": [
                        {
                            "virtualNetworkName": "CORP_VN_1200",
                            "fabricSiteNameHierarchy": "Global/US/NYC-HQ",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/virtual-network",
                }
            ],
            "ip_pools": [
                {
                    "data": [
                        {
                            "id": "pool-001",
                            "name": "Employee-Data-Pool",
                            "ipPoolCidr": "10.15.0.0/16",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v2/ippool",
                }
            ],
        }

    def test_cc_virtual_network_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        vn_rules = [r for r in rules if r.category == "VIRTUAL_NETWORK_NAMES"]
        assert len(vn_rules) > 0
        assert all(r.tier == "optional" for r in vn_rules)

    def test_cc_vlan_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        vlan_rules = [r for r in rules if r.category == "VLAN_NAMES"]
        assert len(vlan_rules) > 0
        assert all(r.tier == "optional" for r in vlan_rules)

    def test_cc_ip_pool_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        pool_rules = [r for r in rules if r.category == "IP_POOL_NAMES"]
        assert len(pool_rules) > 0
        assert all(r.tier == "optional" for r in pool_rules)

    def test_cc_security_group_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        sgt_rules = [r for r in rules if r.category == "SECURITY_GROUP_NAMES"]
        assert len(sgt_rules) > 0
        assert all(r.tier == "optional" for r in sgt_rules)

    def test_cc_virtual_network_names_excluded_by_default(self, tmp_path) -> None:
        """Optional-tier virtual_network_names pack is not applied unless enabled."""
        data = self._anycast_vn_data()
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())
        gw = sanitized["anycast_gateway"][0]["data"]
        assert gw[0]["virtualNetworkName"] == "CORP_VN_1200"
        vn_site = sanitized["virtual_network_to_fabric_site"][0]["data"][0]
        assert vn_site["virtualNetworkName"] == "CORP_VN_1200"

    def test_cc_virtual_network_names_redacts_when_enabled(self, tmp_path) -> None:
        """virtual_network_names pack redacts virtualNetworkName in anycast_gateway and
        virtual_network_to_fabric_site, preserving non-sensitive fields."""
        data = self._anycast_vn_data()
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["virtual_network_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())

        gw = sanitized["anycast_gateway"][0]["data"]
        assert gw[0]["virtualNetworkName"] == "VIRTUAL_NETWORK_NAMES-001"
        assert gw[1]["virtualNetworkName"] == "VIRTUAL_NETWORK_NAMES-002"
        # Non-sensitive fields preserved
        assert gw[0]["id"] == "00059b31-b7cb-44df-a3ea-73fe1792cd76"
        assert gw[0]["fabricId"] == "21874c44-380b-45f8-911c-b1b98fd44836"
        assert gw[0]["vlanId"] == 1110
        assert gw[0]["trafficType"] == "DATA"

        vn_site = sanitized["virtual_network_to_fabric_site"][0]["data"][0]
        assert vn_site["virtualNetworkName"] == "VIRTUAL_NETWORK_NAMES-001"

    def test_cc_vlan_names_redacts_when_enabled(self, tmp_path) -> None:
        """vlan_names pack redacts vlanName while preserving vlanId."""
        data = self._anycast_vn_data()
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["vlan_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())

        gw = sanitized["anycast_gateway"][0]["data"]
        assert gw[0]["vlanName"] == "VLAN_NAMES-001"
        assert gw[1]["vlanName"] == "VLAN_NAMES-002"
        assert gw[0]["vlanId"] == 1110
        assert gw[1]["vlanId"] == 903

    def test_cc_ip_pool_names_redacts_when_enabled(self, tmp_path) -> None:
        """ip_pool_names pack redacts ipPoolName and ip_pools[].data[].name, preserving ipPoolCidr."""
        data = self._anycast_vn_data()
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["ip_pool_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())

        gw = sanitized["anycast_gateway"][0]["data"]
        assert gw[0]["ipPoolName"] == "IP_POOL_NAMES-001"
        assert gw[1]["ipPoolName"] == "IP_POOL_NAMES-002"

        pool = sanitized["ip_pools"][0]["data"][0]
        assert pool["name"] == "IP_POOL_NAMES-001"
        # ipPoolCidr is handled by the always-on IP scanner (not this pack), which
        # anonymizes the address while preserving the prefix length/format.
        assert pool["ipPoolCidr"].endswith("/16")
        assert pool["id"] == "pool-001"

    def test_cc_security_group_names_redacts_when_enabled(self, tmp_path) -> None:
        """security_group_names pack redacts securityGroupName."""
        data = self._anycast_vn_data()
        input_file = tmp_path / "catalyst_center.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["security_group_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "catalyst_center.json").read_text())

        gw = sanitized["anycast_gateway"][0]["data"]
        assert gw[0]["securityGroupName"] == "SECURITY_GROUP_NAMES-001"
        # Non-sensitive fields preserved
        assert gw[0]["virtualNetworkName"] == "CORP_VN_1200"
        assert gw[0]["vlanId"] == 1110


def _cc_site_hierarchy_data() -> dict:
    """Fixture data covering Catalyst Center site hierarchy endpoints."""
    return {
        "area": [
            {
                "data": [
                    {
                        "id": "a5e44366-e8ef-4a76-80a3-b5aa1f558bf3",
                        "name": "US-East-Region",
                        "groupNameHierarchy": "Global/US/East",
                        "instanceTenantId": "645beb4a0308c414a4f1d65d",
                        "additionalInfo": [
                            {
                                "nameSpace": "Location",
                                "attributes": {
                                    "country": "United States",
                                    "address": "123 Main St, New York, NY",
                                    "type": "building",
                                    "latitude": "40.7128",
                                },
                            }
                        ],
                    }
                ],
                "endpoint": "/dna/intent/api/v1/topology/site-topology",
            }
        ],
        "building": [
            {
                "data": [
                    {
                        "id": "b1234567-abcd-ef01-2345-67890abcdef0",
                        "name": "NYC-HQ-Building",
                        "groupNameHierarchy": "Global/US/East/NYC-HQ",
                        "instanceTenantId": "645beb4a0308c414a4f1d65d",
                        "additionalInfo": [
                            {
                                "nameSpace": "Location",
                                "attributes": {
                                    "country": "United States",
                                    "address": "456 Corporate Blvd, New York, NY",
                                    "type": "building",
                                    "latitude": "40.7306",
                                },
                            }
                        ],
                    }
                ],
                "endpoint": "/dna/intent/api/v1/topology/site-topology",
            }
        ],
        "site": [
            {
                "data": [
                    {
                        "id": "fa33d01b-074d-42c7-be90-ddbae3b6f624",
                        "name": "Global",
                        "nameHierarchy": "Global/US/East/NYC-HQ/Floor-3",
                        "type": "global",
                    }
                ],
                "endpoint": "/dna/intent/api/v2/sites",
            }
        ],
        "ip_pool_reservation": [
            {
                "data": [
                    {
                        "id": "80d933af-be42-461d-bfdc-f29ffe33c0f9",
                        "groupName": "NYC-HQ-Floor3",
                        "siteHierarchy": "Global/US/East/NYC-HQ/Floor-3",
                        "ipPools": [
                            {
                                "ipPoolName": "MGMT-Pool-Floor3",
                                "totalIpAddressCount": 32,
                            }
                        ],
                    }
                ],
                "endpoint": "/dna/intent/api/v2/reserve-ip-subpool",
            }
        ],
        "site_settings": [
            {
                "data": [{"data": [{"value": [{"domainName": "corp.example.com"}]}]}],
                "endpoint": "/dna/intent/api/v1/site-settings",
            }
        ],
    }


@pytest.mark.unit
class TestCatalystCenterSiteHierarchyProfileRegistry:
    def test_cc_site_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        site_rules = [r for r in rules if r.category == "SITE_NAMES"]
        assert len(site_rules) > 0
        assert all(r.tier == "optional" for r in site_rules)

    def test_cc_physical_addresses_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        addr_rules = [r for r in rules if r.category == "PHYSICAL_ADDRESSES"]
        assert len(addr_rules) > 0
        assert all(r.tier == "optional" for r in addr_rules)

    def test_cc_domain_names_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        domain_rules = [r for r in rules if r.category == "DOMAIN_NAMES"]
        assert len(domain_rules) > 0
        assert all(r.tier == "optional" for r in domain_rules)


@pytest.mark.unit
class TestCatalystCenterSiteHierarchyIntegration:
    def test_cc_site_names_excluded_by_default(self, tmp_path) -> None:
        """Site hierarchy names are not redacted unless the site_names pack is enabled."""
        data = _cc_site_hierarchy_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        assert sanitized["area"][0]["data"][0]["name"] == "US-East-Region"
        assert sanitized["building"][0]["data"][0]["name"] == "NYC-HQ-Building"
        assert sanitized["site"][0]["data"][0]["name"] == "Global"
        assert (
            sanitized["site"][0]["data"][0]["nameHierarchy"]
            == "Global/US/East/NYC-HQ/Floor-3"
        )
        assert (
            sanitized["ip_pool_reservation"][0]["data"][0]["siteHierarchy"]
            == "Global/US/East/NYC-HQ/Floor-3"
        )
        assert (
            sanitized["ip_pool_reservation"][0]["data"][0]["groupName"]
            == "NYC-HQ-Floor3"
        )

    def test_cc_site_names_redacts_when_enabled(self, tmp_path) -> None:
        """Enabling the site_names pack redacts names and hierarchy fields."""
        data = _cc_site_hierarchy_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["site_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        area = sanitized["area"][0]["data"][0]
        building = sanitized["building"][0]["data"][0]
        site = sanitized["site"][0]["data"][0]
        pool = sanitized["ip_pool_reservation"][0]["data"][0]

        assert area["name"] == "SITE_NAMES-002"
        assert building["name"] == "SITE_NAMES-003"
        assert site["name"] == "SITE_NAMES-004"
        assert site["nameHierarchy"] == "SITE_NAMES-001"
        assert pool["siteHierarchy"] == "SITE_NAMES-001"
        assert pool["groupName"] == "SITE_NAMES-005"

        # Non-sensitive fields preserved
        assert area["id"] == "a5e44366-e8ef-4a76-80a3-b5aa1f558bf3"
        assert area["instanceTenantId"] == "645beb4a0308c414a4f1d65d"
        assert site["type"] == "global"
        assert pool["ipPools"][0]["totalIpAddressCount"] == 32

    def test_cc_site_names_redacts_scalar_matched_by_slice(self, tmp_path) -> None:
        """``$..siteNames[*]`` redacts a scalar siteNames value (issue #137).

        jsonpath_ng coerces the scalar into a temporary list, which previously
        caused the redaction to be written to that list and silently dropped.
        """
        data = {
            "network_profile": [
                {
                    "data": [
                        {"id": "prof-001", "siteNames": "Global/US/East/NYC-HQ"},
                        {
                            "id": "prof-002",
                            "siteNames": ["Global/EU/London", "Global/EU/Paris"],
                        },
                    ]
                }
            ],
            "wireless_profile": {"siteNames": "Global/APAC/Tokyo"},
        }
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["site_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        output = (output_dir / "cc.json").read_text()
        sanitized = json.loads(output)
        scalar_profile, list_profile = sanitized["network_profile"][0]["data"]
        token = re.compile(r"^SITE_NAMES-\d{3}$")

        assert isinstance(scalar_profile["siteNames"], str)
        assert token.match(scalar_profile["siteNames"])
        assert token.match(sanitized["wireless_profile"]["siteNames"])
        assert len(list_profile["siteNames"]) == 2
        assert all(token.match(name) for name in list_profile["siteNames"])
        for original in ("NYC-HQ", "London", "Paris", "Tokyo"):
            assert original not in output

        # Non-sensitive fields preserved
        assert scalar_profile["id"] == "prof-001"
        assert list_profile["id"] == "prof-002"

    def test_cc_physical_addresses_redacts_when_enabled(self, tmp_path) -> None:
        """Enabling the physical_addresses pack redacts street addresses and countries."""
        data = _cc_site_hierarchy_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["physical_addresses"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        area_attrs = sanitized["area"][0]["data"][0]["additionalInfo"][0]["attributes"]
        building_attrs = sanitized["building"][0]["data"][0]["additionalInfo"][0][
            "attributes"
        ]

        assert area_attrs["address"] == "PHYSICAL_ADDRESSES-001"
        assert area_attrs["country"] == "PHYSICAL_ADDRESSES-002"
        assert building_attrs["address"] == "PHYSICAL_ADDRESSES-003"
        assert building_attrs["country"] == "PHYSICAL_ADDRESSES-002"

        # Non-sensitive fields preserved
        assert (
            sanitized["area"][0]["data"][0]["additionalInfo"][0]["nameSpace"]
            == "Location"
        )
        assert area_attrs["type"] == "building"
        assert area_attrs["latitude"] == "40.7128"
        assert building_attrs["type"] == "building"
        assert building_attrs["latitude"] == "40.7306"


@pytest.mark.unit
class TestCatalystCenterLocationDataArrayValues:
    """siteNameHierarchy arrays in extended_templates must be redacted (#179)."""

    def test_cc_location_data_redacts_array_of_strings(self, tmp_path) -> None:
        """Enabling location_data pack redacts siteNameHierarchy arrays in networkProfileDetails."""
        data = {
            "extended_templates": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "networkProfileDetails": [
                                        {
                                            "siteNameHierarchy": [
                                                "Global/US/NYC-HQ",
                                                "Global/EU/London-DC",
                                            ],
                                            "profileType": "switching",
                                        }
                                    ],
                                    "id": "tmpl-np-001",
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/template",
                }
            ],
        }
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["location_data"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        np_details = sanitized["extended_templates"][0]["data"][0]["data"][0][
            "networkProfileDetails"
        ][0]
        assert np_details["siteNameHierarchy"] == [
            "LOCATION_DATA-001",
            "LOCATION_DATA-002",
        ]
        assert np_details["profileType"] == "switching"
        assert (
            sanitized["extended_templates"][0]["data"][0]["data"][0]["id"]
            == "tmpl-np-001"
        )

    def test_cc_location_data_excluded_by_default_for_arrays(self, tmp_path) -> None:
        """location_data pack is optional — array values must survive when not enabled."""
        data = {
            "extended_templates": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "networkProfileDetails": [
                                        {
                                            "siteNameHierarchy": [
                                                "Global/US/NYC-HQ",
                                                "Global/EU/London-DC",
                                            ],
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/template",
                }
            ],
        }
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        np_details = sanitized["extended_templates"][0]["data"][0]["data"][0][
            "networkProfileDetails"
        ][0]
        assert np_details["siteNameHierarchy"] == [
            "Global/US/NYC-HQ",
            "Global/EU/London-DC",
        ]

    def test_cc_location_data_redacts_scalar_and_array_together(self, tmp_path) -> None:
        """Both scalar and array siteNameHierarchy values are redacted in the same file."""
        data = {
            "fabric_authentication_profile": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "siteNameHierarchy": "Global/US/Building-A",
                                    "authenticationOrder": "dot1x",
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/business/sda/authentication-profile",
                }
            ],
            "extended_templates": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "networkProfileDetails": [
                                        {
                                            "siteNameHierarchy": [
                                                "Global/US/NYC-HQ",
                                                "Global/EU/London-DC",
                                            ],
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/template",
                }
            ],
        }
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["location_data"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        scalar_val = sanitized["fabric_authentication_profile"][0]["data"][0]["data"][
            0
        ]["siteNameHierarchy"]
        array_val = sanitized["extended_templates"][0]["data"][0]["data"][0][
            "networkProfileDetails"
        ][0]["siteNameHierarchy"]

        assert scalar_val == "LOCATION_DATA-001"
        assert array_val == ["LOCATION_DATA-002", "LOCATION_DATA-003"]
        assert (
            sanitized["fabric_authentication_profile"][0]["data"][0]["data"][0][
                "authenticationOrder"
            ]
            == "dot1x"
        )


@pytest.mark.unit
class TestCatalystCenterIPPoolContextPack:
    def test_cc_ip_pool_context_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        pool_rules = [r for r in rules if r.category == "IP_POOL_CONTEXT"]
        assert len(pool_rules) > 0
        assert all(r.tier == "optional" for r in pool_rules)

    def _ip_pool_data(self) -> dict:
        return {
            "ip_pool": [
                {
                    "data": [
                        {
                            "ipPoolName": "DC1-Management-Pool",
                            "ipPoolCidr": "10.10.0.0/16",
                            "id": "pool-uuid-001",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v2/ippool",
                }
            ],
            "ip_pool_reservation": [
                {
                    "data": [
                        {
                            "id": "res-uuid-001",
                            "groupName": "NYC-HQ-Floor3",
                            "siteHierarchy": "Global/US/East/NYC-HQ/Floor-3",
                            "ipPools": [
                                {
                                    "ipPoolName": "Floor3-Data-Pool",
                                    "totalIpAddressCount": 254,
                                    "usedIpAddressCount": 45,
                                }
                            ],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v2/reserve-ip-subpool",
                }
            ],
            "ip_pools": [
                {
                    "data": [
                        {
                            "id": "pool-uuid-002",
                            "name": "Campus-Guest-Pool",
                            "ipPoolCidr": "172.16.0.0/16",
                        }
                    ],
                    "endpoint": "/dna/intent/api/v2/ippool",
                }
            ],
            "lan_automation": [
                {
                    "data": [
                        {
                            "id": "lan-001",
                            "ipPools": [{"ipPoolName": "LAN-Auto-Pool-1"}],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/lan-automation/status",
                }
            ],
        }

    def test_cc_ip_pool_context_excluded_by_default(self, tmp_path) -> None:
        """IP pool context is optional tier - not applied unless enabled."""
        data = self._ip_pool_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        assert sanitized["ip_pool"][0]["data"][0]["ipPoolName"] == "DC1-Management-Pool"
        reservation = sanitized["ip_pool_reservation"][0]["data"][0]
        assert reservation["groupName"] == "NYC-HQ-Floor3"
        assert reservation["siteHierarchy"] == "Global/US/East/NYC-HQ/Floor-3"
        assert reservation["ipPools"][0]["ipPoolName"] == "Floor3-Data-Pool"
        assert sanitized["ip_pools"][0]["data"][0]["name"] == "Campus-Guest-Pool"
        assert (
            sanitized["lan_automation"][0]["data"][0]["ipPools"][0]["ipPoolName"]
            == "LAN-Auto-Pool-1"
        )

    def test_cc_ip_pool_context_redacts_when_enabled(self, tmp_path) -> None:
        """When enabled, all IP pool name/site fields are redacted while
        identifiers and usage counters are preserved."""
        data = self._ip_pool_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["ip_pool_context"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())

        ip_pool = sanitized["ip_pool"][0]["data"][0]
        assert ip_pool["ipPoolName"] == "IP_POOL_CONTEXT-001"
        # ipPoolCidr is remapped by the always-on IP scanner (independent of
        # this pack); only the pool name/site fields are this pack's concern.
        assert ip_pool["id"] == "pool-uuid-001"

        reservation = sanitized["ip_pool_reservation"][0]["data"][0]
        assert reservation["groupName"] == "IP_POOL_CONTEXT-002"
        assert reservation["siteHierarchy"] == "IP_POOL_CONTEXT-003"
        assert reservation["id"] == "res-uuid-001"
        reserved_pool = reservation["ipPools"][0]
        assert reserved_pool["ipPoolName"] == "IP_POOL_CONTEXT-004"
        assert reserved_pool["totalIpAddressCount"] == 254
        assert reserved_pool["usedIpAddressCount"] == 45

        ip_pools = sanitized["ip_pools"][0]["data"][0]
        assert ip_pools["name"] == "IP_POOL_CONTEXT-005"
        assert ip_pools["id"] == "pool-uuid-002"

        lan_pool = sanitized["lan_automation"][0]["data"][0]["ipPools"][0]
        assert lan_pool["ipPoolName"] == "IP_POOL_CONTEXT-006"


@pytest.mark.unit
class TestCatalystCenterTemplatePacks:
    def test_cc_template_content_pack_is_default_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        content_rules = [r for r in rules if r.category == "TEMPLATE_CONTENT"]
        assert len(content_rules) > 0
        assert all(r.tier == "default" for r in content_rules)

    def test_cc_template_authors_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        author_rules = [r for r in rules if r.category == "TEMPLATE_AUTHORS"]
        assert len(author_rules) > 0
        assert all(r.tier == "optional" for r in author_rules)

    def test_cc_template_metadata_pack_is_optional_tier(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        metadata_rules = [r for r in rules if r.category == "TEMPLATE_METADATA"]
        assert len(metadata_rules) > 0
        assert all(r.tier == "optional" for r in metadata_rules)

    @staticmethod
    def _template_data() -> dict:
        return {
            "template": [
                {
                    "data": [
                        {
                            "id": "tmpl-001",
                            "name": "Day0-Switch-Config",
                            "description": "Day zero provisioning for access switches",
                            "author": "netops-admin@example.com",
                            "templateContent": (
                                "hostname {{hostname}}\n"
                                "interface Vlan1\n"
                                " ip address {{mgmt_ip}} 255.255.255.0"
                            ),
                            "softwareType": "IOS-XE",
                            "tags": [{"name": "production"}, {"name": "campus"}],
                            "templateParams": [
                                {
                                    "parameterName": "hostname",
                                    "dataType": "STRING",
                                    "required": True,
                                }
                            ],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/template",
                }
            ],
            "project": [
                {
                    "data": [
                        {
                            "id": "proj-001",
                            "name": "Campus-Deployment-Project",
                            "description": "Templates for campus network deployment",
                            "templates": [
                                {"name": "Day0-Switch-Config"},
                                {"name": "Day1-QoS-Policy"},
                            ],
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/project",
                }
            ],
            "extended_templates": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "id": "ext-001",
                                    "name": "WLC-Provisioning",
                                    "description": "Wireless controller setup",
                                    "versionsInfo": [
                                        {
                                            "description": "Initial version",
                                            "author": "wireless-team@example.com",
                                            "version": "1",
                                        }
                                    ],
                                    "tags": [{"name": "wireless"}],
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/template",
                }
            ],
            "template_version": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "id": "ver-001",
                                    "name": "Day0-Switch-Config",
                                    "versionsInfo": [
                                        {
                                            "description": "Added QoS parameters",
                                            "author": "senior-eng@example.com",
                                            "version": "2",
                                        }
                                    ],
                                    "tags": [{"name": "production"}],
                                }
                            ]
                        }
                    ],
                    "endpoint": "/dna/intent/api/v1/template-programmer/template/version",
                }
            ],
        }

    def test_cc_template_content_redacted_by_default(self, tmp_path) -> None:
        """catalyst_center default-tier template_content pack redacts templateContent."""
        data = self._template_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        tmpl = sanitized["template"][0]["data"][0]
        assert tmpl["templateContent"] == "TEMPLATE_CONTENT-001"
        assert "{{hostname}}" not in json.dumps(sanitized)
        # Non-sensitive fields preserved
        assert tmpl["id"] == "tmpl-001"
        assert tmpl["softwareType"] == "IOS-XE"
        assert tmpl["templateParams"] == [
            {"parameterName": "hostname", "dataType": "STRING", "required": True}
        ]

    def test_cc_template_authors_excluded_by_default(self, tmp_path) -> None:
        """catalyst_center optional-tier template_authors pack is not applied by default."""
        data = self._template_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        tmpl = sanitized["template"][0]["data"][0]
        assert tmpl["author"] == "netops-admin@example.com"

    def test_cc_template_authors_redacts_when_enabled(self, tmp_path) -> None:
        """catalyst_center template_authors pack redacts author fields when enabled."""
        data = self._template_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["template_authors"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        raw = json.dumps(sanitized)
        assert "netops-admin@example.com" not in raw
        assert "wireless-team@example.com" not in raw
        assert "senior-eng@example.com" not in raw

        tmpl = sanitized["template"][0]["data"][0]
        assert tmpl["author"] == "TEMPLATE_AUTHORS-001"

        ext_versions_info = sanitized["extended_templates"][0]["data"][0]["data"][0][
            "versionsInfo"
        ][0]
        ver_versions_info = sanitized["template_version"][0]["data"][0]["data"][0][
            "versionsInfo"
        ][0]
        assert ext_versions_info["author"] == "TEMPLATE_AUTHORS-002"
        assert ver_versions_info["author"] == "TEMPLATE_AUTHORS-003"
        # Non-sensitive version field preserved
        assert ext_versions_info["version"] == "1"
        assert ver_versions_info["version"] == "2"

    def test_cc_template_metadata_redacts_when_enabled(self, tmp_path) -> None:
        """catalyst_center template_metadata pack redacts names/descriptions/tags when enabled."""
        data = self._template_data()
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["template_metadata"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        raw = json.dumps(sanitized)

        assert "Day0-Switch-Config" not in raw
        assert "Day1-QoS-Policy" not in raw
        assert "Day zero provisioning for access switches" not in raw
        assert "Campus-Deployment-Project" not in raw
        assert "Templates for campus network deployment" not in raw

        tmpl = sanitized["template"][0]["data"][0]
        proj = sanitized["project"][0]["data"][0]

        assert tmpl["name"] == "TEMPLATE_METADATA-001"
        assert tmpl["description"] == "TEMPLATE_METADATA-002"
        assert tmpl["tags"] == [
            {"name": "TEMPLATE_METADATA-003"},
            {"name": "TEMPLATE_METADATA-004"},
        ]
        assert proj["name"] == "TEMPLATE_METADATA-010"
        assert proj["description"] == "TEMPLATE_METADATA-011"
        assert proj["templates"] == [
            {"name": "TEMPLATE_METADATA-001"},
            {"name": "TEMPLATE_METADATA-012"},
        ]

        # Non-sensitive fields preserved
        assert tmpl["id"] == "tmpl-001"
        assert tmpl["softwareType"] == "IOS-XE"
        assert tmpl["templateParams"][0]["parameterName"] == "hostname"
        assert proj["id"] == "proj-001"


@pytest.mark.unit
class TestSdwanUrlListCoverage:
    """URL list entries across all known SD-WAN URL filter locations.

    See https://github.com/netascode/nac-sanitizer/issues/161.
    """

    def _sanitize(self, tmp_path, data: dict) -> dict:
        input_file = tmp_path / "sdwan.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["sdwan"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)
        return json.loads((output_dir / "sdwan.json").read_text())

    def test_allow_url_list_policy_object_entries_redacted(
        self, fixtures_dir, tmp_path
    ) -> None:
        """Regression test: allow_url_list_policy_object[*].data.entries[*].pattern."""
        data = json.loads((fixtures_dir / "sdwan_url_lists.json").read_text())
        sanitized = self._sanitize(tmp_path, data)

        allow_entries = sanitized["allow_url_list_policy_object"][0]["data"]["entries"]
        patterns = [e["pattern"] for e in allow_entries]
        assert "trusted.example.com" not in patterns
        assert "internal.example.org" not in patterns
        assert all(p.startswith("URL_FILTER_PATTERNS-") for p in patterns)
        # Name is not targeted by this path and should survive untouched.
        assert sanitized["allow_url_list_policy_object"][0]["data"]["name"] == (
            "ALLOW-URLS-01"
        )

    def test_block_url_list_policy_object_entries_redacted(
        self, fixtures_dir, tmp_path
    ) -> None:
        """Regression test: block_url_list_policy_object[*].data.entries[*].pattern.

        Covers the reported issue where entries such as meta.com, cnn.com,
        and nfl.com allegedly survived sanitization - verifies the [*]
        wildcard path actually matches every entry in the array, not just
        the first.
        """
        data = json.loads((fixtures_dir / "sdwan_url_lists.json").read_text())
        sanitized = self._sanitize(tmp_path, data)

        block_entries = sanitized["block_url_list_policy_object"][0]["data"]["entries"]
        patterns = [e["pattern"] for e in block_entries]
        assert "blocked.example.com" not in patterns
        assert "https://dangerous.example.net/" not in patterns
        assert len(patterns) == 2
        assert all(p.startswith("URL_FILTER_PATTERNS-") for p in patterns)

    def test_tls_ssl_profile_url_black_and_white_lists_redacted(
        self, fixtures_dir, tmp_path
    ) -> None:
        """New path: tls_ssl_profile_policy_definition filtered URL lists."""
        data = json.loads((fixtures_dir / "sdwan_url_lists.json").read_text())
        sanitized = self._sanitize(tmp_path, data)

        definition = sanitized["tls_ssl_profile_policy_definition"][0]["data"][
            "definition"
        ]
        black_entries = definition["filteredUrlBlackList"][0]["entries"]
        white_entries = definition["filteredUrlWhiteList"][0]["entries"]

        for entry in black_entries:
            assert entry["pattern"].startswith("URL_FILTER_PATTERNS-")
            assert entry["name"].startswith("URL_FILTER_PATTERNS-")
            assert "malware.example.com" != entry["pattern"]
            assert "phishing.example.net" != entry["pattern"]

        for entry in white_entries:
            assert entry["pattern"].startswith("URL_FILTER_PATTERNS-")
            assert entry["name"].startswith("URL_FILTER_PATTERNS-")
            assert entry["pattern"] != "safe.example.com"

        # Profile name itself is untouched by this pack.
        assert (
            sanitized["tls_ssl_profile_policy_definition"][0]["data"]["name"]
            == "TLS-PROFILE-01"
        )

    def test_policy_object_feature_profile_children_entries_redacted(
        self, fixtures_dir, tmp_path
    ) -> None:
        """New (safety-net) path: policy_object_feature_profile children entries.

        Reported by the user but not reproducible in lab data (children array
        was empty in available samples). This exercises the path against a
        synthetic fixture shaped to the reported convention.
        """
        data = json.loads((fixtures_dir / "sdwan_url_lists.json").read_text())
        sanitized = self._sanitize(tmp_path, data)

        child_entries = sanitized["policy_object_feature_profile"][0]["children"][0][
            "data"
        ]["payload"]["data"]["entries"]
        patterns = [e["pattern"] for e in child_entries]
        assert "urlfilter.example.com" not in patterns
        assert all(p.startswith("URL_FILTER_PATTERNS-") for p in patterns)

        # profileName/description belong to a different pack and are
        # untouched by url_filter_patterns.
        assert (
            sanitized["policy_object_feature_profile"][0]["data"]["profileName"]
            == "POLICY-PROFILE-01"
        )
        assert (
            sanitized["policy_object_feature_profile"][0]["data"]["description"]
            == "Test policy profile"
        )

    def test_non_url_fields_not_affected(self, fixtures_dir, tmp_path) -> None:
        """Fields outside the targeted URL paths should pass through untouched."""
        data = json.loads((fixtures_dir / "sdwan_url_lists.json").read_text())
        sanitized = self._sanitize(tmp_path, data)

        assert sanitized["block_url_list_policy_object"][0]["data"]["name"] == (
            "BLOCK-URLS-01"
        )
        assert sanitized["tls_ssl_profile_policy_definition"][0]["data"]["definition"][
            "filteredUrlBlackList"
        ][0]["entries"][0].get("pattern") != ("malware.example.com")
        # Non-entries structural keys stay intact.
        assert set(
            sanitized["tls_ssl_profile_policy_definition"][0]["data"][
                "definition"
            ].keys()
        ) == {"filteredUrlBlackList", "filteredUrlWhiteList"}


@pytest.mark.unit
class TestCatalystCenterManagementIpFQDN:
    """Issue #178: managementIpAddress containing an FQDN must be sanitized."""

    def _cc_data(self, mgmt_value: str) -> dict:
        return {
            "update_device_management_address": [
                {"data": [{"managementIpAddress": mgmt_value}]}
            ]
        }

    def test_fqdn_not_redacted_by_default(self, tmp_path) -> None:
        data = self._cc_data("switch01.corp.example.com")
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(profiles=["catalyst_center"])
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        assert (
            sanitized["update_device_management_address"][0]["data"][0][
                "managementIpAddress"
            ]
            == "switch01.corp.example.com"
        )

    def test_fqdn_redacted_when_device_names_enabled(self, tmp_path) -> None:
        data = self._cc_data("switch01.corp.example.com")
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["device_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        result = sanitized["update_device_management_address"][0]["data"][0][
            "managementIpAddress"
        ]
        assert "switch01" not in result
        assert "corp.example.com" not in result
        assert result == "DEVICE-001.redacted.local"

    def test_ip_address_preserved_by_ip_scanner(self, tmp_path) -> None:
        data = self._cc_data("10.50.1.1")
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))

        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=["device_names"]),
        )
        sanitizer = Sanitizer(config)
        output_dir = tmp_path / "output"
        sanitizer.run(input_file, output_dir)

        sanitized = json.loads((output_dir / "cc.json").read_text())
        result = sanitized["update_device_management_address"][0]["data"][0][
            "managementIpAddress"
        ]
        assert "10.50.1.1" not in result
        assert "DEVICE-" not in result


@pytest.mark.unit
class TestCatalystCenterLanAutomationHostNamePrefix:
    """Issue #191: lan_automation hostNamePrefix must be sanitized by device_names."""

    _PATH = "$.lan_automation[*].data[*].hostNamePrefix"

    def _cc_data(self, *entries: dict) -> dict:
        return {"lan_automation": [{"data": list(entries)}]}

    def _run(self, tmp_path, data: dict, packs: PackConfig | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        if packs is None:
            config = SanitizerConfig(profiles=["catalyst_center"])
        else:
            config = SanitizerConfig(profiles=["catalyst_center"], packs=packs)
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    def test_path_in_device_names_pack(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == self._PATH]
        assert len(matching) == 1
        assert matching[0].category == "DEVICE_NAMES"
        assert matching[0].strategy == "hostname_map"
        assert matching[0].tier == "optional"

    def test_not_redacted_by_default(self, tmp_path) -> None:
        data = self._cc_data({"hostNamePrefix": "BLDGA-SW-"})
        sanitized = self._run(tmp_path, data)
        entry = sanitized["lan_automation"][0]["data"][0]
        assert entry["hostNamePrefix"] == "BLDGA-SW-"

    @pytest.mark.parametrize("prefix", ["BLDGA-SW-", "BLDGA"])
    def test_redacted_when_device_names_enabled(self, tmp_path, prefix) -> None:
        data = self._cc_data({"hostNamePrefix": prefix, "discoveredDeviceList": []})
        sanitized = self._run(tmp_path, data, packs=PackConfig(enable=["device_names"]))
        result = sanitized["lan_automation"][0]["data"][0]["hostNamePrefix"]
        assert "BLDGA" not in result
        assert re.fullmatch(r"DEVICE-\d{3}", result)

    def test_distinct_prefixes_map_to_distinct_ids(self, tmp_path) -> None:
        data = self._cc_data(
            {"hostNamePrefix": "BLDGA-SW-"},
            {"hostNamePrefix": "BLDGA"},
            {"hostNamePrefix": "BLDGA-SW-"},
        )
        sanitized = self._run(tmp_path, data, packs=PackConfig(enable=["device_names"]))
        results = [e["hostNamePrefix"] for e in sanitized["lan_automation"][0]["data"]]
        assert results[0] != results[1]
        assert results[0] == results[2]

    def test_entries_without_prefix_sanitize_cleanly(self, tmp_path) -> None:
        data = self._cc_data(
            {"discoveredDeviceSiteNameHierarchy": "Global/Site-A"},
            {"hostNamePrefix": "BLDGA-SW-"},
        )
        sanitized = self._run(tmp_path, data, packs=PackConfig(enable=["device_names"]))
        entries = sanitized["lan_automation"][0]["data"]
        assert "hostNamePrefix" not in entries[0]
        assert entries[1]["hostNamePrefix"] != "BLDGA-SW-"


@pytest.mark.unit
class TestCatalystCenterLanAutomationSiteHierarchy:
    """Issue #190: lan_automation discoveredDeviceSiteNameHierarchy must be redacted."""

    HIERARCHY = "Global/US-East/Building-A/Floor2"
    PATH = "$.lan_automation[*].data[*].discoveredDeviceSiteNameHierarchy"

    def _cc_data(self) -> dict:
        return {
            "lan_automation": [
                {
                    "data": [
                        {
                            "discoveredDeviceSiteNameHierarchy": self.HIERARCHY,
                            "status": "COMPLETED",
                        }
                    ]
                }
            ],
            "site": [{"data": [{"nameHierarchy": self.HIERARCHY}]}],
        }

    def _run(self, tmp_path, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(self._cc_data()))
        packs = PackConfig(enable=enable) if enable else PackConfig()
        config = SanitizerConfig(profiles=["catalyst_center"], packs=packs)
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    def test_path_in_site_names_pack(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        site_rules = [r for r in rules if r.category == "SITE_NAMES"]
        assert self.PATH in {r.path for r in site_rules}
        assert all(r.tier == "optional" for r in site_rules)

    def test_not_redacted_by_default(self, tmp_path) -> None:
        sanitized = self._run(tmp_path)
        entry = sanitized["lan_automation"][0]["data"][0]
        assert entry["discoveredDeviceSiteNameHierarchy"] == self.HIERARCHY

    def test_redacted_when_site_names_enabled(self, tmp_path) -> None:
        sanitized = self._run(tmp_path, enable=["site_names"])
        entry = sanitized["lan_automation"][0]["data"][0]
        result = entry["discoveredDeviceSiteNameHierarchy"]
        assert "US-East" not in result
        assert "Building-A" not in result
        assert result.startswith("SITE_NAMES-")
        # Non-sensitive sibling fields preserved
        assert entry["status"] == "COMPLETED"

    def test_same_hierarchy_maps_to_same_token_as_name_hierarchy(
        self, tmp_path
    ) -> None:
        sanitized = self._run(tmp_path, enable=["site_names"])
        lan = sanitized["lan_automation"][0]["data"][0]
        site = sanitized["site"][0]["data"][0]
        assert lan["discoveredDeviceSiteNameHierarchy"] == site["nameHierarchy"]


@pytest.mark.unit
class TestCatalystCenterNetworkDevicesManagementAddress:
    """Issue #192: network_devices management address fields holding a hostname."""

    MGMT_IP_PATH = "$.network_devices[*].data[*].managementIpAddress"
    DNS_RESOLVED_PATH = "$.network_devices[*].data[*].dnsResolvedManagementAddress"
    FQDN = "access-sw-01.corp.example.com"
    IP = "10.1.1.1"
    SANITIZED_FQDN = "DEVICE-001.redacted.local"
    MGMT_FIELDS = ("managementIpAddress", "dnsResolvedManagementAddress")

    def _run(self, tmp_path, device: dict, packs: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps({"network_devices": [{"data": [device]}]}))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=packs or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        sanitized = json.loads((output_dir / "cc.json").read_text())
        return sanitized["network_devices"][0]["data"][0]

    def _device_names_paths(self) -> set[str]:
        rules = ProfileRegistry.load_rules("catalyst_center")
        return {r.path for r in rules if r.category == "DEVICE_NAMES"}

    def test_device_names_includes_management_ip_address_path(self) -> None:
        assert self.MGMT_IP_PATH in self._device_names_paths()

    def test_device_names_includes_dns_resolved_management_address_path(
        self,
    ) -> None:
        assert self.DNS_RESOLVED_PATH in self._device_names_paths()

    @pytest.mark.parametrize("field", MGMT_FIELDS)
    def test_fqdn_redacted_when_device_names_enabled(self, tmp_path, field) -> None:
        result = self._run(tmp_path, {field: self.FQDN}, ["device_names"])[field]
        assert "access-sw-01" not in result
        assert "corp.example.com" not in result
        assert result == self.SANITIZED_FQDN

    @pytest.mark.parametrize("field", MGMT_FIELDS)
    def test_fqdn_not_redacted_by_default(self, tmp_path, field) -> None:
        result = self._run(tmp_path, {field: self.FQDN})[field]
        assert result == self.FQDN

    @pytest.mark.parametrize("field", MGMT_FIELDS)
    def test_ip_value_handled_only_by_ip_scanner(self, tmp_path, field) -> None:
        result = self._run(tmp_path, {field: self.IP}, ["device_names"])[field]
        assert result != self.IP
        assert "DEVICE-" not in result
        assert "redacted.local" not in result

    def test_ip_value_sanitized_consistently_across_fields(self, tmp_path) -> None:
        device = dict.fromkeys(self.MGMT_FIELDS, self.IP)
        result = self._run(tmp_path, device, ["device_names"])
        assert result["managementIpAddress"] == result["dnsResolvedManagementAddress"]
        assert result["managementIpAddress"] != self.IP

    def test_fqdn_maps_consistently_with_hostname(self, tmp_path) -> None:
        device = {"hostname": self.FQDN, **dict.fromkeys(self.MGMT_FIELDS, self.FQDN)}
        result = self._run(tmp_path, device, ["hostnames", "device_names"])
        assert result["hostname"] == self.SANITIZED_FQDN
        assert result["managementIpAddress"] == result["hostname"]
        assert result["dnsResolvedManagementAddress"] == result["hostname"]

    def test_fqdn_shares_device_id_with_bare_hostname(self, tmp_path) -> None:
        device = {"hostname": "access-sw-01", "managementIpAddress": self.FQDN}
        result = self._run(tmp_path, device, ["hostnames", "device_names"])
        assert result["hostname"] == "DEVICE-001"
        assert result["managementIpAddress"] == self.SANITIZED_FQDN

    def test_empty_dns_resolved_address_passes_through(self, tmp_path) -> None:
        device = {
            "managementIpAddress": self.FQDN,
            "dnsResolvedManagementAddress": "",
        }
        result = self._run(tmp_path, device, ["device_names"])
        assert result["dnsResolvedManagementAddress"] == ""
        assert result["managementIpAddress"] == self.SANITIZED_FQDN


@pytest.mark.unit
class TestCatalystCenterNetworkDeviceLocation:
    """Issue #193: network_devices snmpLocation and locationName must be redacted."""

    SNMP_LOCATION_PATH = "$.network_devices[*].data[*].snmpLocation"
    LOCATION_NAME_PATH = "$.network_devices[*].data[*].locationName"
    HIERARCHY = "Global/US-East/Building-A/Floor2"
    DEFAULT_LOCATION = "default location"

    def _cc_data(self, devices: list[dict]) -> dict:
        return {"network_devices": [{"data": devices}]}

    def _sanitize(self, tmp_path, data: dict, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @pytest.mark.parametrize("path", [SNMP_LOCATION_PATH, LOCATION_NAME_PATH])
    def test_path_registered_in_site_names_pack(self, path: str) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == path]
        assert len(matching) == 1
        assert matching[0].category == "SITE_NAMES"
        assert matching[0].strategy == "token"
        assert matching[0].tier == "optional"

    def test_not_redacted_by_default(self, tmp_path) -> None:
        data = self._cc_data(
            [{"snmpLocation": self.HIERARCHY, "locationName": "Building-A-Floor2"}]
        )
        sanitized = self._sanitize(tmp_path, data)
        device = sanitized["network_devices"][0]["data"][0]
        assert device["snmpLocation"] == self.HIERARCHY
        assert device["locationName"] == "Building-A-Floor2"

    def test_redacted_when_site_names_enabled(self, tmp_path) -> None:
        data = self._cc_data(
            [
                {
                    "id": "dev-001",
                    "snmpLocation": self.HIERARCHY,
                    "locationName": "Building-A-Floor2",
                }
            ]
        )
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        device = sanitized["network_devices"][0]["data"][0]
        assert device["snmpLocation"].startswith("SITE_NAMES-")
        assert device["locationName"].startswith("SITE_NAMES-")
        assert device["snmpLocation"] != device["locationName"]
        assert device["id"] == "dev-001"

    def test_free_form_snmp_location_redacted(self, tmp_path) -> None:
        data = self._cc_data([{"snmpLocation": "Wiring closet 2B, north wing"}])
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        result = sanitized["network_devices"][0]["data"][0]["snmpLocation"]
        assert result.startswith("SITE_NAMES-")

    def test_default_location_placeholder_is_redacted(self, tmp_path) -> None:
        """The engine has no value allowlist, so the vendor default is tokenized."""
        data = self._cc_data([{"snmpLocation": self.DEFAULT_LOCATION}])
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        result = sanitized["network_devices"][0]["data"][0]["snmpLocation"]
        assert result != self.DEFAULT_LOCATION
        assert result.startswith("SITE_NAMES-")

    def test_empty_and_null_values_preserved(self, tmp_path) -> None:
        data = self._cc_data(
            [
                {"snmpLocation": "", "locationName": None},
                {"snmpLocation": None, "locationName": ""},
            ]
        )
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        devices = sanitized["network_devices"][0]["data"]
        assert devices[0]["snmpLocation"] == ""
        assert devices[0]["locationName"] is None
        assert devices[1]["snmpLocation"] is None
        assert devices[1]["locationName"] == ""

    def test_same_hierarchy_maps_to_same_token_as_name_hierarchy(
        self, tmp_path
    ) -> None:
        """A hierarchy in snmpLocation shares its token with other covered fields."""
        data = {
            "site": [{"data": [{"nameHierarchy": self.HIERARCHY}]}],
            "network_devices": [{"data": [{"snmpLocation": self.HIERARCHY}]}],
        }
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        site_token = sanitized["site"][0]["data"][0]["nameHierarchy"]
        snmp_token = sanitized["network_devices"][0]["data"][0]["snmpLocation"]
        assert site_token.startswith("SITE_NAMES-")
        assert snmp_token == site_token


@pytest.mark.unit
class TestCatalystCenterCredentials:
    """Issue #209: credential and secret fields must be redacted by default."""

    CATEGORY = "CREDENTIALS"
    PATHS = {
        "$..password",
        "$..enablePassword",
        "$..passwordList",
        "$..enablePasswordList",
        "$..readCommunity",
        "$..writeCommunity",
        "$..authPassword",
        "$..privacyPassword",
        "$..snmpAuthPassphrase",
        "$..snmpPrivPassphrase",
        "$..managementEnablePassword",
        "$..sharedSecret",
        "$..sshkey",
        "$..passphrase",
    }
    CLI_PASSWORD = "S3cr3t-Pass!"
    ENABLE_PASSWORD = "En4ble-Pass!"
    RO_COMMUNITY = "ro-community-01"
    RW_COMMUNITY = "rw-community-01"
    AUTH_PASSWORD = "Auth-Key-01"
    PRIVACY_PASSWORD = "Priv-Key-01"
    SHARED_SECRET = "radius-shared-01"
    ISE_PASSWORD = "Ise-Admin-Pass!"
    SSH_KEY = "ssh-ed25519 AAAAC3NzaExampleKeyOnly"
    NESTED_SECRET = "tacacs-shared-02"
    WIFI_PASSPHRASE = "Wifi-Passphrase-01"
    PASSPHRASE_TYPE = "ASCII"
    PASSPHRASE_UPDATE_TIME = "2026-01-01T00:00:00Z"

    def _fixture(self) -> dict:
        return {
            "credentials_cli": [
                {
                    "data": [
                        {
                            "cliCredential": [
                                {
                                    "username": "netops",
                                    "password": self.CLI_PASSWORD,
                                    "enablePassword": self.ENABLE_PASSWORD,
                                }
                            ],
                            "snmpV2cRead": [
                                {
                                    "description": "ro",
                                    "readCommunity": self.RO_COMMUNITY,
                                }
                            ],
                            "snmpV2cWrite": [
                                {
                                    "description": "rw",
                                    "writeCommunity": self.RW_COMMUNITY,
                                }
                            ],
                            "snmpV3": [
                                {
                                    "username": "snmpuser",
                                    "authPassword": self.AUTH_PASSWORD,
                                    "privacyPassword": self.PRIVACY_PASSWORD,
                                }
                            ],
                        }
                    ]
                }
            ],
            "authentication_policy_server": [
                {
                    "data": [
                        {
                            "sharedSecret": self.SHARED_SECRET,
                            "ciscoIseDtos": [
                                {
                                    "userName": "ccadmin",
                                    "password": self.ISE_PASSWORD,
                                    "sshkey": self.SSH_KEY,
                                }
                            ],
                        }
                    ]
                }
            ],
            "assign_credentials": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "key": "aaa.server",
                                    "value": [{"sharedSecret": self.NESTED_SECRET}],
                                }
                            ]
                        }
                    ]
                }
            ],
            "site": [
                {
                    "children": {
                        "wireless_ssid": [
                            [
                                {
                                    "data": [
                                        {
                                            "ssid": "corp-wifi",
                                            "passphrase": self.WIFI_PASSPHRASE,
                                            "passphraseType": self.PASSPHRASE_TYPE,
                                            "passphraseUpdateTime": (
                                                self.PASSPHRASE_UPDATE_TIME
                                            ),
                                            "isAuthKeyPSK": True,
                                        }
                                    ]
                                }
                            ]
                        ]
                    }
                }
            ],
        }

    def _sanitize(self, tmp_path, data: dict, disable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(disable=disable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @staticmethod
    def _cli(sanitized: dict) -> dict:
        return sanitized["credentials_cli"][0]["data"][0]

    @staticmethod
    def _ssid(sanitized: dict) -> dict:
        return sanitized["site"][0]["children"]["wireless_ssid"][0][0]["data"][0]

    def _secret_values(self, sanitized: dict) -> list:
        cli = self._cli(sanitized)
        aps = sanitized["authentication_policy_server"][0]["data"][0]
        nested = sanitized["assign_credentials"][0]["data"][0]["data"][0]
        return [
            cli["cliCredential"][0]["password"],
            cli["cliCredential"][0]["enablePassword"],
            cli["snmpV2cRead"][0]["readCommunity"],
            cli["snmpV2cWrite"][0]["writeCommunity"],
            cli["snmpV3"][0]["authPassword"],
            cli["snmpV3"][0]["privacyPassword"],
            aps["sharedSecret"],
            aps["ciscoIseDtos"][0]["password"],
            aps["ciscoIseDtos"][0]["sshkey"],
            nested["value"][0]["sharedSecret"],
            self._ssid(sanitized)["passphrase"],
        ]

    def _originals(self) -> list[str]:
        return [
            self.CLI_PASSWORD,
            self.ENABLE_PASSWORD,
            self.RO_COMMUNITY,
            self.RW_COMMUNITY,
            self.AUTH_PASSWORD,
            self.PRIVACY_PASSWORD,
            self.SHARED_SECRET,
            self.ISE_PASSWORD,
            self.SSH_KEY,
            self.NESTED_SECRET,
            self.WIFI_PASSPHRASE,
        ]

    def test_all_paths_registered_as_default_token_rules(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        cred_rules = [r for r in rules if r.category == self.CATEGORY]
        assert {r.path for r in cred_rules} == self.PATHS
        assert all(r.strategy == "token" for r in cred_rules)
        assert all(r.tier == "default" for r in cred_rules)

    def test_paths_not_claimed_by_another_pack(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        others = {r.path for r in rules if r.category != self.CATEGORY}
        assert not (others & self.PATHS)

    def test_redacted_by_default(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._fixture())
        values = self._secret_values(sanitized)
        for original, result in zip(self._originals(), values, strict=True):
            assert result != original
            assert result.startswith(f"{self.CATEGORY}-")
        assert len(set(values)) == len(values)
        serialized = json.dumps(sanitized)
        for original in self._originals():
            assert original not in serialized

    def test_non_secret_neighbors_preserved(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._fixture())
        assert self._cli(sanitized)["snmpV2cRead"][0]["description"] == "ro"
        assert self._ssid(sanitized)["ssid"] == "corp-wifi"

    def test_redacted_when_other_pack_disabled(self, tmp_path) -> None:
        sanitized = self._sanitize(
            tmp_path, self._fixture(), disable=["credential_descriptions"]
        )
        for result in self._secret_values(sanitized):
            assert result.startswith(f"{self.CATEGORY}-")

    def test_not_redacted_when_credentials_disabled(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._fixture(), disable=["credentials"])
        assert self._secret_values(sanitized) == self._originals()

    def test_similar_keys_untouched(self, tmp_path) -> None:
        ssid = self._ssid(self._sanitize(tmp_path, self._fixture()))
        assert ssid["passphraseType"] == self.PASSPHRASE_TYPE
        assert ssid["passphraseUpdateTime"] == self.PASSPHRASE_UPDATE_TIME
        assert ssid["isAuthKeyPSK"] is True

    def test_empty_and_null_values_preserved(self, tmp_path) -> None:
        data = {
            "credentials_cli": [
                {
                    "data": [
                        {
                            "cliCredential": [
                                {"password": "", "enablePassword": None},
                                {"password": None, "enablePassword": ""},
                            ],
                            "snmpV2cRead": [{"readCommunity": ""}],
                            "snmpV3": [{"authPassword": None, "privacyPassword": ""}],
                        }
                    ]
                }
            ],
            "authentication_policy_server": [
                {"data": [{"sharedSecret": None, "ciscoIseDtos": [{"sshkey": ""}]}]}
            ],
            "discovery": [{"data": [{"passwordList": [], "enablePasswordList": None}]}],
        }
        sanitized = self._sanitize(tmp_path, data)
        assert sanitized == data

    def test_password_lists_redacted(self, tmp_path) -> None:
        data = {
            "discovery": [
                {
                    "data": [
                        {
                            "passwordList": [self.CLI_PASSWORD, ""],
                            "enablePasswordList": [self.ENABLE_PASSWORD],
                        }
                    ]
                }
            ]
        }
        entry = self._sanitize(tmp_path, data)["discovery"][0]["data"][0]
        assert entry["passwordList"][0].startswith(f"{self.CATEGORY}-")
        assert entry["passwordList"][1] == ""
        assert entry["enablePasswordList"][0].startswith(f"{self.CATEGORY}-")

    def test_same_secret_maps_to_one_token(self, tmp_path) -> None:
        data = {
            "credentials_cli": [
                {"data": [{"cliCredential": [{"password": self.CLI_PASSWORD}]}]}
            ],
            "authentication_policy_server": [
                {"data": [{"ciscoIseDtos": [{"password": self.CLI_PASSWORD}]}]}
            ],
            "discovery": [{"data": [{"passwordList": [self.CLI_PASSWORD]}]}],
        }
        sanitized = self._sanitize(tmp_path, data)
        cli = sanitized["credentials_cli"][0]["data"][0]["cliCredential"][0]
        ise = sanitized["authentication_policy_server"][0]["data"][0]["ciscoIseDtos"][0]
        listed = sanitized["discovery"][0]["data"][0]["passwordList"][0]
        assert cli["password"].startswith(f"{self.CATEGORY}-")
        assert cli["password"] == ise["password"] == listed


@pytest.mark.unit
class TestCatalystCenterIseUserName:
    """Issue #202: ciscoIseDtos userName must be redacted by the usernames pack."""

    USERNAME_PATH = "$.authentication_policy_server[*].data[*].ciscoIseDtos[*].userName"
    USERNAME = "ccadmin"
    SUBSCRIBER_NAME = "pxgrid_client_A1B2C3D4"
    MASKED = "********"

    def _ise_dto(self, **overrides) -> dict:
        dto = {
            "description": "Primary PAN",
            "fqdn": "ise-pan-01.corp.example.com",
            "role": "PRIMARY",
            "type": "ISE",
            "trustState": "TRUSTED",
            "userName": self.USERNAME,
            "subscriberName": self.SUBSCRIBER_NAME,
        }
        dto.update(overrides)
        return dto

    def _cc_data(self, dtos: list[dict]) -> dict:
        return {"authentication_policy_server": [{"data": [{"ciscoIseDtos": dtos}]}]}

    def _sanitize(self, tmp_path, data: dict, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @staticmethod
    def _dtos(sanitized: dict) -> list[dict]:
        return sanitized["authentication_policy_server"][0]["data"][0]["ciscoIseDtos"]

    def test_path_registered_in_usernames_pack(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == self.USERNAME_PATH]
        assert len(matching) == 1
        assert matching[0].category == "USERNAMES"
        assert matching[0].strategy == "token"
        assert matching[0].tier == "optional"

    def test_not_redacted_by_default(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data([self._ise_dto()]))
        assert self._dtos(sanitized)[0]["userName"] == self.USERNAME

    def test_redacted_when_usernames_enabled(self, tmp_path) -> None:
        sanitized = self._sanitize(
            tmp_path, self._cc_data([self._ise_dto()]), enable=["usernames"]
        )
        dto = self._dtos(sanitized)[0]
        assert dto["userName"] == "USERNAMES-001"
        assert dto["role"] == "PRIMARY"
        assert dto["type"] == "ISE"
        assert dto["trustState"] == "TRUSTED"

    def test_subscriber_name_not_covered(self, tmp_path) -> None:
        """subscriberName is a generated pxGrid client ID and is left untouched."""
        sanitized = self._sanitize(
            tmp_path, self._cc_data([self._ise_dto()]), enable=["usernames"]
        )
        assert self._dtos(sanitized)[0]["subscriberName"] == self.SUBSCRIBER_NAME

    def test_multiple_ise_nodes_all_redacted(self, tmp_path) -> None:
        dtos = [
            self._ise_dto(userName="ccadmin"),
            self._ise_dto(role="SECONDARY", userName="ccadmin-backup"),
            self._ise_dto(role="PXGRID", userName="ccadmin"),
        ]
        sanitized = self._sanitize(tmp_path, self._cc_data(dtos), enable=["usernames"])
        result = [d["userName"] for d in self._dtos(sanitized)]
        assert result == ["USERNAMES-001", "USERNAMES-002", "USERNAMES-001"]

    def test_token_matches_lowercase_username_field(self, tmp_path) -> None:
        data = {
            "users": [{"data": [{"username": self.USERNAME}]}],
            **self._cc_data([self._ise_dto()]),
        }
        sanitized = self._sanitize(tmp_path, data, enable=["usernames"])
        user_token = sanitized["users"][0]["data"][0]["username"]
        ise_token = self._dtos(sanitized)[0]["userName"]
        assert user_token.startswith("USERNAMES-")
        assert ise_token == user_token

    @pytest.mark.parametrize("enable", [[], ["usernames"]])
    def test_password_and_sshkey_redacted_by_credentials_pack(
        self, tmp_path, enable
    ) -> None:
        dto = self._ise_dto(password=self.MASKED, sshkey=self.MASKED)
        sanitized = self._sanitize(tmp_path, self._cc_data([dto]), enable=enable)
        result = self._dtos(sanitized)[0]
        assert re.fullmatch(r"CREDENTIALS-\d{3}", result["password"])
        assert re.fullmatch(r"CREDENTIALS-\d{3}", result["sshkey"])


@pytest.mark.unit
class TestCatalystCenterInheritedSiteNames:
    """Issue #203: inheritedGroupName and inheritedSiteName must be redacted."""

    GROUP_PATH = "$..inheritedGroupName"
    SITE_PATH = "$..inheritedSiteName"
    SITE_NAME = "Building-A"
    PARENT_SITE_NAME = "US-East"
    TELEMETRY_KEYS = (
        "applicationVisibility",
        "snmpTraps",
        "syslogs",
        "wiredDataCollection",
        "wirelessTelemetry",
    )
    GROUP_PARENTS = ("assign_credentials", "network", "site_settings")
    # telemetry sub-objects + aaaClient + wireless_ssid
    SITE_PATH_LOCATIONS = len(TELEMETRY_KEYS) + 2

    def _cc_data(self, inherited: str | None = SITE_NAME) -> dict:
        """Collector-shaped data; ``site[*].children.<name>`` is a list of lists."""
        aaa_inherited = self.PARENT_SITE_NAME if inherited else inherited
        setting = {
            "key": "dns.server",
            "groupUuid": "11111111-1111-1111-1111-111111111111",
            "inheritedGroupUuid": "22222222-2222-2222-2222-222222222222",
            "inheritedGroupName": inherited,
        }
        data: dict = {
            parent: [{"data": [{"data": [dict(setting)]}]}]
            for parent in self.GROUP_PARENTS
        }
        telemetry = {
            key: {"enabled": True, "inheritedSiteName": inherited}
            for key in self.TELEMETRY_KEYS
        }
        aaa = {"aaaClient": {"serverType": "ISE", "inheritedSiteName": aaa_inherited}}
        ssid = {"ssid": "Corp", "inheritedSiteName": inherited}
        data["site"] = [
            {
                "data": [{"name": self.SITE_NAME}],
                "children": {
                    "telemetry_settings": [[{"data": [telemetry]}]],
                    "aaa_settings": [[{"data": [aaa]}]],
                    "wireless_ssid": [[{"data": [ssid]}]],
                },
            }
        ]
        return data

    def _sanitize(self, tmp_path, data: dict, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @staticmethod
    def _group_setting(sanitized: dict, parent: str) -> dict:
        return sanitized[parent][0]["data"][0]["data"][0]

    @staticmethod
    def _telemetry(sanitized: dict) -> dict:
        return sanitized["site"][0]["children"]["telemetry_settings"][0][0]["data"][0]

    @staticmethod
    def _aaa_client(sanitized: dict) -> dict:
        children = sanitized["site"][0]["children"]
        return children["aaa_settings"][0][0]["data"][0]["aaaClient"]

    @staticmethod
    def _ssid(sanitized: dict) -> dict:
        return sanitized["site"][0]["children"]["wireless_ssid"][0][0]["data"][0]

    @pytest.mark.parametrize("path", [GROUP_PATH, SITE_PATH])
    def test_path_registered_in_site_names_pack(self, path: str) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == path]
        assert len(matching) == 1
        assert matching[0].category == "SITE_NAMES"
        assert matching[0].strategy == "token"
        assert matching[0].tier == "optional"

    def test_recursive_descent_reaches_every_location(self) -> None:
        """``$..`` must descend through the list-of-lists under site children."""
        resolver = PathResolver()
        data = self._cc_data()
        group_matches = resolver.find_matches(self.GROUP_PATH, data)
        site_matches = resolver.find_matches(self.SITE_PATH, data)
        assert len(group_matches) == len(self.GROUP_PARENTS)
        assert len(site_matches) == self.SITE_PATH_LOCATIONS

    def test_not_redacted_by_default(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data())
        for parent in self.GROUP_PARENTS:
            setting = self._group_setting(sanitized, parent)
            assert setting["inheritedGroupName"] == self.SITE_NAME
        telemetry = self._telemetry(sanitized)
        assert telemetry["syslogs"]["inheritedSiteName"] == self.SITE_NAME
        aaa = self._aaa_client(sanitized)
        assert aaa["inheritedSiteName"] == self.PARENT_SITE_NAME

    @pytest.mark.parametrize("parent", GROUP_PARENTS)
    def test_inherited_group_name_redacted(self, tmp_path, parent: str) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["site_names"])
        setting = self._group_setting(sanitized, parent)
        assert setting["inheritedGroupName"].startswith("SITE_NAMES-")
        # Non-sensitive sibling fields preserved
        assert setting["key"] == "dns.server"
        assert setting["groupUuid"] == "11111111-1111-1111-1111-111111111111"

    @pytest.mark.parametrize("key", TELEMETRY_KEYS)
    def test_telemetry_inherited_site_name_redacted(self, tmp_path, key: str) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["site_names"])
        telemetry = self._telemetry(sanitized)
        assert telemetry[key]["inheritedSiteName"].startswith("SITE_NAMES-")
        assert telemetry[key]["enabled"] is True

    def test_aaa_client_inherited_site_name_redacted(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["site_names"])
        aaa = self._aaa_client(sanitized)
        assert aaa["inheritedSiteName"].startswith("SITE_NAMES-")
        assert aaa["serverType"] == "ISE"

    def test_wireless_ssid_inherited_site_name_redacted(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["site_names"])
        ssid = self._ssid(sanitized)
        assert ssid["inheritedSiteName"].startswith("SITE_NAMES-")
        assert ssid["ssid"] == "Corp"

    def test_same_name_maps_to_same_token_as_site_name(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["site_names"])
        site_token = sanitized["site"][0]["data"][0]["name"]
        assert site_token.startswith("SITE_NAMES-")
        for parent in self.GROUP_PARENTS:
            setting = self._group_setting(sanitized, parent)
            assert setting["inheritedGroupName"] == site_token
        telemetry = self._telemetry(sanitized)
        for key in self.TELEMETRY_KEYS:
            assert telemetry[key]["inheritedSiteName"] == site_token
        assert self._ssid(sanitized)["inheritedSiteName"] == site_token
        # A different site name gets a different token
        aaa_token = self._aaa_client(sanitized)["inheritedSiteName"]
        assert aaa_token.startswith("SITE_NAMES-")
        assert aaa_token != site_token

    @pytest.mark.parametrize("value", ["", None])
    def test_empty_and_null_pass_through(self, tmp_path, value) -> None:
        sanitized = self._sanitize(
            tmp_path, self._cc_data(inherited=value), enable=["site_names"]
        )
        for parent in self.GROUP_PARENTS:
            setting = self._group_setting(sanitized, parent)
            assert setting["inheritedGroupName"] == value
        telemetry = self._telemetry(sanitized)
        for key in self.TELEMETRY_KEYS:
            assert telemetry[key]["inheritedSiteName"] == value
        assert self._aaa_client(sanitized)["inheritedSiteName"] == value
        assert self._ssid(sanitized)["inheritedSiteName"] == value


@pytest.mark.unit
class TestCatalystCenterUpdateDeviceManagementAddressLocation:
    """Issue #199: update_device_management_address location fields are redacted."""

    SNMP_LOCATION_PATH = "$.update_device_management_address[*].data[*].snmpLocation"
    LOCATION_NAME_PATH = "$.update_device_management_address[*].data[*].locationName"
    SECTION = "update_device_management_address"
    HIERARCHY = "Global/US-East/Building-A/Floor2"
    LOCATION_NAME = "Building-A-Floor2"
    DEFAULT_LOCATION = "default location"

    def _cc_data(self, devices: list[dict]) -> dict:
        return {self.SECTION: [{"data": devices}]}

    def _sanitize(self, tmp_path, data: dict, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @pytest.mark.parametrize("path", [SNMP_LOCATION_PATH, LOCATION_NAME_PATH])
    def test_path_registered_in_site_names_pack(self, path: str) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == path]
        assert len(matching) == 1
        assert matching[0].category == "SITE_NAMES"
        assert matching[0].strategy == "token"
        assert matching[0].tier == "optional"

    def test_not_redacted_by_default(self, tmp_path) -> None:
        data = self._cc_data(
            [{"snmpLocation": self.HIERARCHY, "locationName": self.LOCATION_NAME}]
        )
        sanitized = self._sanitize(tmp_path, data)
        device = sanitized[self.SECTION][0]["data"][0]
        assert device["snmpLocation"] == self.HIERARCHY
        assert device["locationName"] == self.LOCATION_NAME

    def test_redacted_when_site_names_enabled(self, tmp_path) -> None:
        data = self._cc_data(
            [
                {
                    "id": "dev-001",
                    "snmpLocation": self.HIERARCHY,
                    "locationName": self.LOCATION_NAME,
                }
            ]
        )
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        device = sanitized[self.SECTION][0]["data"][0]
        assert device["snmpLocation"].startswith("SITE_NAMES-")
        assert device["locationName"].startswith("SITE_NAMES-")
        assert device["snmpLocation"] != device["locationName"]
        assert device["id"] == "dev-001"

    def test_default_location_placeholder_is_redacted(self, tmp_path) -> None:
        """The engine has no value allowlist, so the vendor default is tokenized."""
        data = self._cc_data([{"snmpLocation": self.DEFAULT_LOCATION}])
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        result = sanitized[self.SECTION][0]["data"][0]["snmpLocation"]
        assert result != self.DEFAULT_LOCATION
        assert result.startswith("SITE_NAMES-")

    def test_empty_and_null_values_preserved(self, tmp_path) -> None:
        data = self._cc_data(
            [
                {"snmpLocation": "", "locationName": None},
                {"snmpLocation": None, "locationName": ""},
            ]
        )
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        devices = sanitized[self.SECTION][0]["data"]
        assert devices[0]["snmpLocation"] == ""
        assert devices[0]["locationName"] is None
        assert devices[1]["snmpLocation"] is None
        assert devices[1]["locationName"] == ""

    def test_same_hierarchy_maps_to_same_token_as_network_devices(
        self, tmp_path
    ) -> None:
        """Both collector copies of a device share one token per hierarchy."""
        data = {
            "network_devices": [{"data": [{"snmpLocation": self.HIERARCHY}]}],
            self.SECTION: [{"data": [{"snmpLocation": self.HIERARCHY}]}],
        }
        sanitized = self._sanitize(tmp_path, data, enable=["site_names"])
        nd_token = sanitized["network_devices"][0]["data"][0]["snmpLocation"]
        udma_token = sanitized[self.SECTION][0]["data"][0]["snmpLocation"]
        assert nd_token.startswith("SITE_NAMES-")
        assert udma_token == nd_token


@pytest.mark.unit
class TestCatalystCenterTemplateProjectName:
    """Issue #200: template projectName fields must be redacted by template_metadata."""

    PROJECT_NAME = "ACME-Branch-Templates"
    PROJECT_ID = "3f2b8c1e-6a4d-4e2f-9b7a-1c5d8e9f0a12"
    PROJECT_NAME_PATHS = [
        "$.template[*].data[*].projectName",
        "$.template_version[*].data[*].data[*].projectName",
        "$.extended_templates[*].data[*].data[*].projectName",
        "$.project[*].data[*].templates[*].projectName",
    ]

    def _cc_data(self) -> dict:
        ref = {"projectName": self.PROJECT_NAME, "projectId": self.PROJECT_ID}
        return {
            "project": [
                {
                    "data": [
                        {
                            "id": self.PROJECT_ID,
                            "name": self.PROJECT_NAME,
                            "templates": [{"name": "branch-access-base", **ref}],
                        }
                    ]
                }
            ],
            "template": [{"data": [{"name": "branch-access-base", **ref}]}],
            "template_version": [
                {"data": [{"data": [{"name": "branch-access-base", **ref}]}]}
            ],
            "extended_templates": [
                {"data": [{"data": [{"name": "branch-access-base", **ref}]}]}
            ],
        }

    @staticmethod
    def _project_name_refs(sanitized: dict) -> list[dict]:
        """Return the four objects that carry a projectName, one per location."""
        return [
            sanitized["template"][0]["data"][0],
            sanitized["template_version"][0]["data"][0]["data"][0],
            sanitized["extended_templates"][0]["data"][0]["data"][0],
            sanitized["project"][0]["data"][0]["templates"][0],
        ]

    def _sanitize(self, tmp_path, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(self._cc_data()))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @pytest.mark.parametrize("path", PROJECT_NAME_PATHS)
    def test_path_registered_in_template_metadata_pack(self, path: str) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == path]
        assert len(matching) == 1
        assert matching[0].category == "TEMPLATE_METADATA"
        assert matching[0].strategy == "token"
        assert matching[0].tier == "optional"

    def test_not_redacted_by_default(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path)
        for obj in self._project_name_refs(sanitized):
            assert obj["projectName"] == self.PROJECT_NAME

    def test_redacted_at_every_location_when_enabled(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, enable=["template_metadata"])
        assert self.PROJECT_NAME not in json.dumps(sanitized)
        for obj in self._project_name_refs(sanitized):
            assert obj["projectName"].startswith("TEMPLATE_METADATA-")

    def test_same_token_as_project_name(self, tmp_path) -> None:
        """projectName shares its token with project[*].data[*].name."""
        sanitized = self._sanitize(tmp_path, enable=["template_metadata"])
        project_token = sanitized["project"][0]["data"][0]["name"]
        assert project_token.startswith("TEMPLATE_METADATA-")
        for obj in self._project_name_refs(sanitized):
            assert obj["projectName"] == project_token

    def test_project_id_preserved(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, enable=["template_metadata"])
        assert sanitized["project"][0]["data"][0]["id"] == self.PROJECT_ID
        for obj in self._project_name_refs(sanitized):
            assert obj["projectId"] == self.PROJECT_ID


@pytest.mark.unit
class TestCatalystCenterExtendedTemplateNetworkProfileName:
    """Issue #201: extended_templates networkProfileDetails profileName redaction."""

    PROFILE_NAME_PATH = (
        "$.extended_templates[*].data[*].data[*].networkProfileDetails[*].profileName"
    )
    PROFILE_UUID = "44444444-4444-4444-4444-444444444444"

    def _cc_data(self, network_profile_details: list[dict] | None) -> dict:
        return {
            "extended_templates": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "name": "branch-access-base",
                                    "networkProfileDetails": network_profile_details,
                                }
                            ]
                        }
                    ]
                }
            ]
        }

    def _profile(self, name: str, profile_type: str, uuid: str) -> dict:
        return {"profileName": name, "profileType": profile_type, "profileUuid": uuid}

    def _sanitize(self, tmp_path, data: dict, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @staticmethod
    def _template(sanitized: dict) -> dict:
        return sanitized["extended_templates"][0]["data"][0]["data"][0]

    def test_path_registered_in_template_metadata_pack(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        matching = [r for r in rules if r.path == self.PROFILE_NAME_PATH]
        assert len(matching) == 1
        assert matching[0].category == "TEMPLATE_METADATA"
        assert matching[0].strategy == "token"
        assert matching[0].tier == "optional"

    def test_not_redacted_by_default(self, tmp_path) -> None:
        data = self._cc_data(
            [self._profile("ACME-Branch-Switching", "switching", self.PROFILE_UUID)]
        )
        sanitized = self._sanitize(tmp_path, data)
        profile = self._template(sanitized)["networkProfileDetails"][0]
        assert profile["profileName"] == "ACME-Branch-Switching"

    def test_redacted_when_template_metadata_enabled(self, tmp_path) -> None:
        data = self._cc_data(
            [self._profile("ACME-Branch-Switching", "switching", self.PROFILE_UUID)]
        )
        sanitized = self._sanitize(tmp_path, data, enable=["template_metadata"])
        profile = self._template(sanitized)["networkProfileDetails"][0]
        assert profile["profileName"].startswith("TEMPLATE_METADATA-")
        assert profile["profileType"] == "switching"
        assert profile["profileUuid"] == self.PROFILE_UUID

    def test_multiple_profiles_all_redacted(self, tmp_path) -> None:
        data = self._cc_data(
            [
                self._profile("ACME-Branch-Switching", "switching", self.PROFILE_UUID),
                self._profile(
                    "ACME-Branch-Wireless",
                    "wireless",
                    "55555555-5555-5555-5555-555555555555",
                ),
            ]
        )
        sanitized = self._sanitize(tmp_path, data, enable=["template_metadata"])
        profiles = self._template(sanitized)["networkProfileDetails"]
        names = [p["profileName"] for p in profiles]
        assert all(n.startswith("TEMPLATE_METADATA-") for n in names)
        assert names[0] != names[1]
        assert [p["profileType"] for p in profiles] == ["switching", "wireless"]

    def test_null_network_profile_details_sanitizes(self, tmp_path) -> None:
        data = self._cc_data(None)
        sanitized = self._sanitize(tmp_path, data, enable=["template_metadata"])
        template = self._template(sanitized)
        assert template["networkProfileDetails"] is None
        assert template["name"].startswith("TEMPLATE_METADATA-")


@pytest.mark.unit
class TestCatalystCenterWirelessNames:
    """Issue #211: wireless SSID, WLAN/policy, wireless and RF profile names."""

    WIRELESS_NAMES = [
        "$.wireless_profile[*].data[*].wirelessProfileName",
        "$.wireless_profile[*].data[*].ssidDetails[*].ssidName",
        "$.wireless_profile[*].data[*].ssidDetails[*].wlanProfileName",
        "$.wireless_profile[*].data[*].ssidDetails[*].policyProfileName",
        "$.site[*].children.wireless_ssid[*][*].data[*].ssid",
        "$.site[*].children.wireless_ssid[*][*].data[*].profileName",
        "$.site[*].children.wireless_ssid[*][*].data[*].policyProfileName",
        "$.site[*].children.wireless_ssid[*][*].data[*].aclName",
        "$.site[*].children.wireless_ssid[*][*].data[*].portalName",
        "$.vlanToSsids[*].data[*].data[*].ssidDetails[*].name",
        "$.wireless_rf_profile[*].data[*].rfProfileName",
    ]
    TOKEN_PREFIX = "WIRELESS_NAMES-"
    SSID = "ACME-Corp"
    WLAN_PROFILE = "ACME-Corp_profile"
    POLICY_PROFILE = "ACME-Corp_policy"
    WIRELESS_PROFILE = "ACME-Campus-Wireless"
    RF_PROFILE = "ACME-HighDensity"
    VLAN_NAME = "ACME_WIFI_VLAN"

    def _cc_data(
        self,
        acl_name: str | None = "",
        portal_name: str | None = "",
        rf_profile_name: str = RF_PROFILE,
        default_rf_profile: bool = False,
    ) -> dict:
        return {
            "wireless_profile": [
                {
                    "data": [
                        {
                            "wirelessProfileName": self.WIRELESS_PROFILE,
                            "ssidDetails": [
                                {
                                    "ssidName": self.SSID,
                                    "wlanProfileName": self.WLAN_PROFILE,
                                    "policyProfileName": self.POLICY_PROFILE,
                                    "enableFabric": True,
                                    "flexConnect": {
                                        "enableFlexConnect": False,
                                        "localToVlan": None,
                                    },
                                    "interfaceName": "management",
                                }
                            ],
                        }
                    ]
                }
            ],
            "site": [
                {
                    "children": {
                        "wireless_ssid": [
                            [
                                {
                                    "data": [
                                        {
                                            "ssid": self.SSID,
                                            "profileName": self.WLAN_PROFILE,
                                            "policyProfileName": self.POLICY_PROFILE,
                                            "aclName": acl_name,
                                            "portalName": portal_name,
                                            "openSsid": "",
                                        }
                                    ]
                                }
                            ]
                        ]
                    }
                }
            ],
            "vlanToSsids": [
                {
                    "data": [
                        {
                            "data": [
                                {
                                    "vlanName": self.VLAN_NAME,
                                    "vlanId": 1021,
                                    "ssidDetails": [{"name": self.SSID}],
                                }
                            ]
                        }
                    ]
                }
            ],
            "wireless_rf_profile": [
                {
                    "data": [
                        {
                            "rfProfileName": rf_profile_name,
                            "defaultRfProfile": default_rf_profile,
                            "radioTypeAProperties": {"parentProfile": "CUSTOM"},
                            "radioTypeBProperties": {"parentProfile": "HIGH"},
                            "radioTypeCProperties": {"parentProfile": "TYPICAL"},
                        }
                    ]
                }
            ],
        }

    def _sanitize(self, tmp_path, data: dict, enable: list[str] | None = None) -> dict:
        input_file = tmp_path / "cc.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["catalyst_center"],
            packs=PackConfig(enable=enable or []),
        )
        output_dir = tmp_path / "output"
        Sanitizer(config).run(input_file, output_dir)
        return json.loads((output_dir / "cc.json").read_text())

    @staticmethod
    def _wireless_profile(sanitized: dict) -> dict:
        return sanitized["wireless_profile"][0]["data"][0]

    @staticmethod
    def _ssid_detail(sanitized: dict) -> dict:
        return sanitized["wireless_profile"][0]["data"][0]["ssidDetails"][0]

    @staticmethod
    def _site_ssid(sanitized: dict) -> dict:
        return sanitized["site"][0]["children"]["wireless_ssid"][0][0]["data"][0]

    @staticmethod
    def _vlan_entry(sanitized: dict) -> dict:
        return sanitized["vlanToSsids"][0]["data"][0]["data"][0]

    @staticmethod
    def _rf_profile(sanitized: dict) -> dict:
        return sanitized["wireless_rf_profile"][0]["data"][0]

    def _is_token(self, value: object) -> bool:
        return isinstance(value, str) and value.startswith(self.TOKEN_PREFIX)

    def test_paths_registered_in_wireless_names_pack(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        pack_rules = [r for r in rules if r.category == "WIRELESS_NAMES"]
        assert sorted(r.path for r in pack_rules) == sorted(self.WIRELESS_NAMES)
        for rule in pack_rules:
            assert rule.strategy == "token"
            assert rule.tier == "optional"

    def test_paths_not_claimed_by_other_packs(self) -> None:
        rules = ProfileRegistry.load_rules("catalyst_center")
        others = [
            r
            for r in rules
            if r.path in self.WIRELESS_NAMES and r.category != "WIRELESS_NAMES"
        ]
        assert others == []

    def test_every_path_matches_collector_shape(self) -> None:
        resolver = PathResolver()
        data = self._cc_data(acl_name="ACME-ACL", portal_name="ACME-Portal")
        for path in self.WIRELESS_NAMES:
            matches = resolver.find_matches(path, data)
            assert len(matches) == 1, path
            assert isinstance(matches[0].value, str), path
            assert matches[0].value, path

    def test_not_redacted_by_default(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data())
        assert self._wireless_profile(sanitized)["wirelessProfileName"] == (
            self.WIRELESS_PROFILE
        )
        assert self._ssid_detail(sanitized)["ssidName"] == self.SSID
        assert self._site_ssid(sanitized)["ssid"] == self.SSID
        assert self._site_ssid(sanitized)["profileName"] == self.WLAN_PROFILE
        assert self._vlan_entry(sanitized)["ssidDetails"][0]["name"] == self.SSID
        assert self._rf_profile(sanitized)["rfProfileName"] == self.RF_PROFILE

    def test_wireless_profile_redacted(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        assert self._is_token(self._wireless_profile(sanitized)["wirelessProfileName"])
        detail = self._ssid_detail(sanitized)
        for key in ("ssidName", "wlanProfileName", "policyProfileName"):
            assert self._is_token(detail[key]), key

    def test_site_wireless_ssid_redacted(self, tmp_path) -> None:
        data = self._cc_data(acl_name="ACME-ACL", portal_name="ACME-Portal")
        sanitized = self._sanitize(tmp_path, data, enable=["wireless_names"])
        site_ssid = self._site_ssid(sanitized)
        for key in (
            "ssid",
            "profileName",
            "policyProfileName",
            "aclName",
            "portalName",
        ):
            assert self._is_token(site_ssid[key]), key

    def test_vlan_to_ssids_name_redacted(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        assert self._is_token(self._vlan_entry(sanitized)["ssidDetails"][0]["name"])

    def test_rf_profile_name_redacted(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        assert self._is_token(self._rf_profile(sanitized)["rfProfileName"])

    def test_builtin_rf_profile_name_also_tokenized(self, tmp_path) -> None:
        data = self._cc_data(rf_profile_name="TYPICAL", default_rf_profile=True)
        sanitized = self._sanitize(tmp_path, data, enable=["wireless_names"])
        rf = self._rf_profile(sanitized)
        assert self._is_token(rf["rfProfileName"])
        assert rf["defaultRfProfile"] is True

    def test_ssid_token_consistent_across_locations(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        tokens = {
            self._ssid_detail(sanitized)["ssidName"],
            self._site_ssid(sanitized)["ssid"],
            self._vlan_entry(sanitized)["ssidDetails"][0]["name"],
        }
        assert len(tokens) == 1
        assert self._is_token(tokens.pop())

    def test_wlan_and_policy_profile_tokens_consistent(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        detail = self._ssid_detail(sanitized)
        site_ssid = self._site_ssid(sanitized)
        assert detail["wlanProfileName"] == site_ssid["profileName"]
        assert detail["policyProfileName"] == site_ssid["policyProfileName"]
        assert detail["wlanProfileName"] != detail["policyProfileName"]
        assert detail["wlanProfileName"] != detail["ssidName"]

    def test_shared_wlan_and_policy_name_share_token(self, tmp_path) -> None:
        data = self._cc_data()
        data["wireless_profile"][0]["data"][0]["ssidDetails"][0][
            "policyProfileName"
        ] = self.WLAN_PROFILE
        sanitized = self._sanitize(tmp_path, data, enable=["wireless_names"])
        detail = self._ssid_detail(sanitized)
        assert detail["wlanProfileName"] == detail["policyProfileName"]

    def test_enum_and_boolean_fields_untouched(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        detail = self._ssid_detail(sanitized)
        assert detail["enableFabric"] is True
        assert detail["flexConnect"] == {
            "enableFlexConnect": False,
            "localToVlan": None,
        }
        assert detail["interfaceName"] == "management"
        assert self._site_ssid(sanitized)["openSsid"] == ""
        assert self._vlan_entry(sanitized)["vlanId"] == 1021
        rf = self._rf_profile(sanitized)
        assert rf["defaultRfProfile"] is False
        assert rf["radioTypeAProperties"]["parentProfile"] == "CUSTOM"
        assert rf["radioTypeBProperties"]["parentProfile"] == "HIGH"
        assert rf["radioTypeCProperties"]["parentProfile"] == "TYPICAL"

    def test_empty_strings_pass_through(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        site_ssid = self._site_ssid(sanitized)
        assert site_ssid["aclName"] == ""
        assert site_ssid["portalName"] == ""

    def test_nulls_pass_through(self, tmp_path) -> None:
        data = self._cc_data(acl_name=None, portal_name=None)
        sanitized = self._sanitize(tmp_path, data, enable=["wireless_names"])
        site_ssid = self._site_ssid(sanitized)
        assert site_ssid["aclName"] is None
        assert site_ssid["portalName"] is None
        assert self._is_token(site_ssid["ssid"])

    def test_vlan_name_not_claimed_by_wireless_names(self, tmp_path) -> None:
        sanitized = self._sanitize(tmp_path, self._cc_data(), enable=["wireless_names"])
        assert self._vlan_entry(sanitized)["vlanName"] == self.VLAN_NAME

    def test_vlan_name_tokenized_by_vlan_names_pack(self, tmp_path) -> None:
        sanitized = self._sanitize(
            tmp_path, self._cc_data(), enable=["wireless_names", "vlan_names"]
        )
        entry = self._vlan_entry(sanitized)
        assert entry["vlanName"].startswith("VLAN_NAMES-")
        assert self._is_token(entry["ssidDetails"][0]["name"])
