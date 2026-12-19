# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2025 Christopher Hart

"""Sanitized ISE names must stay valid for the ISE fields they replace.

The character classes and length limits below are what ISE enforces on a name,
found by creating objects with every ASCII punctuation character, spaces,
non-ASCII letters and a range of lengths. Where the ISE as Code data model is
stricter than ISE, the stricter rule is used, because the sanitized export is
meant to pass the data model.
"""

import json
import re

import pytest

from nac_sanitizer.config.models import PackConfig, SanitizerConfig
from nac_sanitizer.engine.strategies import StrategyRegistry, TokenStrategy
from nac_sanitizer.sanitizer import Sanitizer

PACKS = [
    "tacacs_profiles",
    "policy_names",
    "identity_source_sequences",
    "identity_sources",
    "endpoint_identities",
    "device_admin_authz_refs",
    "network_access_authz_refs",
]

# Original names chosen to be hostile: spaces, dots, hyphens, mixed case.
TACACS_PROFILE = "Shell Profile.A-1"
TACACS_PROTOCOL = "Corp TACACS.v2-prod"
SEQUENCE = "Corp-Seq.1"
CERT_PROFILE = "Corp Cert.Profile-1"
GROUPS = ["Cameras 2.0", "Printer-Group", "Badge.Readers v3"]

# field -> (regex of allowed names, maximum length)
RULES = {
    "tacacs_profile": (r"[A-Za-z0-9_ ]+", 64),
    "allowed_protocols_tacacs": (r"[A-Za-z0-9_ ]+", 32),
    "identity_source_sequence": (r"[A-Za-z0-9_]+", 32),
    "endpoint_identity_group": (r"[A-Za-z0-9_\-]+", 150),
}


def _export() -> dict:
    return {
        "tacacs_profile": [{"data": {"name": TACACS_PROFILE, "description": "d"}}],
        "allowed_protocols_tacacs": [{"data": {"name": TACACS_PROTOCOL}}],
        "identity_source_sequence": [
            {
                "data": {
                    "name": SEQUENCE,
                    "description": "d",
                    "idSeqItem": [{"idstore": "Corp AD"}],
                    "certificateAuthenticationProfile": CERT_PROFILE,
                }
            }
        ],
        "certificate_authentication_profile": [{"data": {"name": CERT_PROFILE}}],
        "device_admin_policy_set": [
            {"data": {"name": "Admin Set", "serviceName": TACACS_PROTOCOL}}
        ],
        "endpoint_identity_group": [{"data": {"name": n}} for n in GROUPS],
        "device_admin_authorization_rule": [
            {"data": {"profile": TACACS_PROFILE, "commands": []}}
        ],
        "network_access_authentication_rule": [
            {"data": {"identitySourceName": SEQUENCE}}
        ],
    }


@pytest.fixture
def sanitized(tmp_path) -> dict:
    input_file = tmp_path / "ise.json"
    input_file.write_text(json.dumps(_export()))
    config = SanitizerConfig(profiles=["ise"], packs=PackConfig(enable=PACKS))
    output_dir = tmp_path / "out"
    Sanitizer(config).run(input_file, output_dir)
    return json.loads((output_dir / "ise.json").read_text())


@pytest.mark.unit
class TestIseNamesStayValid:
    @pytest.mark.parametrize("field", sorted(RULES))
    def test_sanitized_names_fit_the_allowed_characters(
        self, sanitized: dict, field: str
    ) -> None:
        pattern, max_length = RULES[field]
        names = [item["data"]["name"] for item in sanitized[field]]
        assert names
        for name in names:
            assert re.fullmatch(pattern, name), f"{field}: {name!r}"
            assert len(name) <= max_length, f"{field}: {name!r}"

    @pytest.mark.parametrize("field", sorted(RULES))
    def test_names_are_actually_replaced(self, sanitized: dict, field: str) -> None:
        originals = {
            "tacacs_profile": [TACACS_PROFILE],
            "allowed_protocols_tacacs": [TACACS_PROTOCOL],
            "identity_source_sequence": [SEQUENCE],
            "endpoint_identity_group": GROUPS,
        }[field]
        names = [item["data"]["name"] for item in sanitized[field]]
        assert not set(names) & set(originals)

    def test_endpoint_group_tokens_are_distinct(self, sanitized: dict) -> None:
        names = [i["data"]["name"] for i in sanitized["endpoint_identity_group"]]
        assert len(set(names)) == len(GROUPS)


@pytest.mark.unit
class TestReferencesStayConsistent:
    def test_authorization_rule_profile_matches_profile_name(
        self, sanitized: dict
    ) -> None:
        profile = sanitized["tacacs_profile"][0]["data"]["name"]
        rule = sanitized["device_admin_authorization_rule"][0]["data"]["profile"]
        assert rule == profile

    def test_identity_source_name_matches_sequence_name(self, sanitized: dict) -> None:
        sequence = sanitized["identity_source_sequence"][0]["data"]["name"]
        ref = sanitized["network_access_authentication_rule"][0]["data"][
            "identitySourceName"
        ]
        assert ref == sequence

    def test_reference_to_a_profile_missing_from_the_export_stays_valid(
        self, tmp_path
    ) -> None:
        """A rule can name a built-in profile that the export does not list.

        The reference is then the first sighting of the name, so its own
        strategy decides the token's shape.
        """
        data = {
            "device_admin_authorization_rule": [
                {"data": {"profile": "Deny All.Shell-Profile", "commands": []}}
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["ise"], packs=PackConfig(enable=["device_admin_authz_refs"])
        )
        Sanitizer(config).run(input_file, tmp_path / "out")
        out = json.loads((tmp_path / "out" / "ise.json").read_text())
        ref = out["device_admin_authorization_rule"][0]["data"]["profile"]
        assert ref != "Deny All.Shell-Profile"
        assert re.fullmatch(RULES["tacacs_profile"][0], ref), ref

    def test_policy_set_service_name_matches_allowed_protocol_name(
        self, sanitized: dict
    ) -> None:
        protocol = sanitized["allowed_protocols_tacacs"][0]["data"]["name"]
        service = sanitized["device_admin_policy_set"][0]["data"]["serviceName"]
        assert service == protocol
        assert service != TACACS_PROTOCOL

    def test_sequence_certificate_profile_matches_profile_name(
        self, sanitized: dict
    ) -> None:
        profile = sanitized["certificate_authentication_profile"][0]["data"]["name"]
        seq = sanitized["identity_source_sequence"][0]["data"]
        assert seq["certificateAuthenticationProfile"] == profile
        assert profile != CERT_PROFILE

    def test_network_access_service_name_matches_allowed_protocol_name(
        self, tmp_path
    ) -> None:
        data = {
            "allowed_protocols": [{"data": {"name": "Corp.Wired Access-1"}}],
            "network_access_policy_set": [
                {"data": {"name": "Set", "serviceName": "Corp.Wired Access-1"}}
            ],
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["ise"], packs=PackConfig(enable=["policy_names"])
        )
        Sanitizer(config).run(input_file, tmp_path / "out")
        out = json.loads((tmp_path / "out" / "ise.json").read_text())
        protocol = out["allowed_protocols"][0]["data"]["name"]
        service = out["network_access_policy_set"][0]["data"]["serviceName"]
        assert service == protocol
        assert service != "Corp.Wired Access-1"

    def test_service_name_missing_from_the_export_stays_valid(self, tmp_path) -> None:
        """A policy set can name an allowed protocol the export does not list."""
        data = {
            "device_admin_policy_set": [
                {"data": {"name": "Set", "serviceName": "Built-in.Service Name"}}
            ]
        }
        input_file = tmp_path / "ise.json"
        input_file.write_text(json.dumps(data))
        config = SanitizerConfig(
            profiles=["ise"], packs=PackConfig(enable=["policy_names"])
        )
        Sanitizer(config).run(input_file, tmp_path / "out")
        out = json.loads((tmp_path / "out" / "ise.json").read_text())
        ref = out["device_admin_policy_set"][0]["data"]["serviceName"]
        assert ref != "Built-in.Service Name"
        assert re.fullmatch(RULES["allowed_protocols_tacacs"][0], ref), ref


@pytest.mark.unit
class TestSafeTokenStrategy:
    def test_uses_underscore(self) -> None:
        assert StrategyRegistry().apply("safe_token", "x", "NAME") == "NAME_001"

    def test_token_still_uses_hyphen(self) -> None:
        assert StrategyRegistry().apply("token", "x", "NAME") == "NAME-001"

    def test_shares_counters_with_token(self) -> None:
        r = StrategyRegistry()
        assert r.apply("token", "a", "NAME") == "NAME-001"
        assert r.apply("safe_token", "b", "NAME") == "NAME_002"
        assert r.apply("token", "c", "NAME") == "NAME-003"

    @pytest.mark.parametrize("first", ["token", "safe_token"])
    def test_same_value_gets_the_same_token_from_either_strategy(
        self, first: str
    ) -> None:
        r = StrategyRegistry()
        second = "safe_token" if first == "token" else "token"
        assert r.apply(first, "same", "NAME") == r.apply(second, "same", "NAME")

    def test_with_separator_does_not_change_the_original(self) -> None:
        token = TokenStrategy()
        token.with_separator("_")
        assert token.redact("x", "NAME") == "NAME-001"


@pytest.mark.unit
def test_update_ranks_profile_reference_stays_valid(tmp_path) -> None:
    data = {
        "device_admin_authorization_rule_update_ranks": [
            {"data": {"profile": "Deny All.Shell-Profile", "commands": []}}
        ]
    }
    input_file = tmp_path / "ise.json"
    input_file.write_text(json.dumps(data))
    config = SanitizerConfig(
        profiles=["ise"], packs=PackConfig(enable=["device_admin_authz_refs"])
    )
    Sanitizer(config).run(input_file, tmp_path / "out")
    out = json.loads((tmp_path / "out" / "ise.json").read_text())
    ref = out["device_admin_authorization_rule_update_ranks"][0]["data"]["profile"]
    assert re.fullmatch(RULES["tacacs_profile"][0], ref), ref


def _run(tmp_path, data: dict, packs: list[str]) -> dict:
    input_file = tmp_path / "ise.json"
    input_file.write_text(json.dumps(data))
    config = SanitizerConfig(profiles=["ise"], packs=PackConfig(enable=packs))
    Sanitizer(config).run(input_file, tmp_path / "out")
    return json.loads((tmp_path / "out" / "ise.json").read_text())


BUILTIN_STORES = [
    "Internal Users",
    "Guest Users",
    "Internal Endpoints",
    "All_AD_Join_Points",
    "All_User_ID_Stores",
    "Certificate_Request_Sequence",
    "Guest_Portal_Sequence",
    "MyDevices_Portal_Sequence",
    "Sponsor_Portal_Sequence",
    "Preloaded_Certificate_Profile",
    "DenyAccess",
]


@pytest.mark.unit
class TestReferencesResolve:
    """Every reference must point at a defined object or at a built-in."""

    def test_identity_store_references_resolve(self, tmp_path) -> None:
        data = {
            "active_directory_join_point": [{"data": {"name": "Corp AD.example"}}],
            "identity_source_sequence": [
                {
                    "data": {
                        "name": "Seq1",
                        "idSeqItem": [
                            {"idstore": s, "order": i}
                            for i, s in enumerate([*BUILTIN_STORES, "Corp AD.example"])
                        ],
                    }
                }
            ],
            "network_access_authentication_rule": [
                {"data": {"identitySourceName": s}}
                for s in [*BUILTIN_STORES, "Corp AD.example"]
            ],
        }
        out = _run(
            tmp_path,
            data,
            [
                "identity_source_sequences",
                "active_directory_groups",
                "network_access_authz_refs",
            ],
        )
        defined = {o["data"]["name"] for o in out["active_directory_join_point"]}
        assert defined and "Corp AD.example" not in defined
        refs = [
            i["idstore"]
            for i in out["identity_source_sequence"][0]["data"]["idSeqItem"]
        ] + [
            r["data"]["identitySourceName"]
            for r in out["network_access_authentication_rule"]
        ]
        assert len(refs) == 2 * (len(BUILTIN_STORES) + 1)
        for ref in refs:
            assert ref in BUILTIN_STORES or ref in defined, ref
        # the built-ins were kept, not just coincidentally matched
        assert refs[: len(BUILTIN_STORES)] == BUILTIN_STORES

    def test_downloadable_acl_references_resolve(self, tmp_path) -> None:
        data = {
            "downloadable_acl": [{"data": {"name": "dACL_Corp.Users"}}],
            "authorization_profile": [
                {
                    "data": {
                        "name": "Prof",
                        "daclName": "dACL_Corp.Users",
                        "ipv6DaclName": "dACL_Corp.Users",
                    }
                }
            ],
        }
        out = _run(tmp_path, data, ["downloadable_acl_names"])
        acl = out["downloadable_acl"][0]["data"]["name"]
        prof = out["authorization_profile"][0]["data"]
        assert acl != "dACL_Corp.Users"
        assert prof["daclName"] == acl
        assert prof["ipv6DaclName"] == acl

    @pytest.mark.parametrize(
        "key",
        [
            "device_admin_authorization_exception_rule",
            "device_admin_authorization_exception_rule_update_ranks",
            "device_admin_authorization_global_exception_rule",
            "device_admin_authorization_global_exception_rule_update_ranks",
        ],
    )
    def test_device_admin_exception_rule_references_resolve(
        self, tmp_path, key: str
    ) -> None:
        data = {
            "tacacs_profile": [{"data": {"name": TACACS_PROFILE}}],
            "tacacs_command_set": [{"data": {"name": "Cmd Set.1"}}],
            key: [{"data": {"profile": TACACS_PROFILE, "commands": ["Cmd Set.1"]}}],
        }
        out = _run(tmp_path, data, ["tacacs_profiles", "device_admin_authz_refs"])
        rule = out[key][0]["data"]
        assert rule["profile"] == out["tacacs_profile"][0]["data"]["name"]
        assert rule["profile"] != TACACS_PROFILE
        assert re.fullmatch(RULES["tacacs_profile"][0], rule["profile"])
        assert rule["commands"] == [out["tacacs_command_set"][0]["data"]["name"]]
        assert rule["commands"] != ["Cmd Set.1"]

    @pytest.mark.parametrize(
        "key",
        [
            "network_access_authorization_exception_rule",
            "network_access_authorization_exception_rule_update_ranks",
            "network_access_authorization_global_exception_rule",
            "network_access_authorization_global_exception_rule_update_ranks",
        ],
    )
    def test_network_access_exception_rule_references_resolve(
        self, tmp_path, key: str
    ) -> None:
        data = {
            "authorization_profile": [{"data": {"name": "Corp Profile"}}],
            "trustsec_security_group": [{"data": {"name": "Corp_SGT"}}],
            key: [{"data": {"profile": ["Corp Profile"], "securityGroup": "Corp_SGT"}}],
        }
        out = _run(
            tmp_path,
            data,
            ["authorization_profiles", "security_groups", "network_access_authz_refs"],
        )
        rule = out[key][0]["data"]
        assert rule["profile"] == [out["authorization_profile"][0]["data"]["name"]]
        assert rule["profile"] != ["Corp Profile"]
        assert (
            rule["securityGroup"] == out["trustsec_security_group"][0]["data"]["name"]
        )
        assert rule["securityGroup"] != "Corp_SGT"


@pytest.mark.unit
class TestBuiltInObjectsKeepTheirNames:
    """Objects ISE ships with carry no customer data and are referred to by name."""

    def test_builtin_downloadable_acls_stay_resolvable(self, tmp_path) -> None:
        builtin = [
            "DENY_ALL_IPV4_TRAFFIC",
            "DENY_ALL_IPV6_TRAFFIC",
            "PERMIT_ALL_IPV4_TRAFFIC",
            "PERMIT_ALL_IPV6_TRAFFIC",
        ]
        data = {
            "downloadable_acl": [
                {"data": {"name": n}} for n in [*builtin, "dACL_Corp"]
            ],
            "authorization_profile": [
                {"data": {"name": "P", "daclName": "PERMIT_ALL_IPV4_TRAFFIC"}},
                {"data": {"name": "Q", "daclName": "dACL_Corp"}},
            ],
        }
        out = _run(tmp_path, data, ["downloadable_acl_names"])
        names = [o["data"]["name"] for o in out["downloadable_acl"]]
        assert names[:4] == builtin
        assert names[4] != "dACL_Corp"
        refs = [o["data"]["daclName"] for o in out["authorization_profile"]]
        assert refs == ["PERMIT_ALL_IPV4_TRAFFIC", names[4]]

    def test_builtin_certificate_profile_stays_resolvable(self, tmp_path) -> None:
        data = {
            "certificate_authentication_profile": [
                {"data": {"name": "Preloaded_Certificate_Profile"}},
                {"data": {"name": "Corp Cert"}},
            ],
            "identity_source_sequence": [
                {
                    "data": {
                        "name": "S1",
                        "certificateAuthenticationProfile": "Preloaded_Certificate_Profile",
                    }
                },
                {
                    "data": {
                        "name": "S2",
                        "certificateAuthenticationProfile": "Corp Cert",
                    }
                },
            ],
        }
        out = _run(tmp_path, data, ["identity_sources"])
        profiles = [
            o["data"]["name"] for o in out["certificate_authentication_profile"]
        ]
        assert profiles[0] == "Preloaded_Certificate_Profile"
        assert profiles[1] != "Corp Cert"
        refs = [
            o["data"]["certificateAuthenticationProfile"]
            for o in out["identity_source_sequence"]
        ]
        assert refs == profiles

    def test_default_allowed_protocols_stay_resolvable(self, tmp_path) -> None:
        data = {
            "allowed_protocols": [
                {"data": {"name": "Default Network Access"}},
                {"data": {"name": "Corp Access"}},
            ],
            "allowed_protocols_tacacs": [
                {"data": {"name": "Default Device Admin"}},
                {"data": {"name": "Corp Admin"}},
            ],
            "network_access_policy_set": [
                {"data": {"name": "A", "serviceName": "Default Network Access"}},
                {"data": {"name": "B", "serviceName": "Corp Access"}},
            ],
            "device_admin_policy_set": [
                {"data": {"name": "C", "serviceName": "Default Device Admin"}},
                {"data": {"name": "D", "serviceName": "Corp Admin"}},
            ],
        }
        out = _run(tmp_path, data, ["policy_names"])
        for protocols, sets in (
            ("allowed_protocols", "network_access_policy_set"),
            ("allowed_protocols_tacacs", "device_admin_policy_set"),
        ):
            names = [o["data"]["name"] for o in out[protocols]]
            assert names[0].startswith("Default ")
            assert names[1].startswith("POLICY_NAMES_")
            assert [o["data"]["serviceName"] for o in out[sets]] == names

    @pytest.mark.parametrize(
        ("protocols", "key"),
        [
            ("allowed_protocols", "network_access_policy_set_update_ranks"),
            ("allowed_protocols_tacacs", "device_admin_policy_set_update_ranks"),
        ],
    )
    def test_update_ranks_service_name_follows_the_protocol_name(
        self, tmp_path, protocols: str, key: str
    ) -> None:
        data = {
            protocols: [{"data": {"name": "Corp Service"}}],
            key: [{"data": {"name": "Set", "serviceName": "Corp Service"}}],
        }
        out = _run(tmp_path, data, ["policy_names"])
        name = out[protocols][0]["data"]["name"]
        assert name != "Corp Service"
        assert out[key][0]["data"]["serviceName"] == name


# (list in the export, pack, built-in name, the description ISE gives it)
BUILTINS = [
    (
        "tacacs_profile",
        "tacacs_profiles",
        "Deny All Shell Profile",
        "Deny All Shell Profile",
    ),
    (
        "tacacs_profile",
        "tacacs_profiles",
        "Default Shell Profile",
        "Default Shell Profile",
    ),
    (
        "identity_source_sequence",
        "identity_source_sequences",
        "All_User_ID_Stores",
        "A built-in Identity Sequence to include all User Identity Stores",
    ),
    (
        "authorization_profile",
        "authorization_profiles",
        "PermitAccess",
        "Default Profile with access type as Access-Accept",
    ),
    (
        "trustsec_security_group",
        "security_groups",
        "Employees",
        "Employee Security Group",
    ),
]


@pytest.mark.unit
class TestBuiltInObjectsKeepNameAndDescription:
    """A downstream converter recognizes ISE's own objects by these two fields."""

    @pytest.mark.parametrize(("key", "pack", "name", "description"), BUILTINS)
    def test_builtin_is_unchanged_and_lookalike_is_not(
        self, tmp_path, key: str, pack: str, name: str, description: str
    ) -> None:
        data = {
            key: [
                {"data": {"name": name, "description": description}},
                # a customer object that copies the description but not the name
                {"data": {"name": "Corp Object", "description": description}},
            ]
        }
        out = _run(tmp_path, data, [pack])
        builtin, lookalike = (o["data"] for o in out[key])
        assert builtin == {"name": name, "description": description}
        assert lookalike["name"] != "Corp Object"
        assert lookalike["description"] != description


@pytest.mark.unit
class TestReferencesToBuiltInObjects:
    def test_rule_references_keep_builtin_names(self, tmp_path) -> None:
        data = {
            "device_admin_authorization_rule": [
                {"data": {"profile": "Deny All Shell Profile", "commands": []}},
                {"data": {"profile": "Corp Shell", "commands": []}},
            ],
            "network_access_authorization_rule": [
                {"data": {"profile": ["DenyAccess"], "securityGroup": "Employees"}},
                {"data": {"profile": ["Corp Authz"], "securityGroup": "Corp_SGT"}},
            ],
        }
        out = _run(
            tmp_path, data, ["device_admin_authz_refs", "network_access_authz_refs"]
        )
        da = [r["data"]["profile"] for r in out["device_admin_authorization_rule"]]
        assert da[0] == "Deny All Shell Profile"
        assert da[1] != "Corp Shell"
        na = [r["data"] for r in out["network_access_authorization_rule"]]
        assert na[0]["profile"] == ["DenyAccess"]
        assert na[0]["securityGroup"] == "Employees"
        assert na[1]["profile"] != ["Corp Authz"]
        assert na[1]["securityGroup"] != "Corp_SGT"


TOKEN_LIKE = re.compile(r"[A-Z][A-Z0-9_]*[-_]\d{3}")


@pytest.mark.unit
class TestDeviceSecretsAreSanitized:
    def test_snmpv3_and_trustsec_secrets_use_default_rules(self, tmp_path) -> None:
        data = {
            "network_device": [
                {
                    "data": {
                        "name": "sw01",
                        "snmpsettings": {
                            "authPassword": "example-auth",
                            "privacyPassword": "example-priv",
                        },
                        "trustsecsettings": {
                            "deviceAuthenticationSettings": {
                                "sgaDeviceId": "EXAMPLE-DEVICE-01",
                                "sgaDevicePassword": "example-device-pw",
                            }
                        },
                    }
                }
            ]
        }
        # no packs enabled: these are default-tier rules
        out = _run(tmp_path, data, [])["network_device"][0]["data"]
        snmp = out["snmpsettings"]
        trustsec = out["trustsecsettings"]["deviceAuthenticationSettings"]
        for value in (
            snmp["authPassword"],
            snmp["privacyPassword"],
            trustsec["sgaDeviceId"],
            trustsec["sgaDevicePassword"],
        ):
            assert TOKEN_LIKE.fullmatch(value), value

    def test_snmpv3_username_is_sanitized_with_the_usernames_pack(
        self, tmp_path
    ) -> None:
        data = {
            "network_device": [{"data": {"snmpsettings": {"username": "snmpuser"}}}]
        }
        out = _run(tmp_path, data, ["usernames"])["network_device"][0]["data"]
        assert out["snmpsettings"]["username"] != "snmpuser"


@pytest.mark.unit
class TestLibraryConditionsKeepTheirNames:
    def test_definitions_and_rule_references(self, tmp_path) -> None:
        data = {
            "network_access_condition": [
                {"data": {"name": "Wired_MAB"}},
                {"data": {"name": "Corp_Condition"}},
            ],
            "device_admin_condition": [
                {"data": {"name": "EAP-TLS"}},
                {"data": {"name": "Corp_Admin_Condition"}},
            ],
            "network_access_authorization_rule": [
                {
                    "data": {
                        "rule": {
                            "condition": {
                                "conditionType": "ConditionReference",
                                "name": "Wired_MAB",
                                "children": [
                                    {"name": "Wireless_802.1X"},
                                    {"name": "Corp_Condition"},
                                ],
                            }
                        }
                    }
                }
            ],
        }
        out = _run(
            tmp_path,
            data,
            [
                "network_access_policy_names",
                "network_access_condition_values",
                "device_admin_policy_names",
                "device_admin_condition_values",
            ],
        )
        na = [o["data"]["name"] for o in out["network_access_condition"]]
        assert na[0] == "Wired_MAB"
        assert na[1] != "Corp_Condition"
        da = [o["data"]["name"] for o in out["device_admin_condition"]]
        assert da[0] == "EAP-TLS"
        assert da[1] != "Corp_Admin_Condition"
        cond = out["network_access_authorization_rule"][0]["data"]["rule"]["condition"]
        assert cond["name"] == "Wired_MAB"
        assert [c["name"] for c in cond["children"]] == ["Wireless_802.1X", na[1]]


@pytest.mark.unit
class TestSgaclsAndDefaultDevice:
    def test_builtin_sgacls_keep_names_and_cell_ids_are_untouched(
        self, tmp_path
    ) -> None:
        cell_ref = "92951ac0-8c01-11e6-996c-525400b48521"
        data = {
            "trustsec_security_group_acl": [
                {"data": {"name": "Permit IP", "description": "Permit IP SGACL"}},
                {"data": {"name": "Permit_IP_Log"}},
                {"data": {"name": "Corp_ACL"}},
            ],
            # cells refer to an SGACL by id, which a converter resolves to the
            # SGACL's name: the id must stay as it is
            "trustsec_egress_matrix_cell": [{"data": {"sgacls": [cell_ref]}}],
        }
        out = _run(tmp_path, data, ["security_groups"])
        names = [o["data"]["name"] for o in out["trustsec_security_group_acl"]]
        assert names[:2] == ["Permit IP", "Permit_IP_Log"]
        assert names[2] != "Corp_ACL"
        assert out["trustsec_egress_matrix_cell"][0]["data"]["sgacls"] == [cell_ref]

    def test_default_network_device_keeps_its_name(self, tmp_path) -> None:
        data = {
            "network_device": [
                {
                    "data": {
                        "name": "Default Device",
                        "description": "Default Network Device",
                    }
                },
                {"data": {"name": "core-sw01", "description": "Core switch"}},
                {
                    "data": {
                        "name": "edge-sw02",
                        "description": "Default Network Device",
                    }
                },
            ]
        }
        out = _run(tmp_path, data, ["network_device_names"])["network_device"]
        names = [o["data"]["name"] for o in out]
        assert names[0] == "Default Device"
        assert names[1] != "core-sw01" and names[1].startswith("DEVICE-")
        # the default device is recognized by the description ISE gives it
        assert names[2] == "edge-sw02"
