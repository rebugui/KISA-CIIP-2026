from pathlib import Path
import subprocess
import unittest


PARSER = Path(__file__).resolve().parents[1] / "lib" / "bind_zone_policy.awk"


class BindTransferPolicyTests(unittest.TestCase):
    def test_effective_policy_prefers_zone_then_view_then_global(self):
        config = '''
options {
    allow-transfer {
        "none";
    };
};
view "test" {
    zone "zone.test" {
        type primary;
        allow-transfer {
            "any";
        };
    };
    zone "inherited.test" {
        type secondary;
    };
    allow-transfer {
        "none";
    };
};
zone "global.test" {
    type primary;
};
zone "unconfigured.test" {
    type forward;
};
'''
        result = subprocess.run(
            ["awk", "-f", PARSER], input=config, text=True, capture_output=True, check=True,
        )
        self.assertEqual(result.stdout.strip(), "1 2 0")

    def test_qualified_transfer_policy_requires_review(self):
        config = """
options {
    allow-transfer {
        none;
    };
};
zone "qualified.test" {
    type primary;
    allow-transfer port 53 transport tcp {
        any;
    };
};
zone "unqualified.test" {
    type primary;
};
"""
        result = subprocess.run(
            ["awk", "-f", PARSER], input=config, text=True, capture_output=True, check=True,
        )
        self.assertEqual(result.stdout.strip(), "0 1 1")

    def test_view_selection_restricts_any_transfer_policy(self):
        config = """
options {
    allow-transfer {
        any;
    };
};
view "limited" {
    match-clients {
        192.0.2.0/24;
    };
    zone "inherited.test" {
        type primary;
    };
};
view "remaining" {
    zone "remaining.test" {
        type primary;
    };
};
"""
        result = subprocess.run(
            ["awk", "-f", PARSER], input=config, text=True, capture_output=True, check=True,
        )
        self.assertEqual(result.stdout.strip(), "0 0 2")

    def test_update_policy_keeps_primary_updates_and_secondary_forwarding_separate(self):
        config = """
options {
    allow-update {
        any;
    };
};
zone "blocked.test" {
    type primary;
    allow-update {
        none;
    };
};
zone "inherited.test" {
    type primary;
};
zone "authenticated.test" {
    type primary;
    update-policy local;
};
zone "forwarded.test" {
    type secondary;
    allow-update-forwarding {
        any;
    };
};
zone "secondary-default.test" {
    type secondary;
};
zone "forwarding-acl.test" {
    type secondary;
    allow-update-forwarding {
        !any;
    };
};
"""
        result = subprocess.run(
            ["awk", "-v", "mode=update", "-f", PARSER], input=config,
            text=True, capture_output=True, check=True,
        )
        self.assertEqual(result.stdout.strip(), "1 1 1 0 1 1 1 0")
