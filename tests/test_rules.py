import unittest

from lockvet.model import Report
from lockvet.parser import parse_file
from lockvet.rules import run_rules


def findings_for(text, path="requirements.txt", extra=()):
    parsed = [parse_file(path, text)]
    for name, content in extra:
        parsed.append(parse_file(name, content))
    return run_rules(parsed)


HASH_RULES = {"no-hashes", "partial-hashes"}


def rules_of(findings, include_hash_rules=False):
    rules = {f.rule for f in findings}
    if not include_hash_rules:
        rules -= HASH_RULES
    return sorted(rules)


class UnpinnedTests(unittest.TestCase):
    def test_exact_pin_is_clean(self):
        self.assertEqual(rules_of(findings_for("requests==2.31.0\n")), [])

    def test_loose_specifier_is_medium(self):
        found = findings_for("requests>=2.0\n")
        self.assertEqual(rules_of(found), ["unpinned-requirement"])
        self.assertEqual(found[0].severity, "medium")

    def test_bare_name_is_medium(self):
        self.assertEqual(rules_of(findings_for("requests\n")), ["unpinned-requirement"])

    def test_wildcard_pin_is_reported(self):
        self.assertEqual(rules_of(findings_for("requests==2.*\n")), ["unpinned-requirement"])

    def test_direct_url_is_not_double_counted_as_unpinned(self):
        found = findings_for("pkg @ https://example.com/pkg-1.0.tar.gz\n")
        self.assertEqual(rules_of(found), ["direct-url"])


class DirectUrlTests(unittest.TestCase):
    def test_git_url_is_medium(self):
        found = findings_for("git+https://github.com/o/r.git#egg=thing\n")
        self.assertIn("direct-url", rules_of(found))
        self.assertEqual([f.severity for f in found if f.rule == "direct-url"], ["medium"])

    def test_editable_is_low(self):
        found = findings_for("-e .\n")
        self.assertEqual([f.severity for f in found if f.rule == "direct-url"], ["low"])


class IndexTests(unittest.TestCase):
    def test_extra_index_is_high(self):
        found = findings_for("--extra-index-url https://mirror.example/simple\npkg==1.0\n")
        self.assertEqual(rules_of(found), ["extra-index-url"])
        self.assertEqual(found[0].severity, "high")

    def test_https_index_is_clean(self):
        self.assertEqual(rules_of(findings_for("--index-url https://pypi.org/simple\npkg==1.0\n")), [])

    def test_http_index_is_high(self):
        found = findings_for("--index-url http://pypi.org/simple\npkg==1.0\n")
        self.assertEqual(rules_of(found), ["insecure-index-url"])

    def test_legacy_host_is_low(self):
        found = findings_for("--index-url https://pypi.python.org/simple\npkg==1.0\n")
        self.assertEqual(rules_of(found), ["deprecated-index-host"])

    def test_trusted_host_is_medium(self):
        found = findings_for("--trusted-host mirror.example\npkg==1.0\n")
        self.assertEqual(rules_of(found), ["trusted-host"])

    def test_http_find_links_is_medium(self):
        found = findings_for("--find-links http://files.example/w\npkg==1.0\n")
        self.assertEqual(rules_of(found), ["insecure-find-links"])

    def test_https_find_links_is_clean(self):
        self.assertEqual(rules_of(findings_for("--find-links https://files.example/w\npkg==1.0\n")), [])


class HashTests(unittest.TestCase):
    def test_no_hashes_is_low(self):
        found = findings_for("pkg==1.0\n")
        self.assertEqual(rules_of(found, include_hash_rules=True), ["no-hashes"])

    def test_full_hash_coverage_is_clean(self):
        text = "--require-hashes\npkg==1.0 --hash=sha256:aa\n"
        self.assertEqual(rules_of(findings_for(text), include_hash_rules=True), [])

    def test_require_hashes_with_missing_hash_is_high(self):
        text = "--require-hashes\npkg==1.0 --hash=sha256:aa\nother==2.0\n"
        found = findings_for(text)
        self.assertEqual(rules_of(found), ["require-hashes-missing"])
        self.assertEqual(found[0].subject, "other")

    def test_partial_hash_coverage_is_low(self):
        found = findings_for("pkg==1.0 --hash=sha256:aa\nother==2.0\n")
        self.assertEqual(rules_of(found, include_hash_rules=True), ["partial-hashes"])


class DuplicateTests(unittest.TestCase):
    def test_same_specifier_twice_is_low(self):
        found = findings_for("pkg==1.0\npkg==1.0\n")
        self.assertEqual(rules_of(found), ["duplicate-requirement"])

    def test_different_specifiers_is_medium(self):
        found = findings_for("pkg==1.0\npkg==2.0\n")
        self.assertIn("conflicting-requirement", rules_of(found))

    def test_name_normalization_catches_variants(self):
        found = findings_for("zope_interface==6.0\nZope.Interface==6.0\n")
        self.assertEqual(rules_of(found), ["duplicate-requirement"])


class DriftTests(unittest.TestCase):
    def test_same_pin_in_two_files_is_clean(self):
        found = findings_for(
            "pkg==1.0\n",
            extra=[("requirements-dev.txt", "pkg==1.0\n")],
        )
        self.assertEqual(rules_of(found), [])

    def test_different_pin_across_files_is_medium_once(self):
        found = findings_for(
            "pkg==1.0\n",
            extra=[("requirements-dev.txt", "pkg==2.0\n")],
        )
        drift = [f for f in found if f.rule == "pin-drift"]
        self.assertEqual(len(drift), 1)
        # Reported once, from whichever of the two files sorts later.
        self.assertEqual(drift[0].path, "requirements.txt")
        self.assertEqual(drift[0].severity, "medium")

    def test_drift_needs_both_pins_exact(self):
        found = findings_for(
            "pkg==1.0\n",
            extra=[("requirements-dev.txt", "pkg>=2.0\n")],
        )
        self.assertEqual([f for f in found if f.rule == "pin-drift"], [])


class ExtrasTests(unittest.TestCase):
    def test_extras_all_is_low(self):
        found = findings_for("celery[all]==5.3.0\n")
        self.assertEqual(rules_of(found), ["extras-all"])

    def test_specific_extras_is_clean(self):
        self.assertEqual(rules_of(findings_for("celery[redis]==5.3.0\n")), [])


class OrderingTests(unittest.TestCase):
    def test_report_sorts_high_first(self):
        parsed = [parse_file("r.txt", "a\n--extra-index-url https://m/s\nb==1.0\n")]
        report = Report(findings=run_rules(parsed), files_scanned=1)
        severities = [f.severity for f in report.sorted_findings()]
        self.assertEqual(severities[0], "high")
        self.assertEqual(report.worst, "high")


if __name__ == "__main__":
    unittest.main()
