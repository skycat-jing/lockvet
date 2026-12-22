import unittest

from lockvet.parser import logical_lines, parse_file, parse_requirement, split_option


class SplitOptionTests(unittest.TestCase):
    def test_equals_form(self):
        self.assertEqual(split_option("--index-url=https://x/simple"), ("--index-url", "https://x/simple"))

    def test_space_form(self):
        self.assertEqual(split_option("-i https://x/simple"), ("-i", "https://x/simple"))

    def test_quoted_value(self):
        self.assertEqual(split_option("--find-links 'dir name'"), ("--find-links", "dir name"))


class LogicalLineTests(unittest.TestCase):
    def test_continuation_is_joined(self):
        text = "pkg==1.0 \\\n    --hash=sha256:aa\n"
        lines = logical_lines(text)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0][0], 1)
        self.assertIn("pkg==1.0", lines[0][1])

    def test_comment_only_lines_are_dropped(self):
        self.assertEqual(logical_lines("# just a comment\n\n"), [])

    def test_inline_comment_after_space(self):
        lines = logical_lines("pkg==1.0  # pinned\n")
        self.assertEqual(lines[0][1], "pkg==1.0")

    def test_hash_inside_url_survives(self):
        lines = logical_lines("git+https://h/r.git#egg=thing\n")
        self.assertEqual(lines[0][1], "git+https://h/r.git#egg=thing")


class ParseRequirementTests(unittest.TestCase):
    def test_exact_pin(self):
        req = parse_requirement("requests==2.31.0", 3)
        self.assertEqual(req.name, "requests")
        self.assertTrue(req.pinned_exactly)

    def test_wildcard_pin_is_not_exact(self):
        req = parse_requirement("requests==2.*", 3)
        self.assertFalse(req.pinned_exactly)

    def test_compatible_release_is_not_exact(self):
        req = parse_requirement("requests~=2.31", 3)
        self.assertFalse(req.pinned_exactly)

    def test_multi_clause_specifier_is_not_exact(self):
        req = parse_requirement("requests>=2,<3", 3)
        self.assertFalse(req.pinned_exactly)

    def test_arbitrary_equality_is_not_exact(self):
        req = parse_requirement("pkg===1.0", 3)
        self.assertFalse(req.pinned_exactly)

    def test_extras_are_split(self):
        req = parse_requirement("celery[redis,all]==5.3.0", 1)
        self.assertEqual(req.extras, ("redis", "all"))

    def test_marker_is_kept(self):
        req = parse_requirement('tomli==2.0.1; python_version < "3.11"', 1)
        self.assertEqual(req.name, "tomli")
        self.assertEqual(req.marker, 'python_version < "3.11"')

    def test_hashes_are_collected(self):
        req = parse_requirement("pkg==1.0 --hash=sha256:abc --hash=sha256:def", 1)
        self.assertEqual(req.hashes, ("sha256:abc", "sha256:def"))
        self.assertTrue(req.pinned_exactly)

    def test_direct_reference_url(self):
        req = parse_requirement("pkg @ https://example.com/pkg-1.0.tar.gz", 1)
        self.assertEqual(req.name, "pkg")
        self.assertEqual(req.url, "https://example.com/pkg-1.0.tar.gz")

    def test_vcs_url_egg_name(self):
        req = parse_requirement("git+https://github.com/o/r.git#egg=mypkg", 1)
        self.assertEqual(req.name, "mypkg")
        self.assertIsNotNone(req.url)

    def test_editable_local_path(self):
        req = parse_requirement("-e .", 1)
        self.assertTrue(req.editable)

    def test_non_requirement_returns_none(self):
        self.assertIsNone(parse_requirement("--require-hashes", 1))


class ParseFileTests(unittest.TestCase):
    def test_options_are_recorded(self):
        text = (
            "--index-url https://pypi.org/simple\n"
            "--extra-index-url https://mirror.example/simple\n"
            "--trusted-host mirror.example\n"
            "-f https://files.example/wheels\n"
            "--require-hashes\n"
            "requests==2.31.0 --hash=sha256:aa\n"
        )
        parsed = parse_file("requirements.txt", text)
        self.assertEqual(parsed.index_urls, [("https://pypi.org/simple", 1)])
        self.assertEqual(parsed.extra_index_urls, [("https://mirror.example/simple", 2)])
        self.assertEqual(parsed.trusted_hosts, [("mirror.example", 3)])
        self.assertEqual(parsed.find_links, [("https://files.example/wheels", 4)])
        self.assertTrue(parsed.require_hashes)
        self.assertEqual(len(parsed.requirements), 1)

    def test_include_and_constraint_are_separated(self):
        text = "-r base.txt\n-c constraints.txt\n"
        parsed = parse_file("requirements.txt", text)
        self.assertEqual(parsed.includes, [("base.txt", 1)])
        self.assertEqual(parsed.constraints, [("constraints.txt", 2)])
        self.assertEqual(parsed.requirements, [])

    def test_constraint_requirements_are_flagged(self):
        parsed = parse_file("c.txt", "-c other.txt\npkg==1.0\n")
        self.assertEqual(parsed.requirements[0].name, "pkg")

    def test_irrelevant_options_are_skipped(self):
        parsed = parse_file("r.txt", "--no-index\n--prefer-binary\n--python-version 3.11\npkg==1.0\n")
        self.assertEqual(len(parsed.requirements), 1)


if __name__ == "__main__":
    unittest.main()
