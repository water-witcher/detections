"""Unit tests for the emerging-threats bot's offline parts. Run: python3 -m unittest discover -s intel"""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import intel_bot as bot  # noqa: E402


class Conditions(unittest.TestCase):
    names = ["selection", "selection_a", "selection_b", "filter_main", "filter_optional"]

    def test_plain(self):
        self.assertEqual(bot.selection_names("selection", self.names), {"selection"})

    def test_not_filter(self):
        self.assertEqual(bot.selection_names("selection and not filter_main", self.names), {"selection"})

    def test_one_of_glob(self):
        self.assertEqual(bot.selection_names("1 of selection_* and not 1 of filter_*", self.names),
                         {"selection_a", "selection_b"})

    def test_not_group(self):
        got = bot.selection_names("selection and not (filter_main or filter_optional)", self.names)
        self.assertEqual(got, {"selection"})

    def test_double_not(self):
        self.assertEqual(bot.selection_names("not not selection", self.names), {"selection"})

    def test_them(self):
        self.assertEqual(bot.selection_names("all of them", ["a", "b"]), {"a", "b"})


class Events(unittest.TestCase):
    def test_modifiers(self):
        got = bot.satisfy({"a|contains": "evil", "b|startswith": "/tmp/", "c|endswith": ".sh", "d": "exact"}, 0)
        self.assertEqual(got, {"a": "xevilx", "b": "/tmp/x", "c": "x.sh", "d": "exact"})

    def test_wildcards_become_letters(self):
        self.assertEqual(bot.satisfy({"a": "*/bin/?sh"}, 0), {"a": "x/bin/xsh"})

    def test_contains_all(self):
        self.assertEqual(bot.satisfy({"cmd|contains|all": ["curl", "| sh"]}, 0), {"cmd": "x curl x | sh x"})

    def test_list_picks_by_variant(self):
        self.assertEqual(bot.satisfy({"a": ["one", "two"]}, 1), {"a": "two"})

    def test_or_of_maps(self):
        self.assertEqual(bot.satisfy([{"a": 1}, {"b": 2}], 1), {"b": 2})

    def test_exists_false_leaves_field_out(self):
        self.assertEqual(bot.satisfy({"a|exists": False, "b": True}, 0), {"b": True})

    def test_regex_is_refused(self):
        with self.assertRaises(ValueError):
            bot.satisfy({"a|re": ".*"}, 0)

    def test_nest(self):
        self.assertEqual(bot.nest({"objectRef.resource": "pods", "verb": "create"}),
                         {"objectRef": {"resource": "pods"}, "verb": "create"})

    def test_make_events_k8s_shape(self):
        rule = {"id": "x", "detection": {
            "selection": {"verb": "create", "objectRef.resource": "pods", "objectRef.subresource": "exec"},
            "condition": "selection"}}
        fires, quiet = bot.make_events(rule, 0)
        self.assertEqual(fires, {"verb": "create", "objectRef": {"resource": "pods", "subresource": "exec"}})
        self.assertEqual(quiet["verb"], bot.BENIGN)


class Filters(unittest.TestCase):
    params = {"sigma": {"logsources": [
        {"match": {"product": "kubernetes", "service": "audit"}, "area": "container", "table": "t", "live": True},
        {"match": {"product": "linux", "category": "process_creation"}, "area": "host", "table": "t", "live": False},
    ]}}

    def test_logsource_subset_match(self):
        rule = {"logsource": {"category": "application", "product": "kubernetes", "service": "audit"}}
        self.assertEqual(bot.logsource_entry(rule, self.params)["area"], "container")

    def test_logsource_no_match(self):
        self.assertIsNone(bot.logsource_entry({"logsource": {"product": "windows"}}, self.params))

    def test_cve_tags(self):
        self.assertEqual(bot.cves_of({"tags": ["attack.t1190", "cve.2025-12345"]}), {"CVE-2025-12345"})

    def test_correlation_refused(self):
        self.assertTrue(bot.unsupported({"detection": {"condition": "selection | count() > 5"}}))

    def test_safe_name_strips_everything_odd(self):
        self.assertEqual(bot.safe_name("../../Evil Name;rm -rf"), "evil_name_rm_rf")

    def test_plain_defuses_markdown(self):
        self.assertNotIn("<", bot.plain("<img src=x>[link](http://x)"))
        self.assertNotIn("](", bot.plain("[link](http://x)"))


if __name__ == "__main__":
    unittest.main()
