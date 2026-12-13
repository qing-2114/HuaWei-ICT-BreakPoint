import unittest
from unittest.mock import patch

from agentarts.contracts import validation as v


def check(defs, **extra):
    v.check_schema({"$schema": v.DRAFT, "$defs": defs, **extra})


class ValidationTests(unittest.TestCase):
    def assert_schema(self, schema, passing, failing):
        defs = {"sample": schema, "amount": {"type": "integer", "minimum": 0, "maximum": 30000}}
        check(defs)
        with patch.object(v, "_definitions", return_value=defs):
            for good in passing:
                with self.subTest(valid=good):
                    v.validate("sample", good)
            for bad in failing:
                with self.subTest(invalid=bad), self.assertRaisesRegex(ValueError, r"^\$"):
                    v.validate("sample", bad)

    def test_strict_json(self):
        self.assertEqual(v.loads(' {"items":[0,0.8,true,null]} '), {"items": [0, 0.8, True, None]})
        for text in (
            '{"p":{"a":1,"a":2}}',
            "[] {}",
            "NaN",
            "Infinity",
            "-Infinity",
            "1e999",
            "[",
            "~~~json {}",
            None,
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                v.loads(text)

    def test_invalid_dialect(self):
        for node in (
            {"$ref": "#/$defs/z"},
            {"$ref": "#/$defs/x"},
            {"$ref": "external"},
            {"type": "typo"},
            {"oneOf": []},
            {"minimum": True},
            {"properties": []},
            {"required": ["a", "a"]},
            {"minItems": -1},
            {"enum": []},
            {"uniqueItems": "yes"},
            {"maxItem": 2},
            {"additionalProperties": True},
            {"pattern": "["},
            {"then": {}},
            {"enum": [1, 1.0]},
            {"items": 2},
        ):
            with self.subTest(schema=node), self.assertRaises(ValueError):
                check({"x": node})
        with self.assertRaises(ValueError):
            v.check_schema({"$defs": {"x": {}}})

    def test_integer_at_wire_boundary(self):
        self.assert_schema(
            {"$ref": "#/$defs/amount"},
            [0, 29999, 30000],
            [True, False, 0.0, 29999.1, -1, 30001, None, "0", float("nan")],
        )

    def test_condition_and_path(self):
        defs = {
            "patch": {
                "type": "object",
                "required": ["ok", "score"],
                "additionalProperties": False,
                "properties": {
                    "ok": {"type": "boolean"},
                    "score": {"type": "number", "maximum": 1},
                },
                "if": {"properties": {"ok": {"const": True}}},
                "then": {"properties": {"score": {"minimum": 0.80}}},
                "else": {"properties": {"score": {"not": {"minimum": 0.80}}}},
            }
        }
        check(defs)
        with patch.object(v, "_definitions", return_value=defs):
            v.validate("patch", {"ok": True, "score": 0.80})
            v.validate("patch", {"ok": False, "score": 0.79})
            for obj, field in (
                ({"ok": True}, "score"),
                ({"ok": True, "score": 0.79}, "score"),
                ({"ok": False, "score": 0.80}, "score"),
                ({"ok": True, "score": 1, "extra": 1}, "extra"),
            ):
                with self.subTest(obj=obj), self.assertRaisesRegex(ValueError, r"^\$\." + field):
                    v.validate("patch", obj)
            with self.assertRaises(ValueError):
                v.validate("unknown", {})

    def test_strings_and_arrays(self):
        self.assert_schema(
            {
                "type": "array",
                "minItems": 1,
                "maxItems": 2,
                "uniqueItems": True,
                "items": {
                    "type": "string",
                    "pattern": "^R[1-9][0-9]*$",
                    "minLength": 2,
                    "maxLength": 3,
                },
            },
            [["R1"], ["R1", "R99"]],
            [[], ["R1", "R1"], ["R1", "R2", "R3"], ["R0"], ["R100"], [0]],
        )
        self.assert_schema(
            {"uniqueItems": True},
            [[True, 1]],
            [[{"x": 1, "y": 2}, {"y": 2, "x": 1.0}], [{3: "invalid"}]],
        )

    def test_combinators(self):
        self.assert_schema(
            {
                "allOf": [{"type": "integer"}, {"minimum": 1}],
                "oneOf": [{"maximum": 2}, {"minimum": 2}],
            },
            [1, 3],
            [0, "1", 2],
        )
        self.assert_schema(
            {"anyOf": [{"enum": [True, "N/A"]}, {"type": "null"}]},
            [None, True, "N/A"],
            [1, False, ""],
        )

    def test_terminal_newlines_and_lossy_numbers(self):
        for field, text in (
            ("key", "demo"),
            ("rule_id", "R1"),
            ("rule_version", "v1"),
            ("digest", "0" * 64),
        ):
            v.validate(field, text)
            for ending in ("\n", "\r", "\r\n", "\u2028"):
                with self.assertRaises(ValueError):
                    v.validate(field, text + ending)
        for number in ("0.7" + "9" * 16, "100." + "0" * 15 + "1", "1e-500"):
            with self.assertRaises(ValueError):
                v.loads('{"score":' + number + "}")
        self.assertEqual(v.loads("[0.80,8e-1,100.00]"), [0.8, 0.8, 100])

    def test_newline_in_full_request_stops_at_start(self):
        from agentarts.workflow.offline_runner import main_input, run

        for name in ("scenario_id", "rule_version"):
            request = main_input()
            request[name] += "\n"
            out = run(request)
            self.assertEqual(out["error"]["code"], "INVALID_INPUT")
            self.assertEqual(len(out["trace"]), 3)
