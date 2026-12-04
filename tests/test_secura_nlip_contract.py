from __future__ import annotations

import ast
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from nlip_sdk.nlip import NLIP_Factory


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "spec" / "nlip" / "secura-actions.v1.schema.json"
NLIP_SOURCE_PATH = ROOT / "src" / "secura" / "nlip.py"


def _contract_from_implementation() -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    tree = ast.parse(NLIP_SOURCE_PATH.read_text(encoding="utf-8"))
    assignment = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "NLIP_ACTION_FIELDS"
    )
    fields = {
        key.value: set(ast.literal_eval(value.args[0])) if value.args else set()
        for key, value in zip(assignment.value.keys, assignment.value.values)
    }

    action_nodes = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "action"
        and node.test.comparators
        and isinstance(node.test.comparators[0], ast.Constant)
    ]
    required: dict[str, set[str]] = {}
    for action_node in action_nodes:
        action = action_node.test.comparators[0].value
        action_required: set[str] = set()

        def collect(node: ast.AST) -> None:
            if (
                node is not action_node
                and isinstance(node, ast.If)
                and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "action"
            ):
                return
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr.startswith("_required_")
            ):
                action_required.add(node.args[1].value)
            for child in ast.iter_child_nodes(node):
                collect(child)

        collect(action_node)
        required[action] = action_required
    return fields, required


class SecuraNLIPSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.validator = Draft202012Validator(cls.schema, format_checker=FormatChecker())
        cls.implementation_fields, cls.implementation_required = _contract_from_implementation()

    def test_schema_is_valid_and_tracks_implementation_fields(self) -> None:
        Draft202012Validator.check_schema(self.schema)
        schema_fields = {
            variant["properties"]["label"]["const"]:
                set(variant["properties"]["content"]["properties"])
            for variant in self.schema["oneOf"]
        }
        schema_required = {
            variant["properties"]["label"]["const"]:
                set(variant["properties"]["content"].get("required", []))
            for variant in self.schema["oneOf"]
        }
        self.assertEqual(schema_fields, self.implementation_fields)
        self.assertEqual(schema_required, self.implementation_required)

    def test_each_action_has_a_valid_typed_request_shape(self) -> None:
        for variant in self.schema["oneOf"]:
            action = variant["properties"]["label"]["const"]
            content_schema = variant["properties"]["content"]
            content = {}
            for name in content_schema.get("required", []):
                field_schema = content_schema["properties"][name]
                if field_schema["type"] == "string":
                    content[name] = "x" * field_schema.get("minLength", 1)
                elif field_schema["type"] == "integer":
                    content[name] = field_schema.get("minimum", 1)
                elif field_schema["type"] == "array":
                    content[name] = ["x"]
            request = NLIP_Factory.create_json(content, label=action).to_dict()
            self.validator.validate(request)

    def test_schema_rejects_missing_required_values_and_unknown_fields(self) -> None:
        request = NLIP_Factory.create_json(
            {"invoice_id": "invoice-1", "unexpected": True},
            label="secura.resource.read.v1",
        ).to_dict()
        self.assertTrue(list(self.validator.iter_errors(request)))

        missing = NLIP_Factory.create_json({}, label="secura.resource.read.v1").to_dict()
        self.assertTrue(list(self.validator.iter_errors(missing)))


if __name__ == "__main__":
    unittest.main()
