import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def generator():
    spec = importlib.util.spec_from_file_location("praxis_schemas", ROOT / "scripts" / "schemas.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_published_schemas_match_the_code():
    assert generator().stale() == [], "run: python scripts/schemas.py"


def test_every_schema_is_closed():
    for name, text in generator().rendered().items():
        doc = json.loads(text)
        assert doc["additionalProperties"] is False and doc["$id"].endswith(name)
