from __future__ import annotations

import json
import os
import sys
from itertools import islice
from pathlib import Path
from typing import Any, Iterable


MAX_RULES = 500
MAX_STRINGS_PER_RULE = 100
MAX_INSTANCES_PER_STRING = 100
MAX_MATCH_BYTES = 128


def serialize_matches(matches: Iterable[Any]) -> list[dict[str, Any]]:
    output = []
    for match in islice(matches, MAX_RULES):
        strings = []
        for string_match in islice(match.strings, MAX_STRINGS_PER_RULE):
            for instance in islice(string_match.instances, MAX_INSTANCES_PER_STRING):
                matched_data = bytes(instance.matched_data)[:MAX_MATCH_BYTES]
                strings.append(
                    {
                        "identifier": str(string_match.identifier),
                        "offset": int(instance.offset),
                        "length": int(instance.matched_length),
                        "data_hex": matched_data.hex(),
                        "xor_key": int(instance.xor_key) if instance.xor_key is not None else None,
                    }
                )
        output.append(
            {
                "rule": str(match.rule),
                "namespace": str(match.namespace),
                "tags": [str(tag) for tag in islice(match.tags, 50)],
                "meta": dict(match.meta),
                "strings": strings,
            }
        )
    return output


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: python -m backend.app.yara_worker RULES_FILE SAMPLE", file=sys.stderr)
        return 2
    rules_path = Path(sys.argv[1]).resolve(strict=True)
    sample_path = Path(sys.argv[2]).resolve(strict=True)
    try:
        import yara

        yara.set_config(max_match_data=MAX_MATCH_BYTES)
        rules = yara.compile(filepath=str(rules_path), error_on_warning=True)
        timeout = max(1, int(os.getenv("YARA_MATCH_TIMEOUT_SECONDS", "120")))
        matches = rules.match(filepath=str(sample_path), timeout=timeout)
        print(json.dumps(serialize_matches(matches), ensure_ascii=False, separators=(",", ":")))
        return 0
    except Exception as error:
        print(f"YARA adapter failed ({type(error).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
