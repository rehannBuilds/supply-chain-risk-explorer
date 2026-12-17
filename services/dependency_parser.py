"""Conservative parser for pinned requirements declarations."""
import re
from typing import Any

PINNED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)$")

def parse_requirements(text: str) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    dependencies, issues, seen = [], [], set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        match = PINNED.fullmatch(line)
        if not match:
            issues.append({"line": number, "declaration": raw.strip(), "reason": "Unsupported syntax; use package==version."})
            continue
        name, version = match.groups()
        key = name.lower().replace("_", "-")
        if key in seen:
            issues.append({"line": number, "declaration": raw.strip(), "reason": "Duplicate package ignored."})
            continue
        seen.add(key)
        dependencies.append({"name": name, "version": version})
    return dependencies, issues
