from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

_RELEASE_HEADER = re.compile(r"(?m)^## (.+?)\s*$")


@dataclass(frozen=True)
class UpdateRelease:
    release_id: str
    title: str
    body: str


def parse_latest_update(changelog: str) -> UpdateRelease | None:
    headers = list(_RELEASE_HEADER.finditer(changelog))
    if not headers:
        return None

    first = headers[0]
    body_end = headers[1].start() if len(headers) > 1 else len(changelog)
    title = first.group(1).strip()
    body = changelog[first.end() : body_end].strip()
    if not title or not body:
        return None

    normalized = f"{title}\n{body}"
    release_id = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return UpdateRelease(release_id=release_id, title=title, body=body)


def read_latest_update(path: Path) -> UpdateRelease | None:
    return parse_latest_update(path.read_text(encoding="utf-8"))
