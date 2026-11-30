"""Messages of `authentik.admin.files.validation.validate_file_name` on
hand-picked names, for `ak_api::filename`. Run in the reference server:
`docker exec -i <ref container> python -m manage shell < gen.py`; the
vectors are the line starting with `[vectors]`.
"""

import json
import sys

from django.core.exceptions import ValidationError

from authentik.admin.files.validation import validate_file_name

names = [
    "",
    "logo.png",
    "a/b/c.svg",
    "brand/%(theme)s/logo.svg",
    "%(theme)s",
    "%(theme)",
    "/static/dist/x.png",
    "/staticx",
    "/media/x.png",
    "fa://fa-user",
    "http:x",
    "https://example.test/x.png",
    "https:/x",
    "ftp://x",
    "a//b",
    "a/../b",
    "../a",
    "..",
    ".",
    "./a",
    "./.a",
    "a/.",
    "a/./b",
    ".hidden",
    "a/.hidden",
    "a/",
    "a b",
    "a\nb",
    "a\n",
    "\n",
    "é.png",
    "a\\b",
    "a:b",
    "a%b",
    "a" * 255,
    "a" * 256,
    "b/" + "a" * 256,
    "/".join(["a" * 200] * 5),
    "/".join(["a" * 200] * 6),
    "a/" * 600 + "x",
    "-",
    "_",
    "...",
    "a..b",
    "a/..b",
    "a/b..",
    "%(theme)s/../x",
    "/",
    "//",
    "///a",
    "x" * 1024,
    "x" * 1025,
]
cases = []
for name in names:
    try:
        validate_file_name(name)
        message = None
    except ValidationError as e:
        message = e.messages[0]
    cases.append({"name": name, "message": message})
print("[vectors]", json.dumps({"python": sys.version, "cases": cases}))
