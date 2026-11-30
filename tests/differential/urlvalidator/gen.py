"""Verdicts of authentik's `DomainlessURLValidator` (Django 5.2.17) on
hand-picked and generated URLs, for `ak_api::urlvalidator`. Run inside the
reference server: `docker exec -i <ref container> python -m manage shell
< gen.py`; the vectors are the line starting with `[vectors]`.
"""

import json
import random
import sys

from django.core.exceptions import ValidationError

from authentik.lib.models import DomainlessURLValidator

v = DomainlessURLValidator()


def verdict(value):
    try:
        v(value)
        return True
    except ValidationError:
        return False


fixed = [
    "",
    "http://example.com",
    "https://example.com/",
    "HTTPS://EXAMPLE.COM/a?b#c",
    "blank://x",
    "ftp://ftp.example.org/f",
    "ftps://h:21",
    "gopher://example.com",
    "example.com",
    "//example.com",
    "http:/example.com",
    "http://",
    "http://localhost",
    "http://localhost:8000/x",
    "http://LOCALHOST",
    "http://host",
    "http://host-name",
    "http://-host",
    "http://host-",
    "http://a.b.c.d.e",
    "http://a..b",
    "http://a.-b",
    "http://a.b-",
    "http://a_b.example",
    "http://1.2.3.4",
    "http://256.1.1.1",
    "http://01.2.3.4",
    "http://1.2.3",
    "http://1.2.3.4:65535",
    "http://1.2.3.4:123456",
    "http://[::1]",
    "http://[::1]:80/",
    "http://[2001:db8::1]",
    "http://[2001:db8::g]",
    "http://[1:2:3:4:5:6:7:8:9]",
    "http://[::ffff:1.2.3.4]",
    "http://[::1",
    "http://::1]",
    "http://user@host",
    "http://user:pass@host",
    "http://user:pa:ss@host",
    "http://us er@host",
    "http://@host",
    "http://host:",
    "http://host:0",
    "http://host:abc",
    "http://host/ path",
    "http://host/\x0bpath",
    "http://host/\x1cpath",
    "http://host/\tpath",
    "http://ho\nst",
    "http://host?q=1",
    "http://host#frag",
    "http://host/%zz",
    "http://" + "a" * 63 + ".com",
    "http://" + "a" * 64 + ".com",
    "http://" + ".".join(["a" * 60] * 4) + "x",
    "http://" + ".".join(["a" * 50] * 5),
    "http://" + ".".join(["a" * 50] * 6),
    "http://h/" + "p" * 2040,
    "http://h/" + "p" * 2039,
    "https://hooks.example.test/a_b%",
    "http://h://x",
    "HtTp://h",
    "http://h\\x",
    "http://h.",
    "http://h.com.",
    "http://h:80:80",
    "http://[v1.fe]",
    "http://\x00",
    "http://h/\x00",
]
rng = random.Random(20261130)
alphabet = "abcAZ019-._:/@?#[]% \t\x0b\x1fx"
generated = []
for _ in range(400):
    scheme = rng.choice(["http", "https", "HTTP", "blank", "ftp", "x", ""])
    body = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
    generated.append(f"{scheme}://{body}" if rng.random() < 0.9 else body)
cases = [{"value": x, "valid": verdict(x)} for x in fixed + generated]
print("[vectors]", json.dumps({"python": sys.version, "cases": cases}))
