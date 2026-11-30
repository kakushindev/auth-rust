"""Verdicts of Django 5.2.17's `EmailValidator()` on hand-picked and
generated addresses, for `ak_api::emailvalidator`. Run in the reference
server: `docker exec -i <ref container> python -m manage shell < gen.py`;
the vectors are the line starting with `[vectors]`.
"""

import json
import random
import sys

from django.core.exceptions import ValidationError
from django.core.validators import EmailValidator

v = EmailValidator()


def verdict(value):
    try:
        v(value)
        return True
    except ValidationError:
        return False


fixed = [
    "", "a", "@", "a@", "@b.com", "a@b", "a@b.c", "a@b.co", "a@localhost", "a@LOCALHOST",
    "a@b.com", "A.B@C.COM", "a.b.c@d.e.f.gh", "a..b@c.com", ".a@c.com", "a.@c.com",
    "a+b@c.com", "a!#$%&'*/=?^_`{}|~-@c.com", "a b@c.com", "a@b c.com", "a@-b.com",
    "a@b-.com", "a@b.-com", "a@b.com-", "a@b.c-m", "a@b.xn--p1ai", "a@b.xn--", "a@b.x1",
    "a@b.1com", "a@1.2.3.4", "a@[1.2.3.4]", "a@[::1]", '"a b"@c.com', '"a\\"b"@c.com',
    '"a"b"@c.com', '""@c.com', '"\\\\"@c.com', '"a\x01"@c.com', '"a\x00"@c.com', "a@b@c.com",
    "a@b.com.", "a@.b.com", "a@b..com", "a@" + "b" * 63 + ".com", "a@" + "b" * 64 + ".com",
    "a@b." + "c" * 63, "a@b." + "c" * 64, "x" * 300 + "@b.com", "x" * 315 + "@b.com",
    "a\n@b.com", "a@b.com\n", "a@b_c.com", "a@B.CoM", "a@b.c_m", "a@xn--bcher-kva.example",
    "a@b.c0m", "a@b.co-uk", "a@b.co--uk", "a@localhost.", "a@localhostx",
]
rng = random.Random(20261130)
alphabet = "abcAZ019-._@+\"\\ !#[]:"
generated = []
for _ in range(500):
    body = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 18)))
    if rng.random() < 0.6:
        body += rng.choice(["@example.com", "@b.co", "@localhost", "@x", "@a-b.cd", ""])
    generated.append(body)
cases = [{"value": x, "valid": verdict(x)} for x in fixed + generated]
print("[vectors]", json.dumps({"python": sys.version, "cases": cases}))
