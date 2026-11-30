"""Iteration orders of CPython UUID sets as Django's m2m `_add_items` builds
them for a UUID-keyed target (`NotificationRule.transports`): one
`target_ids.add(UUIDField.get_prep_value(pk))` per object, then
`target_ids.difference(<queryset of UUIDs>)`. `UUID.__hash__` is
`hash(self.int)`, so the cases cover random uuid4s, small and huge ints, and
ints that collide modulo 2**61 - 1. Run with the reference image's Python;
prints JSON vectors (UUIDs as their canonical text).
"""

import json
import random
import sys
import uuid

rng = random.Random(20261129)
M = 2**61 - 1


def v4():
    return uuid.UUID(int=rng.getrandbits(128), version=4)


def odd():
    return uuid.UUID(
        int=rng.choice(
            [
                0,
                1,
                M - 1,
                M,
                M + 1,
                2 * M,
                2**64 - 1,
                2**127,
                2**128 - 1,
                rng.randint(0, 64) * M + rng.randint(0, 8),
                rng.getrandbits(128),
            ]
        )
    )


cases = []
for n, k in [(0, 0), (1, 0), (3, 1), (5, 0), (5, 2), (8, 3), (11, 0), (17, 5), (33, 0), (40, 12), (64, 20)]:
    for make in (v4, odd):
        for _ in range(6):
            objs = [make() for _ in range(n)]
            if objs and rng.random() < 0.5:
                objs += rng.sample(objs, min(len(objs), 3))
            existing = rng.sample(objs, min(k, len(objs))) + [make() for _ in range(2)]
            target = set()
            for x in objs:
                target.add(x)
            cases.append(
                {
                    "objs": [str(x) for x in objs],
                    "existing": [str(x) for x in existing],
                    "order": [str(x) for x in target.difference(existing)],
                }
            )
json.dump({"python": sys.version, "cases": cases}, sys.stdout)
