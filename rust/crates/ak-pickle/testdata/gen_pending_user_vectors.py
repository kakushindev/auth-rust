r"""Regenerate the pending User protocol-5 vectors from authentik 2026.2.7.

Run from rust/crates/ak-pickle/testdata with the reference image already local.

    docker run --rm --pull=never --no-healthcheck --network none --read-only \
        --mount "type=bind,source=$PWD,target=/fixtures,readonly" \
        --entrypoint /usr/bin/env \
        ghcr.io/goauthentik/server@sha256:da7024c4a7136b2f0fbbae3740c5ed54633edb393b10dc4fae2cdc056b8f70a8 \
        -i TMPDIR=/dev/shm /ak-root/.venv/bin/python -IB /fixtures/gen_pending_user_vectors.py \
        > pending_user_vectors.json

To verify pickles emitted by Rust, run the pending_user integration test with
`-- --nocapture` and pipe its output through `sed -n 's/^pending_user_pickle //p'`.
Feed those lines into the same Docker command with `-i` after `run` and
`--verify-rust` after the script path (omit the JSON output redirect).

The pickles contain the User stored under pending_user in the current and
historical FlowPlan contexts after ordinary identification. Each instance is
constructed from a synthetic row without saving it or loading any relations.
"""

import json
import pickle
import platform
import sys
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import django
from django.db import DEFAULT_DB_ALIAS
from django.db.backends.base.base import BaseDatabaseWrapper

# Isolated Python omits the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_flow_plan_vectors import setup_django


def assert_user(user, row):
    from authentik.core.models import User

    assert type(user) is User
    assert set(vars(user)) == {*row, "_state", "_django_version"}
    assert vars(user._state) == {
        "adding": False,
        "db": DEFAULT_DB_ALIAS,
        "fields_cache": {},
    }
    assert user._django_version == django.get_version()
    for name, expected in row.items():
        actual = getattr(user, name)
        assert type(actual) is type(expected) and actual == expected, name
        if isinstance(expected, datetime):
            assert actual.tzinfo is UTC, name
    assert not user.has_usable_password()


def generate_vectors(rust_vectors=None):
    from authentik.core.models import User

    field_names = [field.attname for field in User._meta.concrete_fields]
    assert {field.name for field in User._meta.many_to_many} == {"sources", "groups", "roles"}
    row = {
        "id": 4242,
        "password": "!synthetic-pending-user",
        "last_login": None,
        "username": "fixture-pending",
        "first_name": "Fixture",
        "last_name": "Example",
        "email": "fixture-pending@example.invalid",
        "is_active": True,
        "date_joined": datetime(2024, 2, 29, 12, 34, 56, 654321, UTC),
        "attributes": {"fixture": "identification"},
        "uuid": UUID("a0000000-0000-0000-0000-000000001092"),
        "name": "Fixture Example",
        "path": "users",
        "type": "internal",
        "password_change_date": datetime(2024, 3, 1, 1, 2, 3, 123456, UTC),
        "last_updated": datetime(2024, 3, 3, 4, 5, 6, 7, UTC),
    }
    assert set(field_names) == set(row)

    cases = {}
    for name, last_login in (
        ("no_last_login", None),
        ("with_last_login", datetime(2024, 3, 2, 21, 43, 15, 987654, UTC)),
    ):
        row["last_login"] = last_login
        user = User.from_db(DEFAULT_DB_ALIAS, field_names, [row[field] for field in field_names])
        wire = pickle.dumps(user, protocol=5)
        assert_user(pickle.loads(wire), row)
        if rust_vectors is not None:
            rust_wire = bytes.fromhex(rust_vectors[name])
            assert rust_wire.startswith(b"\x80\x05"), name
            assert_user(pickle.loads(rust_wire), row)
            print(f"{name}: Django {len(wire)} bytes, Rust {len(rust_wire)} bytes", file=sys.stderr)
        cases[name] = wire.hex()
    if rust_vectors is not None:
        assert rust_vectors.keys() == cases.keys()
    return {
        "django_version": django.get_version(),
        "python_version": platform.python_version(),
        "user_fields": field_names,
        "protocol_5": cases,
    }


if __name__ == "__main__":
    verify_rust = sys.argv[1:] == ["--verify-rust"]
    if sys.argv[1:] and not verify_rust:
        sys.exit("usage: gen_pending_user_vectors.py [--verify-rust]")
    rust_vectors = dict(line.split() for line in sys.stdin) if verify_rust else None
    with redirect_stdout(sys.stderr), patch.object(
        BaseDatabaseWrapper, "ensure_connection", side_effect=AssertionError("database unavailable")
    ):
        setup_django()
        vectors = generate_vectors(rust_vectors)
    if verify_rust:
        pinned = json.loads(Path(__file__).with_name("pending_user_vectors.json").read_text())
        assert pinned == vectors
        print(f"Django validated both Rust User pickles ({django.get_version()})")
    else:
        print(json.dumps(vectors, indent=2))
