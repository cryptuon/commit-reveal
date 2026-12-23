import hashlib
import json

import pytest

from commit_reveal.audit import AuditTrail


def rehash(event):
    fields = event.copy()
    fields.pop("integrity_hash")
    data = json.dumps(fields, sort_keys=True, separators=(",", ":"))
    event["integrity_hash"] = hashlib.sha256(data.encode()).hexdigest()


@pytest.mark.parametrize(
    "change,first_failure",
    [("edit", 2), ("rehash", 3), ("delete", 2), ("swap", 2), ("delete_first", 1)],
)
def test_audit_chain(tmp_path, change, first_failure):
    trail = AuditTrail(tmp_path)
    for number in range(3):
        AuditTrail(tmp_path).log_event("test", "record", {"number": number})
    assert trail.verify_integrity()["integrity_verified"]

    events = trail.get_events()
    if change in ("edit", "rehash"):
        events[1]["success"] = False
        if change == "rehash":
            rehash(events[1])
    elif change == "delete":
        del events[1]
    elif change == "delete_first":
        del events[0]
    else:
        events[1], events[2] = events[2], events[1]

    trail.log_file.write_text("".join(json.dumps(e) + "\n" for e in events))
    result = trail.verify_integrity()
    assert not result["integrity_verified"]
    assert result["failed_events"][0]["line"] == first_failure


def test_audit_legacy_prefix(tmp_path):
    trail = AuditTrail(tmp_path)
    trail.log_commit("example", "sha256")
    legacy = trail.get_events()[0]
    legacy.pop("prev_hash", None)
    rehash(legacy)
    trail.log_file.write_text(json.dumps(legacy))

    assert trail.verify_integrity()["integrity_verified"]
    trail.log_reveal("example")
    result = trail.verify_integrity()
    assert result["integrity_verified"]
    assert result["unchained_events"] == 1
    assert trail.get_events()[1]["prev_hash"] == legacy["integrity_hash"]

    with trail.log_file.open("a") as log:
        log.write(json.dumps(legacy) + "\n")
    assert not trail.verify_integrity()["integrity_verified"]


def test_audit_hash_covers_link(tmp_path):
    trail = AuditTrail(tmp_path)
    trail.log_event("test", "x" * 5000, {})
    trail.log_reveal("example")
    events = trail.get_events()
    assert events[0]["prev_hash"] == "0" * 64
    assert events[1]["prev_hash"] == events[0]["integrity_hash"]
    for event in events:
        original = event["integrity_hash"]
        rehash(event)
        assert event["integrity_hash"] == original
