import json

import pytest

from agents.responder.responder import AuditLog, GENESIS, _hash


def make_log(n=5):
    log = AuditLog()
    for i in range(n):
        log.add("responder", f"step{i}", {"i": i}, "test", "ok")
    return log


def test_fresh_chain_is_valid():
    valid, bad = make_log().verify()
    assert valid is True
    assert bad is None


def test_first_event_links_to_genesis():
    log = make_log()
    assert log.events[0]["prev_hash"] == GENESIS


def test_each_event_links_to_the_previous_one():
    log = make_log()
    for i in range(1, len(log.events)):
        assert log.events[i]["prev_hash"] == log.events[i - 1]["hash"]


def test_editing_an_event_is_detected():
    log = make_log()
    log.events[2]["outcome"] = "FAILED"
    valid, bad = log.verify()
    assert valid is False
    assert bad == 3


def test_editing_and_rehashing_one_event_is_still_detected():
    log = make_log()
    log.events[2]["outcome"] = "FAILED"
    log.events[2]["hash"] = _hash(log.events[2])
    valid, bad = log.verify()
    assert valid is False
    assert bad == 4


def test_deleting_a_middle_event_is_detected():
    log = make_log()
    del log.events[2]
    valid, bad = log.verify()
    assert valid is False
    assert bad == 3


def test_reordering_events_is_detected():
    log = make_log()
    log.events[1], log.events[2] = log.events[2], log.events[1]
    valid, bad = log.verify()
    assert valid is False
    assert bad == 2


def test_saved_file_round_trips_and_file_tampering_is_detected(tmp_path):
    path = tmp_path / "audit.json"
    make_log().save(str(path))

    loaded = AuditLog()
    loaded.events = json.loads(path.read_text(encoding="utf-8"))
    assert loaded.verify() == (True, None)

    data = json.loads(path.read_text(encoding="utf-8"))
    data[1]["outcome"] = "FAILED"
    path.write_text(json.dumps(data), encoding="utf-8")

    tampered = AuditLog()
    tampered.events = json.loads(path.read_text(encoding="utf-8"))
    valid, bad = tampered.verify()
    assert valid is False
    assert bad == 2


@pytest.mark.xfail(
    reason="Known gap: deleting the LAST event leaves a valid chain "
           "(no external anchor for the latest hash)",
    strict=False,
)
def test_truncating_the_tail_is_detected():
    log = make_log()
    del log.events[-1]
    valid, _ = log.verify()
    assert valid is False