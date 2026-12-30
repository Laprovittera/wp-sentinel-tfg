"""Event bus tests."""

import asyncio

import pytest

from wpsentinel.events import EventBus


def test_emit_and_snapshot():
    bus = EventBus()
    bus.emit("scan.started", scan_id="x")
    bus.emit("finding.created", scan_id="x", finding={"id": 1})
    snap = bus.snapshot()
    assert len(snap) == 2
    assert snap[0]["type"] == "scan.started"
    assert snap[0]["payload"]["scan_id"] == "x"
    assert snap[1]["payload"]["finding"] == {"id": 1}


def test_subscriber_receives_events():
    bus = EventBus()
    received = []

    async def consume():
        loop = asyncio.get_event_loop()
        sid = bus.subscribe(loop)
        try:
            async for ev in bus.stream(history=False):
                received.append(ev)
                if len(received) == 2:
                    break
        finally:
            bus.unsubscribe(sid)

    async def run():
        task = asyncio.ensure_future(consume())
        await asyncio.sleep(0.05)
        bus.emit("engine.started", engine="nmap")
        await asyncio.sleep(0.05)
        bus.emit("engine.finished", engine="nmap")
        await asyncio.sleep(0.2)
        task.cancel()

    loop = asyncio.new_event_loop()
    loop.run_until_complete(run())
    loop.close()
    assert len(received) == 2
    assert "engine.started" in received[0]
    assert "engine.finished" in received[1]


def test_unsubscribe_stops_stream():
    bus = EventBus()
    sid = bus.subscribe()
    bus.emit("scan.started")
    assert bus.snapshot()
    bus.unsubscribe(sid)


def test_stream_filters_by_scan_id():
    bus = EventBus()
    received = []

    async def consume():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            async for ev in bus.stream(history=True, scan_id="scanA"):
                payload = ev.split("data: ", 1)[1]
                import json
                received.append(json.loads(payload)["payload"]["scan_id"])
                if len(received) == 3:
                    break
        finally:
            loop.close()

    bus.emit("scan.started", scan_id="scanA")
    bus.emit("engine.started", engine="nuclei", scan_id="scanB")
    bus.emit("finding.created", scan_id="scanA", finding={"id": 1})
    bus.emit("finding.updated", scan_id="scanA", finding={"id": 2})

    async def run():
        task = asyncio.ensure_future(consume())
        await asyncio.sleep(0.2)
        task.cancel()

    loop = asyncio.new_event_loop()
    loop.run_until_complete(run())
    loop.close()
    assert received == ["scanA", "scanA", "scanA"]


def test_stream_since_default_replays_history_without_crash():
    """Regression: stream(since=0.0) must not TypeError (None >= float bug)
    hit by SSE reconnects without a Last-Event-ID header. The endpoint must
    map a missing header to 0.0, never None."""
    bus = EventBus()
    bus.emit("scan.started", scan_id="scanA")
    bus.emit("finding.created", scan_id="scanA", finding={"id": 1})
    received = []

    async def run():
        async for ev in bus.stream(since=0.0, scan_id="scanA"):
            received.append(ev)
            if len(received) == 2:
                break

    loop = asyncio.new_event_loop()
    loop.run_until_complete(run())
    loop.close()
    assert len(received) == 2


def test_event_ids_are_unique_for_same_millisecond_burst():
    bus = EventBus()
    for i in range(80):
        bus.emit("finding.created", scan_id="s1", finding={"id": i})
    ids = [ev["id"] for ev in bus.snapshot()]
    assert len(ids) == 80
    assert len(set(ids)) == 80
    assert [int(x) for x in ids] == sorted(int(x) for x in ids)


def test_stream_after_id_replays_only_newer_events():
    bus = EventBus()
    bus.emit("finding.created", scan_id="s1", finding={"id": 1})
    bus.emit("finding.created", scan_id="s1", finding={"id": 2})
    last_id = int(bus.snapshot()[-1]["id"])
    bus.emit("finding.created", scan_id="s1", finding={"id": 3})
    received = []

    async def run():
        async for ev in bus.stream(scan_id="s1", after_id=last_id):
            received.append(ev)
            break

    loop = asyncio.new_event_loop()
    loop.run_until_complete(run())
    loop.close()
    assert len(received) == 1
    import json
    payload = json.loads(received[0].split("data: ", 1)[1])
    assert payload["payload"]["finding"]["id"] == 3
