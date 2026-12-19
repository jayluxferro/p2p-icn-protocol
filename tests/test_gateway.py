from __future__ import annotations

import pytest

from p2p_icn_protocol import ContentStore, FIBTable, PoolGateway, content_hash


def test_fib_ttl_lru_and_lowest_rtt_selection():
    fib = FIBTable(max_entries=2, default_ttl_s=10.0)
    h1 = content_hash("ndn/s1")
    h2 = content_hash("ndn/s2")
    h3 = content_hash("ndn/s3")

    fib.register(h1, ("10.0.0.2", 5681), rtt_ms=8.0, now=100.0)
    fib.register(h1, ("10.0.0.3", 5681), rtt_ms=2.5, now=100.0)
    assert fib.best_endpoint(h1, now=101.0) == ("10.0.0.3", 5681)

    fib.register(h2, ("10.0.0.4", 5681), rtt_ms=4.0, now=101.0)
    # Touch h1 so h2 becomes LRU; inserting h3 evicts h2
    assert fib.best_endpoint(h1, now=102.0) == ("10.0.0.3", 5681)
    fib.register(h3, ("10.0.0.5", 5681), rtt_ms=1.0, now=102.0)
    assert fib.evictions == 1
    assert fib.best_endpoint(h2, now=102.0) is None
    assert fib.best_endpoint(h1, now=102.0) == ("10.0.0.3", 5681)

    # Expired after TTL
    assert fib.best_endpoint(h1, now=115.0) is None


def test_content_store_and_pool_gateway_caching():
    gw = PoolGateway(
        fib=FIBTable(max_entries=16, default_ttl_s=60.0),
        cs=ContentStore(max_entries=2, default_ttl_s=5.0),
    )
    h1 = content_hash("ndn/local/sensor/temp1")
    h2 = content_hash("ndn/local/sensor/temp2")
    h3 = content_hash("ndn/local/sensor/temp3")

    gw.fib.register(h1, ("192.168.64.10", 5681), rtt_ms=1.0, now=0.0)
    gw.fib.register(h2, ("192.168.64.10", 5681), rtt_ms=1.0, now=0.0)
    gw.fib.register(h3, ("192.168.64.10", 5681), rtt_ms=1.0, now=0.0)

    calls: list[bytes] = []

    def fetcher(ep, ch):
        calls.append(ch)
        return {"data": f"val-{ch[:2].hex()}"}

    # First fetch misses CS and queries upstream
    v1, hit = gw.resolve_or_fetch(h1, fetcher, now=1.0)
    assert not hit and len(calls) == 1

    # Second fetch hits CS with zero upstream call
    v1_cached, hit = gw.resolve_or_fetch(h1, fetcher, now=2.0)
    assert hit and v1_cached == v1 and len(calls) == 1
    assert gw.cs.hits == 1 and gw.cs.misses == 1

    # Fill and evict LRU (h2 then h3 evicts h1)
    gw.resolve_or_fetch(h2, fetcher, now=2.1)
    gw.resolve_or_fetch(h3, fetcher, now=2.2)
    assert gw.cs.evictions == 1

    # Unknown content raises KeyError
    with pytest.raises(KeyError):
        gw.resolve_or_fetch(content_hash("ndn/unknown"), fetcher, now=2.3)
