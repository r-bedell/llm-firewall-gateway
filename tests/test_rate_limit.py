import app.rate_limit as rate_limit_module
from app.rate_limit import RateLimiter


def test_allows_up_to_the_limit():
    rl = RateLimiter(limit=3, window_seconds=60)
    assert all(rl.allow("1.2.3.4")[0] for _ in range(3))


def test_blocks_over_the_limit():
    rl = RateLimiter(limit=3, window_seconds=60)
    for _ in range(3):
        rl.allow("1.2.3.4")
    allowed, retry_after = rl.allow("1.2.3.4")
    assert not allowed
    assert retry_after > 0


def test_clients_are_tracked_separately():
    # One noisy client shouldn't lock out everyone else
    rl = RateLimiter(limit=1, window_seconds=60)
    assert rl.allow("1.1.1.1")[0]
    assert rl.allow("2.2.2.2")[0]


def test_window_resets_after_time_passes(monkeypatch):
    # Fake the clock so the test doesn't have to wait 60 real seconds.
    # monkeypatch swaps a function out just for this test, then restores it.
    fake_now = [1000.0]
    monkeypatch.setattr(rate_limit_module.time, "monotonic", lambda: fake_now[0])

    rl = RateLimiter(limit=1, window_seconds=60)
    assert rl.allow("x")[0]        # first request: allowed
    assert not rl.allow("x")[0]    # second: blocked
    fake_now[0] += 61              # "wait" 61 seconds
    assert rl.allow("x")[0]        # allowed again