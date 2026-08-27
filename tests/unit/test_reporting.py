from falseproxy.reporting import wilson_interval


def test_wilson_interval_is_bounded() -> None:
    low, high = wilson_interval(8, 10)
    assert 0 <= low < 0.8 < high <= 1


def test_wilson_interval_handles_zero_trials() -> None:
    assert wilson_interval(0, 0) == (0.0, 0.0)
