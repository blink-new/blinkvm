def median(values: list[float]) -> float:
    """Median of a non-empty list."""
    if not values:
        raise ValueError("median() of an empty list")
    s = sorted(values)
    mid = len(s) // 2
    return s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2
