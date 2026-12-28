"""Group unresolved translations by whole instruction shape and shared fragments.

These counts describe opportunities for source generation, never proof of a match.
"""
from collections import Counter, defaultdict


def profile(rows, width=8, top=15):
    """Count distinct functions, ignoring repeated occurrences within one function.

    Each row is (identity, byte size, generator status, instruction tokens).
    Tokens should retain operand classes or control flow, excluding addresses.
    """
    if width < 2 or top < 1:
        raise ValueError("invalid profile limits")
    identities = set()
    groups = Counter()
    windows = Counter()
    examples = defaultdict(list)
    statuses = Counter()
    sizes = Counter()
    empty = 0
    for key, size, stage, tokens in rows:
        if key in identities or size <= 0:
            raise ValueError("invalid inventory")
        identities.add(key)
        statuses[stage] += 1
        sizes[stage] += size
        shape = tuple(tokens)
        if not shape:
            empty += 1
            continue
        groups[shape] += 1
        seen = set()
        for i in range(len(shape)-width+1):
            fragment = shape[i:i+width]
            if fragment in seen or len(set(fragment)) < 3:
                continue
            seen.add(fragment)
            windows[fragment] += 1
            if windows[fragment] <= 3:
                examples[fragment].append(key)
    return {
        "functions": len(identities), "bytes": sum(sizes.values()), "empty": empty,
        "status": dict(statuses.most_common()), "status_bytes": dict(sizes),
        "unique_bodies": sum(n == 1 for n in groups.values()),
        "largest_group": max(groups.values(), default=0),
        "in_groups_of_ten_or_more": sum(n for n in groups.values() if n >= 10),
        "width": width,
        "fragments": [dict(tokens=list(f), functions=n, examples=examples[f])
                      for f, n in windows.most_common(top) if n > 1],
    }
