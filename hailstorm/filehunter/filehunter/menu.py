"""Interactive, selectable terminal menu (no extra packages; works on Windows too)."""
from __future__ import annotations

from .scanner import human
from .signatures import AI, ARC, CATEGORY_ORDER, CODE, DOCS, IMG, MEDIA, OTHER, TYPES

GROUP_KEYS = {"a": AI, "c": CODE, "d": DOCS, "i": IMG, "z": ARC, "m": MEDIA, "o": OTHER}


def _parse(tokens: str, n: int):
    """'1 3 5-8' -> {1,3,5,6,7,8}; raises ValueError on junk."""
    out = set()
    for tok in tokens.replace(",", " ").split():
        if "-" in tok:
            a, b = tok.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(tok))
    if any(i < 1 or i > n for i in out):
        raise ValueError
    return out


def pick_types(counts: dict, preselect=(AI,)) -> list[str]:
    """counts: type -> (files, bytes). Returns the chosen type keys."""
    keys = [k for c in CATEGORY_ORDER for k, t in TYPES.items() if t.category == c and k in counts]
    if not keys:
        return []
    chosen = {k for k in keys if TYPES[k].category in preselect}
    while True:
        print("\nFound these file types (identified by content, not by name):\n")
        cat = None
        for i, k in enumerate(keys, 1):
            t = TYPES[k]
            if t.category != cat:
                cat = t.category
                letter = next(l for l, c in GROUP_KEYS.items() if c == cat)
                print(f"  [{letter.upper()}] {cat}")
            files, size = counts[k]
            mark = "x" if k in chosen else " "
            print(f"   {i:>3}. [{mark}] {t.label:<44} {files:>8,} files {human(size):>10}")
        n_sel = sum(counts[k][0] for k in chosen)
        print(f"\n  Selected: {len(chosen)} types, {n_sel:,} files")
        print("  Type numbers/ranges to toggle (e.g. 1 4 6-9), a letter to toggle a whole group,")
        ans = input("  * = all, n = none, Enter = continue, q = quit > ").strip().lower()
        if ans == "":
            if chosen:
                return [k for k in keys if k in chosen]
            print("  Nothing selected.")
        elif ans == "q":
            raise SystemExit(0)
        elif ans == "*":
            chosen = set(keys)
        elif ans == "n":
            chosen = set()
        elif ans in GROUP_KEYS:
            group = {k for k in keys if TYPES[k].category == GROUP_KEYS[ans]}
            chosen = chosen - group if group <= chosen else chosen | group
        else:
            try:
                for i in _parse(ans, len(keys)):
                    chosen ^= {keys[i - 1]}
            except ValueError:
                print("  ?? Not understood.")


def ask(prompt: str, default: str = "") -> str:
    ans = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    return ans or default


def yes(prompt: str, default=False) -> bool:
    ans = input(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not ans else ans.startswith("y")
