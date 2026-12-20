"""Canonical comparison keys. Keep display text separate from these keys."""
import re

NUM = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"({NUM})\.({NUM})\.({NUM})"
IDS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
PATTERNS = {
    "plain": re.compile(CORE),
    "wren": re.compile(rf"{CORE}(?:-({IDS}))?(?:\+{IDS})?"),
    "heron": re.compile(rf"(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUM}))?"),
    "crane": re.compile(rf"(?:({NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?"),
}


def crane_part(text):
    # Explicit terminators sort between tilde and letters, including after
    # the last numeric run. A missing numeric run is equivalent to zero.
    ranks = {"~": -1, ".": 128, "+": 129}
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if not letters and not digits:
            break
        if len(digits) > 9:
            raise ValueError
        runs.append(tuple(ranks.get(c, ord(c)) for c in letters) + (0,))
        runs.append(int(digits or 0))
    return tuple(runs) + ((0,),)


def version(ecosystem, text):
    if not isinstance(text, str) or len(text) > 64 or not isinstance(ecosystem, str):
        raise ValueError
    pattern = PATTERNS.get(ecosystem)
    match = pattern and pattern.fullmatch(text)
    if not match:
        raise ValueError
    if ecosystem == "crane":
        epoch, upstream, revision = match.groups()
        return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")
    if ecosystem == "heron":
        epoch, release, suffix, number = match.groups()
        parts = tuple(map(int, release.split(".")))
        rank = (".dev", "a", "b", "rc", None, ".post").index(suffix)
        return int(epoch or 0), parts + (0,) * (5 - len(parts)), rank, int(number or 0)
    core = tuple(map(int, match.groups()[:3]))
    if ecosystem == "plain":
        return core
    pre = match[4]
    identifiers = []
    for item in pre.split(".") if pre else ():
        if item.isdigit():
            if not re.fullmatch(NUM, item):
                raise ValueError
            identifiers.append((1, int(item)))
        else:
            identifiers.append((0, item))
    return core, pre is None, tuple(identifiers)
