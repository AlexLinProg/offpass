import math
import re
from dataclasses import dataclass

from .passphrase import load_words

KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
                 # german and french layouts
                 "qwertzuiop", "azertyuiop")

LEET = {"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o",
        "$": "s", "5": "s", "7": "t", "+": "t", "8": "b", "9": "g"}

# chars people put between words, cheap to guess
SEPARATORS = " -_.,+"

YEAR_RE = re.compile(r"(19[5-9]\d|20[0-3]\d)")


@dataclass
class Match:
    start: int
    end: int
    kind: str
    bits: float
    token: str


def _case_bits(token):
    if token.islower() or not any(c.isalpha() for c in token):
        return 0.0
    if token[0].isupper() and token[1:].islower():
        return 1.0
    if token.isupper():
        return 1.0
    # random mix of upper and lower
    letters = sum(c.isalpha() for c in token)
    return float(letters)


def find_repeats(pw):
    out = []
    for m in re.finditer(r"(.)\1{2,}", pw):
        out.append(Match(m.start(), m.end(), "repeat",
                         math.log2(95) + math.log2(len(m.group())), m.group()))
    # repeated chunk like abcabc or 1212
    for m in re.finditer(r"(.{2,}?)\1+", pw):
        if len(set(m.group(1))) > 1:
            out.append(Match(m.start(), m.end(), "repeat",
                             len(m.group(1)) * math.log2(95) * 0.5 + 1, m.group()))
    return out


def find_sequences(pw):
    out = []
    low = pw.lower()
    i = 0
    while i < len(low) - 2:
        step = ord(low[i + 1]) - ord(low[i])
        if step in (1, -1):
            j = i + 1
            while j + 1 < len(low) and ord(low[j + 1]) - ord(low[j]) == step:
                j += 1
            if j - i >= 2:
                tok = pw[i:j + 1]
                out.append(Match(i, j + 1, "sequence",
                                 math.log2(26) + 1 + math.log2(len(tok)) + _case_bits(tok), tok))
                i = j
                continue
        i += 1
    return out


def find_keyboard(pw):
    out = []
    low = pw.lower()
    rows = KEYBOARD_ROWS + tuple(r[::-1] for r in KEYBOARD_ROWS)
    for i in range(len(low)):
        best = 0
        for row in rows:
            for n in range(len(low) - i, 3, -1):
                if n > best and low[i:i + n] in row:
                    best = n
                    break
        if best:
            tok = pw[i:i + best]
            out.append(Match(i, i + best, "keyboard",
                             math.log2(len(rows) * 10) + math.log2(best) + _case_bits(tok), tok))
    return out


def find_years(pw):
    return [Match(m.start(), m.end(), "year", math.log2(90), m.group())
            for m in YEAR_RE.finditer(pw)]


def _unleet(token):
    # "1" can be i or l, try both
    a = "".join(LEET.get(c, c) for c in token)
    b = "".join("l" if c == "1" else LEET.get(c, c) for c in token)
    return {a, b}


def find_words(pw, common):
    words = set(load_words())
    word_bits = math.log2(len(words))
    out = []
    low = pw.lower()
    for i in range(len(low)):
        for j in range(i + 3, len(low) + 1):
            tok = pw[i:j]
            subs = sum(1 for c in low[i:j] if c in LEET)
            for cand in _unleet(low[i:j]):
                if not cand.isalpha() and cand not in common:
                    continue
                extra = _case_bits(tok) + (min(subs, 3) if cand != low[i:j] else 0)
                if cand in common:
                    out.append(Match(i, j, "common", math.log2(common[cand]) + extra, tok))
                elif cand in words:
                    out.append(Match(i, j, "word", word_bits + extra, tok))
    return out


def find_all(pw, common):
    return (find_words(pw, common) + find_keyboard(pw) + find_sequences(pw)
            + find_repeats(pw) + find_years(pw))


def cheapest_cover(pw, matches, char_bits):
    # dp over positions: each char is either random (char_bits) or part of a match
    n = len(pw)
    best = [0.0] + [math.inf] * n
    back = [None] * (n + 1)
    by_end = {}
    for m in matches:
        by_end.setdefault(m.end, []).append(m)
    sep_bits = min(char_bits, math.log2(len(SEPARATORS)))
    for i in range(1, n + 1):
        best[i] = best[i - 1] + (sep_bits if pw[i - 1] in SEPARATORS else char_bits)
        back[i] = None
        for m in by_end.get(i, ()):
            if best[m.start] + m.bits < best[i]:
                best[i] = best[m.start] + m.bits
                back[i] = m
    used = []
    i = n
    while i > 0:
        m = back[i]
        if m is None:
            i -= 1
        else:
            used.append(m)
            i = m.start
    used.reverse()
    # a few extra bits for how the pieces are glued together
    glue = math.log2(len(used) + 1) if used else 0.0
    return best[n] + glue, used
