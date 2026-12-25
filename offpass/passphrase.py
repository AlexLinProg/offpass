import math
import secrets
from functools import lru_cache
from importlib import resources

MIN_WORDS = 3
MAX_WORDS = 64


@lru_cache(maxsize=1)
def load_words():
    text = resources.files("offpass").joinpath("wordlist.txt").read_text(encoding="utf-8")
    words = []
    for line in text.splitlines():
        word = line.strip().lower()
        if word and not word.startswith("#"):
            words.append(word)
    # keep order, drop dupes so entropy math stays honest
    return tuple(dict.fromkeys(words))


def generate_passphrase(words=5, separator="-", capitalize=False, add_digit=False,
                        wordlist=None):
    if not isinstance(words, int) or isinstance(words, bool):
        raise TypeError("words must be int")
    if words < MIN_WORDS or words > MAX_WORDS:
        raise ValueError(f"words must be between {MIN_WORDS} and {MAX_WORDS}")

    pool = tuple(dict.fromkeys(wordlist)) if wordlist is not None else load_words()
    if len(pool) < 2:
        raise ValueError("wordlist is too small")

    picked = [secrets.choice(pool) for _ in range(words)]
    if capitalize:
        picked = [w.capitalize() for w in picked]
    if add_digit:
        # digit goes to the end of a random word, not always the last one
        i = secrets.randbelow(words)
        picked[i] += str(secrets.randbelow(10))
    return separator.join(picked)


def passphrase_entropy(words=5, add_digit=False, wordlist=None):
    pool = tuple(dict.fromkeys(wordlist)) if wordlist is not None else load_words()
    bits = words * math.log2(len(pool))
    if add_digit:
        # which word + which digit
        bits += math.log2(words) + math.log2(10)
    return bits
