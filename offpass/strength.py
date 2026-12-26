import math
import string
from functools import lru_cache
from importlib import resources

# guesses per second, rough numbers
OFFLINE_FAST = 1e10   # fast hash (md5, ntlm) on a few gpus
ONLINE = 10           # login form with some rate limit


def generated_entropy(length, pool):
    # only true for passwords made by a random generator
    if length <= 0 or pool <= 1:
        return 0.0
    return length * math.log2(pool)


def charset_size(password):
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation or c == " " for c in password):
        size += 33
    if any(ord(c) > 127 for c in password):
        size += 100
    return size


def naive_entropy(password):
    return generated_entropy(len(password), charset_size(password))


def crack_seconds(bits, rate):
    # on average the attacker finds it after half of the space
    if bits > 1000:
        return math.inf
    return 2 ** bits / 2 / rate


def human_time(seconds):
    if seconds < 1:
        return "less than a second"
    units = (("century", 100 * 365 * 86400), ("year", 365 * 86400), ("month", 30 * 86400),
             ("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1))
    for name, size in units:
        if seconds >= size:
            n = seconds / size
            if name == "century" and n >= 1000:
                return "centuries"
            n = int(n)
            plural = "centuries" if name == "century" else name + "s"
            return f"{n} {name if n == 1 else plural}"
    return "less than a second"


@lru_cache(maxsize=1)
def load_common():
    text = resources.files("offpass").joinpath("common.txt").read_text(encoding="utf-8")
    ranks = {}
    for line in text.splitlines():
        pw = line.strip()
        if pw and not pw.startswith("#") and pw not in ranks:
            ranks[pw] = len(ranks) + 1
    return ranks


def common_rank(password):
    return load_common().get(password.lower())


def score(bits):
    # 0..4, like most meters do
    for i, limit in enumerate((28, 36, 60, 80)):
        if bits < limit:
            return i
    return 4


LABELS = ("very weak", "weak", "fair", "strong", "very strong")


# patterns are slow on huge input
PATTERN_LIMIT = 128

ADVICE = {
    "common": "it is in the list of popular passwords, pick something else",
    "word": "dictionary words are guessed first, use more of them or random chars",
    "keyboard": "keyboard walks like qwerty are in every cracking list",
    "sequence": "avoid sequences like abc or 123",
    "repeat": "repeated chars and chunks add almost nothing",
    "year": "years are easy to guess, especially birth years",
}


def check_password(password):
    if not isinstance(password, str):
        raise TypeError("password must be str")
    naive = naive_entropy(password)
    if not password:
        bits, used = 0.0, []
    else:
        from .patterns import cheapest_cover, find_all
        char_bits = math.log2(max(charset_size(password), 2))
        bits, used = 0.0, []
        # long input goes in chunks, so it stays fast
        for i in range(0, len(password), PATTERN_LIMIT):
            chunk = password[i:i + PATTERN_LIMIT]
            b, u = cheapest_cover(chunk, find_all(chunk, load_common()), char_bits)
            bits += b
            used += u
        bits = min(bits, naive)

    s = score(bits)
    tips = []
    for kind in dict.fromkeys(m.kind for m in used):
        tips.append(ADVICE[kind])
    if len(password) < 12:
        tips.append("make it longer, 12+ chars or 4+ words")
    if s >= 3:
        # strong enough, no need to nag
        tips = []
    return {
        "length": len(password),
        "bits": round(bits, 1),
        "naive_bits": round(naive, 1),
        "score": s,
        "label": LABELS[s],
        "common": common_rank(password) is not None,
        "patterns": [{"kind": m.kind, "token": m.token} for m in used],
        "offline": human_time(crack_seconds(bits, OFFLINE_FAST)),
        "online": human_time(crack_seconds(bits, ONLINE)),
        "advice": tips,
    }
