import math
import string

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
