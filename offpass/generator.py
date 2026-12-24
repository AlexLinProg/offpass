import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

# chars that are easy to mix up when you read or type them
AMBIGUOUS = "Il1O0o|`'\""

MIN_LENGTH = 4
MAX_LENGTH = 1024


def build_classes(lower=True, upper=True, digits=True, symbols=True,
                  no_ambiguous=False, extra=""):
    classes = []
    for enabled, chars in ((lower, LOWER), (upper, UPPER),
                           (digits, DIGITS), (symbols, SYMBOLS)):
        if enabled:
            classes.append(chars)
    if extra:
        classes.append(extra)
    if no_ambiguous:
        classes = ["".join(c for c in chars if c not in AMBIGUOUS) for chars in classes]
    # drop dupes between classes, keep order
    seen = set()
    clean = []
    for chars in classes:
        uniq = "".join(c for c in dict.fromkeys(chars) if c not in seen)
        seen.update(uniq)
        if uniq:
            clean.append(uniq)
    return clean


def generate_password(length=16, lower=True, upper=True, digits=True, symbols=True,
                      no_ambiguous=False, extra=""):
    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("length must be int")
    if length < MIN_LENGTH or length > MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")

    classes = build_classes(lower, upper, digits, symbols, no_ambiguous, extra)
    if not classes:
        raise ValueError("no characters to choose from, enable at least one set")
    if len(classes) > length:
        raise ValueError("length is too short for all selected sets")

    pool = "".join(classes)
    while True:
        chars = [secrets.choice(pool) for _ in range(length)]
        # rejection instead of forcing one char per class: forcing makes
        # positions predictable, this keeps the distribution uniform
        if all(any(c in cls for c in chars) for cls in classes):
            return "".join(chars)


def pool_size(**options):
    return sum(len(c) for c in build_classes(**options))
