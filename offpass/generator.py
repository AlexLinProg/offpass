import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"


def generate_password(length=16, lower=True, upper=True, digits=True, symbols=True):
    pool = ""
    if lower:
        pool += LOWER
    if upper:
        pool += UPPER
    if digits:
        pool += DIGITS
    if symbols:
        pool += SYMBOLS
    return "".join(secrets.choice(pool) for _ in range(length))
