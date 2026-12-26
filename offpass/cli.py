import argparse
import json
import sys

from . import __version__
from .generator import generate_password, pool_size
from .passphrase import generate_passphrase, passphrase_entropy
from .strength import generated_entropy


def cmd_gen(args):
    opts = dict(lower=not args.no_lower, upper=not args.no_upper, digits=not args.no_digits,
                symbols=not args.no_symbols, no_ambiguous=args.no_ambiguous, extra=args.extra)
    items = [generate_password(args.length, **opts) for _ in range(args.count)]
    bits = generated_entropy(args.length, pool_size(**opts))
    return items, bits


def cmd_phrase(args):
    items = [generate_passphrase(args.words, args.sep, args.capitalize, args.digit)
             for _ in range(args.count)]
    bits = passphrase_entropy(args.words, args.digit)
    return items, bits


def build_parser():
    p = argparse.ArgumentParser(prog="offpass", description="offline password generator and checker")
    p.add_argument("--version", action="version", version=f"offpass {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("gen", help="random password")
    g.add_argument("-l", "--length", type=int, default=16)
    g.add_argument("-n", "--count", type=int, default=1)
    g.add_argument("--no-lower", action="store_true")
    g.add_argument("--no-upper", action="store_true")
    g.add_argument("--no-digits", action="store_true")
    g.add_argument("--no-symbols", action="store_true")
    g.add_argument("--no-ambiguous", action="store_true", help="skip chars like l 1 I O 0")
    g.add_argument("--extra", default="", help="add your own chars to the pool")

    ph = sub.add_parser("phrase", help="random passphrase from the built-in wordlist")
    ph.add_argument("-w", "--words", type=int, default=5)
    ph.add_argument("-s", "--sep", default="-")
    ph.add_argument("-n", "--count", type=int, default=1)
    ph.add_argument("--capitalize", action="store_true")
    ph.add_argument("--digit", action="store_true", help="add one digit to a random word")

    for sp in (g, ph):
        sp.add_argument("--json", action="store_true")
        sp.add_argument("-v", "--verbose", action="store_true", help="print entropy to stderr")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.count < 1:
        print("offpass: count must be 1 or more", file=sys.stderr)
        return 2
    try:
        items, bits = (cmd_gen if args.cmd == "gen" else cmd_phrase)(args)
    except (ValueError, TypeError) as e:
        print(f"offpass: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"items": items, "bits": round(bits, 1)}))
    else:
        print("\n".join(items))
        if args.verbose:
            print(f"entropy: {bits:.1f} bits each", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
