# offpass

Small password tool that works fully offline. It makes random passwords and passphrases and checks
how strong a password is. Nothing goes to the network, the wordlist and the list of common
passwords are inside the package.

I made it because most "check your password" sites want you to type the password into a web page,
and that is kind of the opposite of what you should do with a password.

Python 3.10+, no dependencies, randomness comes from `secrets`.

## Install

```
pip install .
```

or just run it from the folder with `python -m offpass ...`

## Generate

```
$ offpass gen
G8.qOpZga!CT;zv[

$ offpass gen -l 24 -n 3 --no-ambiguous
$ offpass gen -l 12 --no-symbols -v      # -v prints entropy to stderr
$ offpass gen --json
{"items": ["iqPzKWVG]vuJ6Ow,"], "bits": 102.8}
```

Every enabled char set (lower, upper, digits, symbols) shows up at least once. It is done by
throwing away passwords that miss a set, not by putting one char of each set in fixed places,
so the result stays uniform.

`--no-ambiguous` skips chars like `l 1 I O 0`, useful when you have to read the password from a screen.

## Passphrase

```
$ offpass phrase
jelly-dust-palace-razor-penguin

$ offpass phrase -w 4 --capitalize --digit
Copper-Bloom9-Harbor-Cord
```

The wordlist has 1640 short common words, about 10.7 bits per word. 5 words is around 53 bits,
6 words around 64. For something important I would take 6.

## Check

```
$ offpass check
password:
strength: very weak (0/4)
entropy:  12.1 bits (naive 78.8)
offline:  less than a second  (fast hash, 10^10 guesses/s)
online:   3 minutes  (10 guesses/s)
  common: P@ssw0rd
  year: 2024
- it is in the list of popular passwords, pick something else
- years are easy to guess, especially birth years
```

Without an argument it asks for the password and does not show it, so it does not stay in shell
history. You can also pass it as an argument or read it from stdin with `-`.

Exit code is 1 when the score is lower than `--min-score` (3 by default), so it can be used in scripts.
`--json` gives the full report.

## How the check works

The "naive" number is just length times log2 of the char set. It says `P@ssw0rd2024` is fine, which
is wrong, so offpass looks at it like an attacker would:

1. finds pieces that are cheap to guess: words from the built-in lists (also with leet like `@`
   for `a` and `0` for `o`, and with capital letters), keyboard walks like `asdf`, sequences like
   `abc` or `321`, repeats, years
2. every piece costs a few bits (a word from the top list costs log2 of its place there),
   any other char costs the full char set
3. picks the cheapest way to cover the whole password, that is the result

Score: under 28 bits is very weak, under 36 weak, under 60 fair, under 80 strong, more is very strong.
Times are for the average case, half of all guesses.

It is an estimate, not a promise. The lists are small (on purpose, to keep the package tiny), so a
password that is not in them can still be in a real leak. Good enough to catch the usual mistakes.

## Library

```python
from offpass.generator import generate_password
from offpass.passphrase import generate_passphrase
from offpass.strength import check_password

generate_password(20, symbols=False)
generate_passphrase(6, separator=" ")
check_password("hunter2")["label"]   # 'very weak'
```

## Tests

```
python -m unittest discover -s tests -t .
```

## What next

Maybe a bigger optional wordlist and a way to load your own list of banned passwords.
