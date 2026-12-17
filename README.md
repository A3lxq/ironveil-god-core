# Ironveil Systems -- Core

![banner](banner.jpeg)

**Difficulty: God tier.** The eighth and final, capstone box of
**Ironveil Systems**, an 8-tier reverse-engineering/cryptography game
-- a separate ladder from [The Halcyon
Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols. Core is
where that audit ends: the backbone relay every field-radio network
ultimately phones home to, carrying privileged firmware and diagnostic
commands.

This box chains two real, independent bug classes into one exploit:

1. **A hash length-extension attack forges a valid authentication
   MAC.** `ironcored`'s privileged-command signature is
   `SHA256(CORE_SECRET || message)` -- a *hash*, concatenated with a
   secret, used as if it were a MAC. It isn't one. SHA-256 (like MD5,
   SHA-1, and every other Merkle-Damgard hash) outputs its entire
   internal chaining state as the digest, so anyone who has seen one
   valid `(message, signature)` pair can resume hashing from that
   exact state and produce a valid signature for
   `message || glue_padding || anything_they_want`, without the
   secret ever being read, guessed, or brute-forced. This is not
   simulated: `scripts/length_extension.py` hand-rolls SHA-256's
   compression function from scratch specifically so it can be
   resumed from an arbitrary 8-word state -- the one thing stdlib
   `hashlib` won't expose -- and the forged signatures it produces are
   independently re-verifiable by the real, compiled daemon.
2. **That forged MAC unlocks a privileged debug command with a real
   stack buffer overflow.** `DEBUG-UNLOCK`'s forged signature flips on
   `DEBUG-DUMP`, a debug echo command that should never have shipped
   reachable at all -- and which copies an attacker-controlled-length
   buffer into a fixed 64-byte stack array via `memcpy()` with **no
   bounds check against the destination's size**. That's a genuine,
   unmodified stack smash: it overwrites the saved frame pointer and
   return address. The included exploit (`scripts/exploit_chain.py`)
   is a real ret2win: it hijacks the return address to jump to a
   function already compiled into the binary -- `backdoor_shell()` --
   that is never called by any normal control-flow path (that absence
   of any `call` to it is itself the tell once you're reading the
   disassembly), achieving genuine code execution, not just a crash.

Reverse-engineer the stripped `ironcored` binary (`objdump -d`,
Ghidra, radare2, or just `strings`) to confirm the scheme really is
raw SHA-256 concatenation (**not** HMAC) and to recover the secret
length and the two privileged command suffixes the protocol
recognizes. Run the real length-extension forge against the live
service to unlock the debug command, then reverse-engineer the
overflow and the backdoor function's address to pull off the overflow
for real RCE. Use the credential the backdoor leaks for an SSH
foothold, then a sudo/GTFOBins (`find`) privilege escalation. 10 real
flags, no decoys.

## Two deliberate, disclosed realism tradeoffs

**1. The signing secret's length is disclosed (not its value).** A
real length-extension attack needs the length of the secret prefix to
compute SHA-256's glue padding correctly; it never needs the secret's
*value*. `ironcored`'s own leftover pre-audit debug build tag (findable
with plain `strings`, zero reversing required) states `keylen=16`
alongside a description of the scheme and the attack. This mirrors how
such lengths leak in the real world (fixed-width key fields, verbose
error messages, config dumps) and keeps this box testing the
length-extension attack itself, rather than turning it into a
brute-force-the-key-length side quest. The secret's *value* is
generated randomly at daemon startup and is never written anywhere,
logged, or guessable -- the attack genuinely never touches it.

**2. The compiled `ironcored` binary disables its stack canary and
PIE** (`-fno-stack-protector -no-pie`), and nothing else. This is
necessary for the overflow to be reliably exploitable in a CTF setting
within a reasonable time budget -- a real stack canary would turn the
overflow into a reliable crash-only bug (still a real vulnerability,
but not a completion-worthy RCE chain for this box), and PIE would
randomize the very "find backdoor\_shell()'s fixed address and ret2win
to it" RE step this box is built around. **System-wide ASLR is left
fully enabled** -- deliberately *not* disabled, and not needed: the
exploit's only target address is `backdoor_shell()`, a fixed location
inside the non-PIE binary's own `.text` section, not a stack or heap
address, so ASLR provides no protection against this particular
attack either way, and disabling it would have been security theater
rather than a real CTF-reliability tradeoff. The underlying bugs -- a
hash misused as a MAC, and a real `memcpy()` with no bound check
against its destination's size -- are both completely real and
completely unmodified either way.

> "SHA-256 is a cryptographically secure hash function. There is no
> feasible way to produce a valid signature without knowing the
> secret." -- see [`STORY.md`](STORY.md) for the full case file, and
> for how this audit engagement closes.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/ironcored.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-god-core/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-god-core:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 8900:8900 -p 22:22 \
    ctf-boxes/ironveil-god-core:latest
```

You'll need a disassembler (Ghidra, radare2) or `objdump -d`/`-s` (and
plain `strings`) to confirm the scheme, recover `CORE_SECRET_LEN`, the
`CORE-SELFTEST`/`DEBUG-UNLOCK` command suffixes, and (after unlocking
`DEBUG-DUMP`) the address of the never-called `backdoor_shell()`
function plus a lone `ret` gadget to fix up stack alignment -- see
`scripts/exploit_chain.py`'s own docstring for exactly why that second
address is needed and how it's found. Then run the real attack chain:

```bash
python3 scripts/exploit_chain.py <host> 8900 \
    --backdoor-addr 0x<addr> --ret-gadget-addr 0x<addr>
```
(the script's defaults match this repo's own reference build -- pass
your own addresses if you recompiled with different flags/compiler.)

`scripts/length_extension.py` is the hand-rolled SHA-256
length-extension primitive, importable and runnable standalone
(`python3 scripts/length_extension.py` self-tests it against a secret
it generates and then pretends not to know).

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file, and the close of
  Wren's audit engagement
