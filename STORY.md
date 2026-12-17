# Case File 8: Core

*"You didn't get the primitive wrong. You got the five lines standing
next to it wrong, and those five lines are where this one actually
lived."* That was Wren's closing line on Sentinel. Core is the box
where Ironveil Systems finally ran out of five-line mistakes to make,
because this time the primitive itself was never deployed correctly
in the first place.

Core is the backbone. Every field-radio network, every remote
diagnostic session, every firmware push Ironveil's engineers have ever
signed off on, eventually routes through this one relay. It is the
single most privileged system in the estate, and it was the box held
back until last -- not because it was technically the hardest to
reverse (Broadcast's math was subtler; Sentinel's timing channel took
more patience to measure), but because the first external audit of
Ironveil's thirty-year-old home-rolled security stack had to end
somewhere, and the engineering org wanted that somewhere to be the
system they were proudest of.

The design doc for Core's command authentication reads, almost word
for word, like an answer key: *"Every privileged command is signed:
SHA-256(secret, command). SHA-256 is a cryptographically secure hash
function. There is no feasible way to produce a valid signature
without knowing the secret."* Correct, every clause of it, in
isolation. SHA-256 is a secure hash. Nobody can invert it or find a
preimage. And yet the signature scheme built on top of that true
sentence is one of the oldest, most specifically-named mistakes in
applied cryptography: concatenating a secret in front of
attacker-reachable data and hashing the result is not a MAC. It is the
textbook setup for a length-extension attack, a misuse so well known
it has its own Wikipedia subsection and its own famous incident
(Flickr's API signature forgery, 2009) -- and the fix has had a name
for just as long: HMAC, which Ironveil's own design doc cites
correctly *elsewhere*, for a different system, and never once applies
here.

Wren's note on this one is longer than usual, because the audit
engagement itself is ending, and there's a pattern worth stating
plainly across all eight boxes rather than just this one. SHA-256 and
MD5 (and SHA-1, and every other Merkle-Damgard hash) don't produce a
digest and then discard their working state -- the digest *is* the
working state, unmodified, output in the clear at the end of the last
block. Anyone who has ever seen one valid `(message, signature)` pair
-- not the secret, not even its value, just its *length* -- can resume
hashing from exactly where the real signer left off, feed in whatever
they want appended after the hash function's own required padding,
and produce a signature for `message || padding || anything` that
verifies as real, because it *is* real: it is the actual output of
`SHA256(secret || message || padding || anything)`, computed correctly,
without the secret ever being read, guessed, or brute-forced at any
point. Core's engineers reached for the right hash. They never asked
what "signing" actually requires beyond hashing something that starts
with a secret.

That got an attacker a forged command the console never issued. It
should have stopped there -- a forged `DEBUG-UNLOCK` toggling on a
bare diagnostic echo command is an embarrassing audit finding, not a
compromise. It didn't stop there, because the "harmless" debug echo
Core shipped behind that toggle copies a caller-supplied, caller-length
buffer into a fixed 64-byte stack array without ever checking that the
two numbers match. That is not a cryptography bug. It is the single
oldest bug in C, running in a function that a correctly-designed
authentication layer should have made unreachable regardless -- and
didn't, because the team's entire threat model for that endpoint began
and ended at "you need a valid signature to get here," which is true,
and which a length-extension forge gets around for free.

Two failures, stacked: a hash misused as a MAC, and a bounds check that
was never written, reachable only because of the first mistake and
devastating only because of the second. Neither one needed the other
to be *possible* -- the overflow would smash the stack regardless of
how `DEBUG-DUMP` got unlocked, and the forged signature would still be
a real forged signature even if `DEBUG-DUMP` had been perfectly safe.
They needed each other to matter. That's the whole shape of this
audit, box after box: not one clever break, but ordinary, nameable
bugs that the Ironveil engineers could have caught by asking the two
most basic questions in this field -- "is this hash actually a MAC?"
and "does this write actually check its bound?" -- and didn't, because
each system was built and reviewed in isolation by people confident
the *next* layer would catch what they missed.

Wren's closing note to the board, in full: *You hired us to find out
whether building your own cryptography in-house, for thirty years,
without an outside audit, was a mistake. It wasn't, not inherently --
plenty of what's in this estate is built correctly. What was a mistake
was assuming "we understand the primitive" is the same claim as "we
deployed it correctly," box after box, system after system, for three
decades, with nobody from outside ever asked to check the difference.
That's not a cryptography finding. That's a process finding, and it's
the only one that actually matters once the report is filed and this
engagement is closed.*
