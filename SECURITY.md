# Security policy

## Reporting a finding

Open an issue in this repository.

If you find a case where `verify.js` passes a document it should not, or rejects
one it should accept, that is the finding we most want to hear about.

Please include the shortest input that reproduces it. A synthetic document and a
synthetic key are ideal, and `test-negative.js` already builds both, so a new
case added to that file is the most useful form a report can take.

If you believe the finding should not be described in public before it is fixed,
write to support@safegatelabs.xyz instead of opening an issue. Say what you
have found in as much or as little detail as you are comfortable putting in an
email, and we will agree a channel with you from there. If you would rather send
nothing by email, open an issue that says only that you have a finding to
report, with no details, and we will reply there.

## What we do with a report

- We read it and reply in the issue.
- We say plainly whether the finding affects documents already issued, or only
  this verifier.
- A fix comes with a regression case added to `test-negative.js`, so the
  property you found cannot quietly come back.
- We credit you unless you ask us not to.

We are a small team and we are not going to publish a response-time promise we
have not proved we can keep. What we will say is that a person reads these and
answers, rather than a robot acknowledging receipt.

## Scope

In scope: this verifier, the document contract it enforces, the signing key
registry at `pay.safegatelabs.xyz/.well-known/safegate-keys.json`, and the
discovery document at `/.well-known/x402.json`.

Out of scope: SafeGate's paid endpoints and infrastructure are not part of this
repository. Please do not test against them. Denial of service, volumetric
testing, and anything that would affect other people's documents are not
welcome. Describe what you suspect and we will test it ourselves.

## What this verifier does not claim

Worth repeating here, because a report built on the wrong assumption costs you
time. A passing verdict proves two things: that the sealed parts of the document
are unaltered, and that the signing key is the one SafeGate publishes. It does
not establish who holds that key, and it does not mean any goods were delivered.
The documents say so themselves, in fields this tool requires to be present and
to say exactly that.

So "SafeGate sealed a document about an order that never arrived" is not a
vulnerability. It is the documented limit of what the document claims.

Nurexen Labs, Istanbul, TÜRKİYE.
