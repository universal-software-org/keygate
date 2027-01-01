# keygate bridge rules

**Status: approved by the user on 2027-01-01 (warm phone unlock & lock-now delivery; before that 2026-12-30).** This file and `bridge.qnt` are locked by hash in `spec.lock`, and the code has
to follow them. A failing check is never fixed by loosening a rule.

The bridge carries requests to the paired phone and answers back. It never signs and is trusted with delivery only: keygate
checks every approval and pairing itself (`SPEC.md`). These rules are about what the bridge tells the phone and keygate, and
what it keeps.

**In short:** a pairing secret works once and in time, only the paired phone is served, a request that has ended stays ended,
and the phone is never told something was signed when keygate did not say so.

## Words used
- **Pairing:** the time a QR code is up. It has one secret, which lasts two minutes.
- **Candidate:** the phone that sent that secret, until the user confirms it at the PC or the pairing ends.
- **Request:** one login that keygate asks the phone about, with its own random id. keygate **closes** it, signed or not.
- **Answer:** the phone's approval or denial, which the bridge passes to keygate and then waits up to 5 seconds on.
- **Unlock wait:** a request waits at the PC for the vault to be unlocked, and the phone is told only that.
- **Warm unlock offer:** an opaque encrypted split-secret blob, epoch, and deadline from keygate while warm phone unlock is armed, which the bridge forwards to the paired phone without reading.

## Rules

| # | Name in the model | Rule | What it prevents |
|---|---|---|---|
| 1 | `secretOnce` | A pairing secret is taken once. | A second phone that read the QR code taking the first one's place. |
| 2 | `secretFresh` | A secret is taken only while its pairing is open and before its time is up. An older pairing's secret is not. | A photographed QR code being used later. |
| 3 | `addressFrozen` | The pairing code keygate is given covers the first usable address of that pairing, also if the network changed since. | The phone and the PC showing different codes because of a new DHCP lease. |
| 4 | `oneCandidate` | There is at most one candidate, and it is the phone that used the open pairing's secret. A refused `pair` message changes nothing. | Someone without the secret replacing the candidate's keys. |
| 5 | `confirmedByKeygate` | A candidate is confirmed only when keygate names its connection key as the paired phone's. | The bridge telling a phone it is paired when another one is. |
| 6 | `endRefuses` | When a pairing ends, a candidate that was not confirmed is refused. | A phone waiting for ever, or taken up by a later pairing. |
| 7 | `pairedOnly` | Only the paired phone's answers, warm unlocks, and lock-now commands go to keygate. Without a phone, incoming requests are dropped, there are no requests, nothing is offered (including warm unlock offers), and no unlock wait. | A removed phone still approving, unlocking, locking, or reading requests, or a stale request/offer leaking to the next phone. |
| 8 | `outcomeTrue` | The phone hears `signed` or `refused` only as keygate closed that request, and `not_accepted` only if keygate said so or could not be told. If the bridge no longer knows the end, it says `gone`. | A phone showing "signed" for a login that was not, or the other way round. |
| 9 | `noResurrection` | A request that was closed, or dropped with the phone, does not come back. | An old request being approved again. |
| 10 | `bounded` | The bridge keeps at most 64 requests and 64 ends of closed ones. | Memory growing without end. |
| 11 | `endIsTold` | When a request is closed while no answer for it is waiting in the bridge, the phone is pushed to look again. | A notification staying on the phone for a request that was answered at the PC. |
| 12 | `noStaleOffered` | A request or warm unlock offer past its time is not offered to the phone, even before keygate clears or closes it. | The phone asking for a fingerprint for something that can no longer be signed or unlocked. |
| 13 | `unlockHonest` | An unlock wait belongs to the phone paired when it began, and ends when the vault opens. | "Unlock Keygate on the PC" staying up after it was done. |
| 14 | `vaultAsTold` | What the bridge says about the vault being open and warm unlock being armed is only what keygate last said. Forwarding a phone unlock or lock-now never changes the bridge's reported vault state on its own. | The phone showing an open vault that is locked, or believing a phone unlock/lock succeeded before keygate confirmed it. |
| 15 | `refusalThrottled` | Pushes about requests refused for the vault are at least three minutes apart. | A retrying agent making the phone ring over and over. |

## What is assumed of keygate
The bridge does not check these, so the rules above hold only as far as keygate does them:
- Every request has a new id, and only a request it asked about is closed or refused.
- It opens a pairing only while there is no phone.
- It asks for the unlock (`AskUnlock`) only while its vault is locked.
- It checks every approval, including that the request's time is not up. The bridge passes on an answer for a request that
  is past its time and not yet closed.

## What the model covers
The search is in three parts, each with 4 time steps, and every order of the events in it:
- **Pairing:** two pairings, two phones, an address that appears, changes and goes, `pair` messages at any time after the QR
  code was shown, keygate naming either phone, and removing the phone.
- **Requests:** 2 requests, with room for 1 at a time and 1 remembered end; answers on 2 connections at once that reach
  keygate or do not; keygate closing, refusing an answer or saying nothing; removing the phone and pairing either one again.
- **Vault:** opening and locking, the unlock wait, refusals with the screen locked or not, one request, and the phone coming
  and going.
- **Warm:** arming, expiring, and clearing warm unlock offers, forwarding phone unlock/refresh and lock-now commands, and removing or replacing the phone.

The small numbers stand for the real ones (64 requests and ends, 120 s, 100 s, 5 s, 180 s).

## What it leaves out
- TLS, the certificate, the phone's signatures and the comparison of the secret. They get ordinary tests.
- Files (certificate and push token), the push token itself, and whether a push is delivered. A push counts as sent.
- A restart of the bridge, which forgets all of this. keygate then tells it again, and a new certificate is made for an open pairing.
- What keygate does when the address changes during a pairing: it opens a new one with a new secret.
- The connection pools and limits on strangers (`serve.rs`).
- Keys, advertised endpoints and the last refusal in the `state` reply. Opening the vault does not clear that refusal, nor
  the three minutes of rule 15.
- An extra push: when two connections answer one request and one gives up, the phone can be pushed although the other
  answer is still with keygate. This is harmless, so rule 11 only says when a push must come.
- Where one step of the bridge is several in the code. The model takes each message and each `pair` as one step, which the
  lock around the bridge's state gives.

## Running it
`bash scripts/verify-bridge-formal.sh` (Java 21 and Node). It checks the locked spec, all rules over every state of each part,
that the model really reaches the cases that matter (a confirmed pairing, an address change during a pairing with the first one
kept, a second and an expired secret, each outcome of an answer, a request past its time, removal with a request waiting, a
second and a held-back refusal push, an unlock wait ended by the vault), and that 25 deliberate bugs are each caught by the rule
that should catch them.
