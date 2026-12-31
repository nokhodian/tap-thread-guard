# tap-thread-guard

Remembers [Transaction Authorization Protocol](https://tap.rsvp) (TAP) threads and rejects messages that are valid alone but wrong in their thread.

A small Go library and CLI on top of [tap-go](https://github.com/TransactionAuthorizationProtocol/tap-go). A prototype built with AI coding agents. Not affiliated with Notabene or the TAP project. **All messages in the tests and the demo are synthetic.**

## The problem

Some TAP rules span several messages. [TAIP-4](https://github.com/TransactionAuthorizationProtocol/TAIPs/blob/6aedad2ea3fbe7dafb55521ad4b1b9782d73d4a0/TAIPs/taip-4.md#settle) says this about the amount in a `Settle`:

> If specified, this MUST be less than or equal to the amount in the original transaction message. If a `Authorize` message was received with an amount specified, then the amount in the `Settle` message MUST match that value.

It also says that "each agent must maintain their own state". So a receiver needs a memory that survives crashes, repeated and reordered deliveries, and that keeps its customers apart.

tap-go leaves that to its caller. This was checked at v0.12.0, commit [`37ff79f`](https://github.com/TransactionAuthorizationProtocol/tap-go/tree/37ff79f23026c57dd3344ede229787f2a6eb0516): [`ParseBody`](https://github.com/TransactionAuthorizationProtocol/tap-go/blob/37ff79f23026c57dd3344ede229787f2a6eb0516/parse.go) reads one message and keeps nothing, and [`NewSettleMessage`](https://github.com/TransactionAuthorizationProtocol/tap-go/blob/37ff79f23026c57dd3344ede229787f2a6eb0516/settle.go) copies `thid` and `amount` without comparing them to anything. That is a reasonable scope for a message library, not a bug.

## Run it

Needs Go 1.26.12 or later (tap-go requires it), and network access the first time to download modules.

```sh
go test ./...
./demo/run.sh
```

The demo reads three small synthetic streams in [`demo/`](demo), with `did:example` identities. Its output is saved in [`demo/output.txt`](demo/output.txt).

On your own messages, one plaintext JSON message per line:

```sh
go build -o bin/tapguard ./cmd/tapguard
bin/tapguard ingest --db guard.db --tenant my-tenant messages.ndjson
bin/tapguard threads --db guard.db --tenant my-tenant
bin/tapguard audit --db guard.db --tenant my-tenant
bin/tapguard expire --db guard.db --tenant my-tenant --older-than 24h
```

As a library:

```go
tenant, err := store.Tenant("my-tenant") // from your authentication, never from the message
decision, err := tenant.Process(raw)     // raw: plaintext, signature already verified
if err == nil {
	// The decision is on disk. Acknowledge the delivery.
}
```

## Rules from the specification

Each rejection quotes its clause. A test compares the quotes with the copies in [`spec/`](spec).

| Rule | Clause |
|---|---|
| `thread-link` | TAIP-4: "Authorization messages MUST include the `id` of the original transaction request in the `thid` attribute of the message." |
| `settle-over-original` | TAIP-4: "If specified, this MUST be less than or equal to the amount in the original transaction message." |
| `settle-not-authorized-amount` | TAIP-4: "If a `Authorize` message was received with an amount specified, then the amount in the `Settle` message MUST match that value." |
| The same, with no amount in the `Settle` | TAIP-4: "If omitted, the full amount from the original transaction message is implied." |
| `sender-not-in-flow` | TAIP-4, on verifying messages: "This includes verifying that the sender of a message is part of a transaction flow." |
| `message-id-reused` | TAIP-2: "The message id, MUST be unique to the sender." |
| `message-expired` | TAIP-2: "A recipient MUST ignore the message after this time." |

## Choices that are mine, not the specification's

**Repeated and reused ids**
- A message counts as a duplicate if tenant, sender, id and content all match. Whitespace and key order do not matter. The answer is the current decision on the first copy.
- The same id with other content is **not** a duplicate. The first message stands and the second is rejected.
- TAIP-2 makes ids unique per sender, but a `thid` names no sender. If two senders open a thread with the same id, the first one keeps it.

**Order**
- A reply to an unknown thread may only be early. It is stored as `pending` and judged when the request arrives. `expire` rejects the ones that never get a request, and that is final.
- When a request arrives, waiting `Authorize` messages are applied before the other waiting replies.
- If a `Settle` was accepted and a contradicting `Authorize` arrives later, nothing can be undone. The `Authorize` is accepted and a `conflict` is recorded on the thread and in the audit log.
- Order means arrival order. `created_time` is not used, because the sender chooses it.

**Amounts**
- Amounts are compared as exact decimals, so `90` matches `90.00`.
- If two `Authorize` messages name different amounts, no `Settle` can match both, so all are rejected. TAIP-4 does not say whether a later one replaces an earlier one.
- Several `Settle` messages on one thread are fine, as in TAIP-4's own diagrams. They are not added up.

**Senders and flow**
- "Part of a transaction flow" is read as: named in the `Transfer` as `from`, in `to`, or in `agents`.
- TAIP-4 calls its state machines "potential" and says other agents need not comply with a `Reject` or `Cancel`. So a `Settle` without an `Authorize`, or after a `Reject`, is recorded and not rejected.

**Input**
- A repeated JSON key is rejected, also when only the case differs (`amount` and `AMOUNT`). Go would check one value and another reader might settle the other.

## Correctness under failure

The decision, the thread and the audit entry are written in one [bbolt](https://github.com/etcd-io/bbolt) transaction, synced to disk before `Process` returns. bbolt is pure Go and allows one writer at a time, so updates cannot overwrite each other.

- **Crash before the commit:** nothing is stored. The next delivery is processed normally.
- **Crash after the commit, before the acknowledgement:** the next delivery is a duplicate and carries the stored decision.

"Once" covers this store, not what the caller does next. If you act on decisions, for example by releasing funds, read them from the audit log with `Audit(after)` and save the last number you handled. The log is written with the state, so no decision is missed, including those on replies released by a later request.

Each tenant has its own bucket. A `Tenant` value can only reach that bucket.

## What the tests cover

| Test | Covers |
|---|---|
| `TestDuplicateDelivery`, `TestConcurrentDeliveriesApplyOnce` | Repeated delivery, also from 4 goroutines at once |
| `TestConcurrentUpdatesAreNotLost` | 40 different messages on one thread from 4 goroutines at once: every update must survive |
| `TestSameIDWithOtherContentIsNotADuplicate` | A reused id |
| `TestEveryArrivalOrder` | All 6 orders of `Transfer`, `Authorize`, `Settle`, for a right, a wrong and an omitted amount |
| `TestCrashBetweenCommitAndAck`, `TestCrashBeforeCommitLeavesNothing`, `TestCrashWhileReleasingPendingReplies` | A child process that is really killed at that point, then the store reopened |
| `TestSettleAmounts` | Above the original, different from the authorized amount, omitted, and 10 more cases |
| `TestUnknownThread`, `TestReplyWithoutThid` | Thread links |
| `TestTenantsWithTheSameIDsAreIsolated` | Two tenants, same ids, other content |
| `TestSenderMustBePartOfTheFlow`, `TestExpiredMessages`, `TestMalformedInput` | The remaining rules |

## What is simulated

The messages, the identities, the transfers and the delivery. A line of output stands in for the acknowledgement. The process kills are real.

## Not covered

- **Cryptography.** No signatures, encryption or DID resolution. The input must already be verified, for example by tap-go's `Client.Receive`. An unverified `from` makes the sender rule worthless.
- **Networking.** No transport, queue or retries.
- **Any Notabene system.** Nothing here was run against one, and nothing is claimed about how one works.
- **Other message types.** Only `Transfer` and the six TAIP-4 replies. `Payment`, `Lock`, `Capture` and others are rejected as unsupported.
- **Agents added later.** `AddAgents` and similar messages are unsupported, so a legitimate agent that joins after the `Transfer` is rejected.
- **`expiry` in the body** of a `Transfer` or `Authorize`, and `settlementAddress` checks.
- **Different assets.** An `Authorize` can name another `settlementAsset`. Amounts are still compared as plain numbers, as TAIP-4 gives no conversion.
- **Reversals.** A `Revert` is recorded, but the `Settle` that follows is checked like any other.
- **A `Transfer` without an amount.** TAIP-3 allows it for NFTs and requires an amount for fungible tokens. The guard does not check which kind the asset is, so it accepts both. There is then no original amount to compare with.
- **Power loss.** The tests kill the process, not the machine.
- **Scale and data protection.** One file, one process, one writer. Waiting replies are stored unencrypted, their number is not limited, and the audit log is not tamper-evident.

## Licence

MIT. tap-go (MIT) and bbolt (MIT) are unmodified dependencies. The TAIP texts in `spec/` are CC0.
