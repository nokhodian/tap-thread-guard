package guard

// Source says who decided a rule: the TAP specification or this library.
type Source string

const (
	Spec   Source = "spec"
	Policy Source = "policy"
)

// Rule is the reason for a decision. Text is a verbatim quote when Source is
// Spec (TestSpecQuotesAreVerbatim checks it) and our own wording when it is
// Policy.
type Rule struct {
	ID     string `json:"id"`
	Source Source `json:"source"`
	Ref    string `json:"ref,omitempty"`
	Text   string `json:"text"`
}

// Rules taken from the specification.
var (
	RuleThreadLink = Rule{"thread-link", Spec, "TAIP-4, Specification",
		"Authorization messages MUST include the `id` of the original transaction request in the `thid` attribute of the message."}
	RuleSettleOverOriginal = Rule{"settle-over-original", Spec, "TAIP-4, Settle, amount",
		"If specified, this MUST be less than or equal to the amount in the original transaction message."}
	RuleSettleNotAuthorized = Rule{"settle-not-authorized-amount", Spec, "TAIP-4, Settle, amount",
		"If a `Authorize` message was received with an amount specified, then the amount in the `Settle` message MUST match that value."}
	RuleSettleImplied = Rule{"settle-implied-amount", Spec, "TAIP-4, Settle, amount",
		"If omitted, the full amount from the original transaction message is implied."}
	RuleSender = Rule{"sender-not-in-flow", Spec, "TAIP-4, Security Considerations",
		"This includes verifying that the sender of a message is part of a transaction flow."}
	RuleMessageID = Rule{"message-id-reused", Spec, "TAIP-2, Messaging Methodology, id",
		"The message id, MUST be unique to the sender."}
	RuleExpired = Rule{"message-expired", Spec, "TAIP-2, Messaging Methodology, expires_time",
		"A recipient MUST ignore the message after this time."}
)

// Rules that are this library's own choices.
var (
	RuleMalformed = Rule{"malformed", Policy, "",
		"A message that cannot be read without guessing is rejected."}
	RuleUnsupported = Rule{"unsupported-type", Policy, "",
		"Only Transfer and the six TAIP-4 replies are handled. Other types are rejected, not silently accepted."}
	RuleWaiting = Rule{"waiting-for-request", Policy, "",
		"A reply to an unknown thread may only be early, so it is stored and judged when the request arrives or when the caller expires it."}
	RuleThreadTaken = Rule{"thread-id-taken", Policy, "",
		"Message ids are unique per sender only, but a thid names no sender. The first request to use an id in a tenant keeps it."}
)
