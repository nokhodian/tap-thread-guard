package guard

import (
	"fmt"
	"slices"
	"time"

	tap "github.com/TransactionAuthorizationProtocol/tap-go"
)

// Thread is what one tenant knows about one transaction. TAIP-4 shares no
// state between agents, so this is a local view built from accepted messages.
type Thread struct {
	ID           string     `json:"id"`
	Asset        string     `json:"asset"`
	Amount       string     `json:"amount,omitempty"` // of the Transfer
	Participants []string   `json:"participants"`
	Events       []Event    `json:"events"` // accepted messages, in arrival order
	Conflicts    []Conflict `json:"conflicts,omitempty"`
}

// Event is one accepted message.
type Event struct {
	MessageID string `json:"messageId"`
	From      string `json:"from"`
	Type      string `json:"type"`
	Amount    string `json:"amount,omitempty"`
}

// Conflict is a violation found too late to reject: the Settle was accepted
// before the Authorize it disagrees with arrived.
type Conflict struct {
	SettleID    string `json:"settleId"`
	AuthorizeID string `json:"authorizeId"`
	Rule        Rule   `json:"rule"`
	Detail      string `json:"detail"`
}

func newThread(m *message) *Thread {
	body := m.body.(*tap.TransferBody)
	t := &Thread{ID: m.ID, Asset: body.Asset, Amount: m.amount}
	add := func(did string) {
		if did != "" && !slices.Contains(t.Participants, did) {
			t.Participants = append(t.Participants, did)
		}
	}
	add(m.From)
	for _, did := range m.To {
		add(did)
	}
	for _, a := range body.Agents {
		add(a.ID)
	}
	t.append(m)
	return t
}

func (t *Thread) append(m *message) {
	t.Events = append(t.Events, Event{m.ID, m.From, m.Type, m.amount})
}

// settled returns the amount a Settle stands for and how to describe it. It is
// "" only if neither the Settle nor the Transfer names an amount.
func (t *Thread) settled(amount string) (value, label string) {
	if amount != "" {
		return amount, "settle amount " + amount
	}
	return t.Amount, fmt.Sprintf("settle amount omitted, which means %s (%q)", t.Amount, RuleSettleImplied.Text)
}

// check applies the cross-message rules to a reply. A nil error means the
// reply is acceptable now.
func (t *Thread) check(m *message) *ruleError {
	if !slices.Contains(t.Participants, m.From) {
		return &ruleError{RuleSender, m.From + " is not named in the original request"}
	}
	if m.Type != tap.TypeSettle {
		return nil
	}
	amount, label := t.settled(m.amount)
	if m.amount != "" && t.Amount != "" && cmp(m.amount, t.Amount) > 0 {
		return &ruleError{RuleSettleOverOriginal, label + " is above the original amount " + t.Amount}
	}
	for _, e := range t.Events {
		if mismatch(e, amount) {
			return &ruleError{RuleSettleNotAuthorized,
				fmt.Sprintf("%s, but %s authorized %s in %s", label, e.From, e.Amount, e.MessageID)}
		}
	}
	return nil
}

// lateConflicts reports accepted Settles that a newly arrived Authorize
// contradicts.
func (t *Thread) lateConflicts(m *message) []Conflict {
	if m.Type != tap.TypeAuthorize {
		return nil
	}
	var out []Conflict
	auth := Event{m.ID, m.From, m.Type, m.amount}
	for _, e := range t.Events {
		if e.Type != tap.TypeSettle {
			continue
		}
		if amount, label := t.settled(e.Amount); mismatch(auth, amount) {
			out = append(out, Conflict{e.MessageID, m.ID, RuleSettleNotAuthorized,
				fmt.Sprintf("%s already accepted, but this message authorizes %s", label, m.amount)})
		}
	}
	return out
}

// mismatch reports whether e is an Authorize with an amount other than amount.
func mismatch(e Event, amount string) bool {
	return e.Type == tap.TypeAuthorize && e.Amount != "" && amount != "" && cmp(e.Amount, amount) != 0
}

func expired(m *message, now time.Time) *ruleError {
	if m.ExpiresAt != nil && now.After(*m.ExpiresAt) {
		return &ruleError{RuleExpired, "expired at " + m.ExpiresAt.Format(time.RFC3339)}
	}
	return nil
}
