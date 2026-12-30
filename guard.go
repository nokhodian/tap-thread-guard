// Package guard keeps durable state for Transaction Authorization Protocol
// (TAP) threads and rejects messages that break rules spanning several
// messages. tap-go parses single messages; this package remembers them.
//
// It takes plaintext messages whose signature has already been verified. It
// does no cryptography and no networking.
package guard

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	tap "github.com/TransactionAuthorizationProtocol/tap-go"
	bolt "go.etcd.io/bbolt"
)

// Outcome is the result of judging one message.
type Outcome string

const (
	Accepted Outcome = "accepted" // applied to its thread
	Pending  Outcome = "pending"  // stored, waiting for the original request
	Rejected Outcome = "rejected" // not applied
	Ignored  Outcome = "ignored"  // expired, not applied
)

// Decision is the answer for one delivery.
type Decision struct {
	MessageID string  `json:"messageId"`
	From      string  `json:"from"`
	Type      string  `json:"type"`
	Thread    string  `json:"thread"`
	Outcome   Outcome `json:"outcome"`
	Rule      *Rule   `json:"rule,omitempty"`
	Detail    string  `json:"detail,omitempty"`

	// Duplicate is set if this message was processed before. The other fields
	// then hold its current decision, and nothing was applied again.
	Duplicate bool `json:"duplicate,omitempty"`
	// Conflicts lists accepted Settles that this Authorize contradicts.
	Conflicts []Conflict `json:"conflicts,omitempty"`
	// Released holds the decisions on pending replies this request resolved.
	Released []Decision `json:"released,omitempty"`
}

// AuditEntry is one line of a tenant's log. There is one per delivery, plus one
// per released or expired pending reply and one per late conflict. It holds no
// message body.
type AuditEntry struct {
	Seq       uint64    `json:"seq"`
	At        time.Time `json:"at"`
	Event     string    `json:"event"` // an Outcome, "duplicate" or "conflict"
	MessageID string    `json:"messageId"`
	From      string    `json:"from"`
	Type      string    `json:"type"`
	Thread    string    `json:"thread"`
	Digest    string    `json:"digest"`
	Rule      *Rule     `json:"rule,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// Store is a database file. One process can have it open at a time.
type Store struct {
	db  *bolt.DB
	now func() time.Time
	// beforeCommit runs inside the transaction. Tests use it to kill the process.
	beforeCommit func()
}

// Open opens or creates the database at path.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	return &Store{db: db, now: time.Now, beforeCommit: func() {}}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Tenant is a view of one tenant's data. No method reaches another tenant's.
type Tenant struct {
	store *Store
	name  string
}

// Tenant returns the view for name. The name must come from the caller's own
// authentication, never from a message.
func (s *Store) Tenant(name string) (*Tenant, error) {
	if name == "" || len(name) > maxIDLen {
		return nil, fmt.Errorf("tenant name must have 1 to %d bytes", maxIDLen)
	}
	return &Tenant{s, name}, nil
}

// Process judges one delivery and commits the result before it returns.
// Acknowledge the delivery only if the error is nil. After an error, or a crash
// before the acknowledgement, deliver the same message again.
func (t *Tenant) Process(raw []byte) (Decision, error) {
	m, parseErr := parse(raw)
	var d Decision
	err := t.update(func(b *buckets) error {
		var err error
		d, err = b.process(m, parseErr, raw)
		return err
	})
	if err != nil {
		return Decision{}, err
	}
	return d, nil
}

// Expire rejects replies that have been pending since before cutoff.
func (t *Tenant) Expire(cutoff time.Time) ([]Decision, error) {
	var out []Decision
	err := t.update(func(b *buckets) error {
		out = nil
		all, err := b.allPending()
		if err != nil {
			return err
		}
		for _, p := range all {
			if !p.Received.Before(cutoff) {
				continue
			}
			m, err := parse(p.Raw)
			if err != nil {
				return fmt.Errorf("stored message: %w", err)
			}
			d, err := b.finish(m, Rejected, &ruleError{RuleThreadLink, "no request with id " + m.thread() + " arrived in time"}, nil)
			if err != nil {
				return err
			}
			if err := b.pending.Bucket([]byte(m.thread())).Delete(p.key); err != nil {
				return err
			}
			out = append(out, d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Thread returns one thread, or nil if this tenant does not know it.
func (t *Tenant) Thread(id string) (*Thread, error) {
	var th *Thread
	err := t.view(func(b *buckets) error {
		var err error
		th, err = b.thread(id)
		return err
	})
	return th, err
}

// Threads returns all threads of this tenant.
func (t *Tenant) Threads() ([]Thread, error) {
	var out []Thread
	err := t.view(func(b *buckets) error {
		return b.threads.ForEach(func(_, v []byte) error {
			var th Thread
			if err := json.Unmarshal(v, &th); err != nil {
				return err
			}
			out = append(out, th)
			return nil
		})
	})
	return out, err
}

// Audit returns log entries with a sequence number above after. The log is
// written in the same transaction as the state, so a consumer that stores the
// last number it handled misses nothing after a crash.
func (t *Tenant) Audit(after uint64) ([]AuditEntry, error) {
	var out []AuditEntry
	err := t.view(func(b *buckets) error {
		c := b.audit.Cursor()
		for k, v := c.Seek(seqKey(after + 1)); k != nil; k, v = c.Next() {
			var e AuditEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// buckets is one tenant's data within one transaction.
type buckets struct {
	messages, threads, pending, audit *bolt.Bucket
	now                               time.Time
}

type record struct {
	Digest   string   `json:"digest"`
	Decision Decision `json:"decision"`
}

type pendingReply struct {
	Received time.Time `json:"received"`
	Raw      []byte    `json:"raw"`
	key      []byte
}

func (t *Tenant) update(fn func(*buckets) error) error {
	return t.store.db.Update(func(tx *bolt.Tx) error {
		root, err := tx.CreateBucketIfNotExists([]byte(t.name))
		if err != nil {
			return err
		}
		b := &buckets{now: t.store.now().UTC()}
		for name, dst := range b.byName() {
			if *dst, err = root.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		if err := fn(b); err != nil {
			return err
		}
		t.store.beforeCommit()
		return nil
	})
}

func (t *Tenant) view(fn func(*buckets) error) error {
	return t.store.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket([]byte(t.name))
		if root == nil {
			return nil // nothing stored for this tenant yet
		}
		b := &buckets{}
		for name, dst := range b.byName() {
			*dst = root.Bucket([]byte(name))
		}
		return fn(b)
	})
}

func (b *buckets) byName() map[string]**bolt.Bucket {
	return map[string]**bolt.Bucket{
		"messages": &b.messages, "threads": &b.threads, "pending": &b.pending, "audit": &b.audit,
	}
}

func (b *buckets) process(m *message, parseErr error, raw []byte) (Decision, error) {
	if parseErr != nil {
		// Not remembered by id: a message we cannot read must not block a
		// readable one.
		var re *ruleError
		if !errors.As(parseErr, &re) {
			return Decision{}, parseErr
		}
		d := decide(m, Rejected, re)
		return d, b.log(string(Rejected), m, d.Rule, d.Detail)
	}

	var seen record
	found, err := get(b.messages, messageKey(m), &seen)
	if err != nil {
		return Decision{}, err
	}
	if found && seen.Digest == m.digest {
		d := seen.Decision
		d.Duplicate = true
		return d, b.log("duplicate", m, d.Rule, "already "+string(d.Outcome))
	}
	if found {
		// Same id, other content: not a duplicate. The first one stands.
		d := decide(m, Rejected, &ruleError{RuleMessageID,
			"this sender already used the id for other content, digest " + seen.Digest[:12]})
		return d, b.log(string(Rejected), m, d.Rule, d.Detail)
	}

	if re := expired(m, b.now); re != nil {
		return b.finish(m, Ignored, re, nil)
	}
	th, err := b.thread(m.thread())
	if err != nil {
		return Decision{}, err
	}
	switch {
	case m.Type == tap.TypeTransfer && th != nil:
		return b.finish(m, Rejected, &ruleError{RuleThreadTaken, "thread " + th.ID + " was opened by " + th.Events[0].From}, nil)
	case m.Type == tap.TypeTransfer:
		return b.open(m)
	case m.thread() == m.ID:
		return b.finish(m, Rejected, &ruleError{RuleThreadLink, "the reply names no original request"}, nil)
	case th == nil:
		return b.park(m, raw)
	default:
		return b.reply(th, m)
	}
}

// open starts a thread and judges the replies that came before it.
func (b *buckets) open(m *message) (Decision, error) {
	th := newThread(m)
	if err := put(b.threads, []byte(th.ID), th); err != nil {
		return Decision{}, err
	}
	d, err := b.finish(m, Accepted, nil, nil)
	if err != nil {
		return Decision{}, err
	}
	waiting, err := b.pendingFor([]byte(th.ID))
	if err != nil || len(waiting) == 0 {
		return d, err
	}
	var replies []*message
	for _, p := range waiting {
		r, err := parse(p.Raw)
		if err != nil {
			return Decision{}, fmt.Errorf("stored message: %w", err)
		}
		replies = append(replies, r)
	}
	// Authorizes first, so that a wrong Settle is rejected instead of being
	// accepted and then reported as a conflict.
	slices.SortStableFunc(replies, func(x, y *message) int {
		return rank(x) - rank(y)
	})
	for _, r := range replies {
		rd, err := b.reply(th, r)
		if err != nil {
			return Decision{}, err
		}
		d.Released = append(d.Released, rd)
	}
	return d, b.pending.DeleteBucket([]byte(th.ID))
}

func rank(m *message) int {
	if m.Type == tap.TypeAuthorize {
		return 0
	}
	return 1
}

// reply judges a message against a known thread and applies it if it is good.
func (b *buckets) reply(th *Thread, m *message) (Decision, error) {
	if re := expired(m, b.now); re != nil {
		return b.finish(m, Ignored, re, nil)
	}
	if re := th.check(m); re != nil {
		return b.finish(m, Rejected, re, nil)
	}
	conflicts := th.lateConflicts(m)
	th.append(m)
	th.Conflicts = append(th.Conflicts, conflicts...)
	if err := put(b.threads, []byte(th.ID), th); err != nil {
		return Decision{}, err
	}
	return b.finish(m, Accepted, nil, conflicts)
}

func (b *buckets) park(m *message, raw []byte) (Decision, error) {
	pb, err := b.pending.CreateBucketIfNotExists([]byte(m.thread()))
	if err != nil {
		return Decision{}, err
	}
	seq, err := pb.NextSequence()
	if err != nil {
		return Decision{}, err
	}
	if err := put(pb, seqKey(seq), pendingReply{Received: b.now, Raw: raw}); err != nil {
		return Decision{}, err
	}
	return b.finish(m, Pending, &ruleError{RuleWaiting, "no request with id " + m.thread() + " yet"}, nil)
}

// finish remembers the decision for the message id and logs it.
func (b *buckets) finish(m *message, o Outcome, re *ruleError, conflicts []Conflict) (Decision, error) {
	d := decide(m, o, re)
	d.Conflicts = conflicts
	if err := put(b.messages, messageKey(m), record{m.digest, d}); err != nil {
		return Decision{}, err
	}
	if err := b.log(string(o), m, d.Rule, d.Detail); err != nil {
		return Decision{}, err
	}
	for _, c := range conflicts {
		if err := b.log("conflict", m, &c.Rule, c.SettleID+": "+c.Detail); err != nil {
			return Decision{}, err
		}
	}
	return d, nil
}

func decide(m *message, o Outcome, re *ruleError) Decision {
	d := Decision{MessageID: m.ID, From: m.From, Type: m.Type, Thread: m.thread(), Outcome: o}
	if re != nil {
		d.Rule, d.Detail = &re.rule, re.detail
	}
	return d
}

func (b *buckets) log(event string, m *message, rule *Rule, detail string) error {
	seq, err := b.audit.NextSequence()
	if err != nil {
		return err
	}
	return put(b.audit, seqKey(seq), AuditEntry{
		Seq: seq, At: b.now, Event: event, MessageID: m.ID, From: m.From,
		Type: m.Type, Thread: m.thread(), Digest: m.digest, Rule: rule, Detail: detail,
	})
}

func (b *buckets) thread(id string) (*Thread, error) {
	var th Thread
	found, err := get(b.threads, []byte(id), &th)
	if !found || err != nil {
		return nil, err
	}
	return &th, nil
}

func (b *buckets) pendingFor(thread []byte) ([]pendingReply, error) {
	pb := b.pending.Bucket(thread)
	if pb == nil {
		return nil, nil
	}
	var out []pendingReply
	err := pb.ForEach(func(k, v []byte) error {
		p := pendingReply{key: slices.Clone(k)}
		if err := json.Unmarshal(v, &p); err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

func (b *buckets) allPending() ([]pendingReply, error) {
	var out []pendingReply
	err := b.pending.ForEachBucket(func(thread []byte) error {
		p, err := b.pendingFor(thread)
		out = append(out, p...)
		return err
	})
	return out, err
}

// messageKey joins sender and id without ambiguity. TAIP-2 makes an id unique
// to its sender, so the id alone would mix up two senders.
func messageKey(m *message) []byte {
	k, _ := json.Marshal([]string{m.From, m.ID}) // strings always marshal
	return k
}

func seqKey(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func put(b *bolt.Bucket, key []byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(key, data)
}

func get(b *bolt.Bucket, key []byte, v any) (bool, error) {
	data := b.Get(key)
	if data == nil {
		return false, nil
	}
	return true, json.Unmarshal(data, v)
}
