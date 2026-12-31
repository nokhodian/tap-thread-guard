package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tap "github.com/TransactionAuthorizationProtocol/tap-go"
	didcomm "github.com/notabene-id/go-didcomm"
)

const (
	orig  = "did:example:originator-vasp"
	benef = "did:example:beneficiary-vasp"
	addr  = "eip155:1:0x0000000000000000000000000000000000000001"
)

// Messages are built with tap-go's own constructors, then given fixed ids.

func encode(t testing.TB, id string, m *didcomm.Message, err error) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	m.ID = id
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func transfer(t testing.TB, id, amount string) []byte {
	m, err := tap.NewTransferMessage(orig, []string{benef}, &tap.TransferBody{
		Asset: "eip155:1/slip44:60", Amount: amount,
		Agents: []tap.Agent{{ID: orig, For: tap.NewForField("did:example:alice")}, {ID: benef}},
	})
	return encode(t, id, m, err)
}

func authorize(t testing.TB, id, thid, amount string) []byte {
	m, err := tap.NewAuthorizeMessage(benef, []string{orig}, thid, &tap.AuthorizeBody{SettlementAddress: addr, Amount: amount})
	return encode(t, id, m, err)
}

func settle(t testing.TB, id, thid, amount string) []byte {
	m, err := tap.NewSettleMessage(orig, []string{benef}, thid, &tap.SettleBody{SettlementAddress: addr, Amount: amount})
	return encode(t, id, m, err)
}

// edit changes top-level fields of an encoded message.
func edit(t testing.TB, raw []byte, fields map[string]any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		m[k] = v
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func open(t testing.TB, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func tenantOf(t testing.TB, s *Store, name string) *Tenant {
	t.Helper()
	tn, err := s.Tenant(name)
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

func newTenant(t testing.TB) *Tenant {
	return tenantOf(t, open(t, filepath.Join(t.TempDir(), "db")), "tenant-a")
}

func process(t testing.TB, tn *Tenant, raw []byte) Decision {
	t.Helper()
	d, err := tn.Process(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func want(t testing.TB, d Decision, o Outcome, rule string) {
	t.Helper()
	got := ""
	if d.Rule != nil {
		got = d.Rule.ID
	}
	if d.Outcome != o || got != rule {
		t.Fatalf("%s: got %s %q (%s), want %s %q", d.MessageID, d.Outcome, got, d.Detail, o, rule)
	}
}

func events(t testing.TB, tn *Tenant, thread string) string {
	t.Helper()
	th, err := tn.Thread(thread)
	if err != nil {
		t.Fatal(err)
	}
	if th == nil {
		return "none"
	}
	var ids []string
	for _, e := range th.Events {
		ids = append(ids, e.MessageID)
	}
	return strings.Join(ids, " ")
}

func auditLog(t testing.TB, tn *Tenant) string {
	t.Helper()
	entries, err := tn.Audit(0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i, e := range entries {
		if e.Seq != uint64(i+1) {
			t.Fatalf("audit entry %d has sequence %d", i, e.Seq)
		}
		out = append(out, e.Event+":"+e.MessageID)
	}
	return strings.Join(out, " ")
}

func equal(t testing.TB, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSpecQuotesAreVerbatim(t *testing.T) {
	for _, r := range []Rule{RuleThreadLink, RuleSettleOverOriginal, RuleSettleNotAuthorized,
		RuleSettleImplied, RuleSender, RuleMessageID, RuleExpired} {
		file := "spec/" + strings.ToLower(r.Ref[:6]) + ".md"
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if r.Source != Spec || !strings.Contains(string(text), r.Text) {
			t.Errorf("%s: not a verbatim quote from %s", r.ID, file)
		}
	}
}

func TestDuplicateDelivery(t *testing.T) {
	tn := newTenant(t)
	want(t, process(t, tn, transfer(t, "t1", "100")), Accepted, "")
	s := settle(t, "s1", "t1", "100")
	if d := process(t, tn, s); d.Duplicate {
		t.Fatal("first delivery reported as duplicate")
	}
	// The second copy has other whitespace and key order.
	for _, raw := range [][]byte{s, edit(t, s, nil)} {
		d := process(t, tn, raw)
		want(t, d, Accepted, "")
		if !d.Duplicate {
			t.Fatal("redelivery not reported as duplicate")
		}
	}
	equal(t, events(t, tn, "t1"), "t1 s1")
	equal(t, auditLog(t, tn), "accepted:t1 accepted:s1 duplicate:s1 duplicate:s1")
}

func TestSameIDWithOtherContentIsNotADuplicate(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	process(t, tn, settle(t, "s1", "t1", "100"))
	d := process(t, tn, settle(t, "s1", "t1", "60"))
	want(t, d, Rejected, "message-id-reused")
	if d.Duplicate {
		t.Fatal("reported as duplicate")
	}
	th, _ := tn.Thread("t1")
	if len(th.Events) != 2 || th.Events[1].Amount != "100" {
		t.Fatalf("the first message must stand: %+v", th.Events)
	}
	// The original is still a plain duplicate afterwards.
	if d := process(t, tn, settle(t, "s1", "t1", "100")); !d.Duplicate {
		t.Fatal("original no longer recognised")
	}
}

func TestIDsAreUniquePerSenderOnly(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	want(t, process(t, tn, authorize(t, "m", "t1", "")), Accepted, "")
	want(t, process(t, tn, settle(t, "m", "t1", "100")), Accepted, "")

	other := edit(t, transfer(t, "t1", "5"), map[string]any{"from": "did:example:stranger"})
	want(t, process(t, tn, other), Rejected, "thread-id-taken")
	equal(t, events(t, tn, "t1"), "t1 m m")
}

func TestSettleAmounts(t *testing.T) {
	for _, c := range []struct {
		name, original, authorized, settle string
		outcome                            Outcome
		rule                               string
	}{
		{"full", "100", "", "100", Accepted, ""},
		{"omitted", "100", "", "", Accepted, ""},
		{"partial", "100", "", "60", Accepted, ""},
		{"above original", "100", "", "100.01", Rejected, "settle-over-original"},
		{"above original by one wei", "1", "", "1.000000000000000001", Rejected, "settle-over-original"},
		{"above original though authorized", "100", "120", "120", Rejected, "settle-over-original"},
		{"as authorized", "100", "90", "90", Accepted, ""},
		{"as authorized, other spelling", "100", "90", "90.00", Accepted, ""},
		{"below authorized", "100", "90", "80", Rejected, "settle-not-authorized-amount"},
		{"above authorized, below original", "100", "90", "95", Rejected, "settle-not-authorized-amount"},
		{"omitted, but another amount authorized", "100", "90", "", Rejected, "settle-not-authorized-amount"},
		{"no original amount", "", "", "1", Accepted, ""},
		{"no original amount, wrong authorized", "", "2", "1", Rejected, "settle-not-authorized-amount"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tn := newTenant(t)
			process(t, tn, transfer(t, "t1", c.original))
			process(t, tn, authorize(t, "a1", "t1", c.authorized))
			d := process(t, tn, settle(t, "s1", "t1", c.settle))
			want(t, d, c.outcome, c.rule)
			applied := events(t, tn, "t1") == "t1 a1 s1"
			if applied != (c.outcome == Accepted) {
				t.Fatalf("events: %s", events(t, tn, "t1"))
			}
		})
	}
}

// A mismatch must be caught in every arrival order: rejected if the Settle is
// judged last, reported as a conflict if it was already accepted.
func TestEveryArrivalOrder(t *testing.T) {
	for _, settled := range []string{"90", "80", ""} {
		msgs := map[string][]byte{
			"t1": transfer(t, "t1", "100"),
			"a1": authorize(t, "a1", "t1", "90"),
			"s1": settle(t, "s1", "t1", settled),
		}
		for _, order := range []string{"t1 a1 s1", "t1 s1 a1", "a1 t1 s1", "a1 s1 t1", "s1 t1 a1", "s1 a1 t1"} {
			t.Run(fmt.Sprintf("settle %q, order %s", settled, order), func(t *testing.T) {
				tn := newTenant(t)
				for _, id := range strings.Fields(order) {
					process(t, tn, msgs[id])
				}
				th, err := tn.Thread("t1")
				if err != nil {
					t.Fatal(err)
				}
				rejected := process(t, tn, msgs["s1"]).Outcome == Rejected
				conflict := len(th.Conflicts) == 1
				if good := settled == "90"; good && (rejected || conflict) {
					t.Fatalf("valid settle: rejected %v, conflict %v", rejected, conflict)
				} else if !good && rejected == conflict {
					t.Fatalf("wrong settle: rejected %v, conflict %v", rejected, conflict)
				}
			})
		}
	}
}

func TestLateAuthorizeReportsConflict(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	process(t, tn, settle(t, "s1", "t1", ""))
	d := process(t, tn, authorize(t, "a1", "t1", "90"))
	want(t, d, Accepted, "")
	if len(d.Conflicts) != 1 || d.Conflicts[0].SettleID != "s1" {
		t.Fatalf("conflicts: %+v", d.Conflicts)
	}
	equal(t, auditLog(t, tn), "accepted:t1 accepted:s1 accepted:a1 conflict:a1")
}

func TestUnknownThread(t *testing.T) {
	tn := newTenant(t)
	s := settle(t, "s1", "nowhere", "1")
	want(t, process(t, tn, s), Pending, "waiting-for-request")
	if d := process(t, tn, s); !d.Duplicate || d.Outcome != Pending {
		t.Fatalf("redelivery while pending: %+v", d)
	}
	equal(t, events(t, tn, "nowhere"), "none")

	if ds, err := tn.Expire(time.Now().Add(-time.Hour)); err != nil || len(ds) != 0 {
		t.Fatalf("expired too early: %v %v", ds, err)
	}
	ds, err := tn.Expire(time.Now().Add(time.Hour))
	if err != nil || len(ds) != 1 {
		t.Fatalf("expire: %v %v", ds, err)
	}
	want(t, ds[0], Rejected, "thread-link")

	// Final: a request that arrives later does not revive it.
	if d := process(t, tn, transfer(t, "nowhere", "1")); len(d.Released) != 0 {
		t.Fatalf("released: %+v", d.Released)
	}
	equal(t, events(t, tn, "nowhere"), "nowhere")
	equal(t, auditLog(t, tn), "pending:s1 duplicate:s1 rejected:s1 accepted:nowhere")
}

func TestReplyWithoutThid(t *testing.T) {
	want(t, process(t, newTenant(t), settle(t, "s1", "", "1")), Rejected, "thread-link")
}

func TestSenderMustBePartOfTheFlow(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	// Without this rule a stranger could block the thread with a false amount.
	bad := edit(t, authorize(t, "a1", "t1", "1"), map[string]any{"from": "did:example:stranger"})
	want(t, process(t, tn, bad), Rejected, "sender-not-in-flow")
	want(t, process(t, tn, settle(t, "s1", "t1", "100")), Accepted, "")
}

func TestExpiredMessages(t *testing.T) {
	tn := newTenant(t)
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	tn.store.now = func() time.Time { return now }
	exp := map[string]any{"expires_time": now.Unix()}

	want(t, process(t, tn, edit(t, settle(t, "s1", "t1", "1"), exp)), Pending, "waiting-for-request") // not yet after
	now = now.Add(time.Second)
	want(t, process(t, tn, edit(t, authorize(t, "a1", "t1", "1"), exp)), Ignored, "message-expired")
	d := process(t, tn, transfer(t, "t1", "1"))
	if len(d.Released) != 1 {
		t.Fatalf("released: %+v", d.Released)
	}
	want(t, d.Released[0], Ignored, "message-expired") // expired while it waited
	equal(t, events(t, tn, "t1"), "t1")
}

func TestTenantsWithTheSameIDsAreIsolated(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "db"))
	a, b := tenantOf(t, s, "tenant-a"), tenantOf(t, s, "tenant-b")

	process(t, a, transfer(t, "t1", "100"))
	process(t, a, authorize(t, "a1", "t1", "90"))

	// b has no thread t1, although a does.
	want(t, process(t, b, settle(t, "s1", "t1", "500")), Pending, "waiting-for-request")
	equal(t, events(t, b, "t1"), "none")

	// The same ids with other content are neither duplicates nor reuse in b, and
	// a's 100 and 90 play no part.
	d := process(t, b, transfer(t, "t1", "500"))
	want(t, d, Accepted, "")
	if d.Duplicate || len(d.Released) != 1 {
		t.Fatalf("%+v", d)
	}
	want(t, d.Released[0], Accepted, "")

	want(t, process(t, a, settle(t, "s1", "t1", "500")), Rejected, "settle-over-original")
	equal(t, events(t, a, "t1"), "t1 a1")
	equal(t, events(t, b, "t1"), "t1 s1")
	equal(t, auditLog(t, a), "accepted:t1 accepted:a1 rejected:s1")
	equal(t, auditLog(t, b), "pending:s1 accepted:t1 accepted:s1")

	if _, err := s.Tenant(""); err == nil {
		t.Fatal("empty tenant name accepted")
	}
}

func TestMalformedInput(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	settleWith := func(amount string) string {
		return `{"id":"s1","type":"` + tap.TypeSettle + `","from":"` + orig + `","thid":"t1","body":{"settlementAddress":"x",` + amount + `}}`
	}
	for name, raw := range map[string]string{
		"not json":               `{`,
		"two messages":           settleWith(`"amount":"1"`) + `{}`,
		"no id":                  `{"type":"` + tap.TypeSettle + `","from":"` + orig + `","body":{}}`,
		"no from":                `{"id":"s1","type":"` + tap.TypeSettle + `","body":{}}`,
		"null body":              `{"id":"s1","type":"` + tap.TypeSettle + `","from":"` + orig + `","thid":"t1","body":null}`,
		"long id":                `{"id":"` + strings.Repeat("x", 513) + `","type":"` + tap.TypeSettle + `","from":"` + orig + `","body":{}}`,
		"amount is a number":     settleWith(`"amount":1`),
		"amount is null":         settleWith(`"amount":null`),
		"amount is empty":        settleWith(`"amount":""`),
		"negative amount":        settleWith(`"amount":"-1"`),
		"exponent":               settleWith(`"amount":"1e9"`),
		"fraction":               settleWith(`"amount":"1/2"`),
		"amount twice":           settleWith(`"amount":"1","amount":"1000"`),
		"amount twice, one case": settleWith(`"amount":"1","AMOUNT":"1000"`),
	} {
		t.Run(name, func(t *testing.T) {
			want(t, process(t, tn, []byte(raw)), Rejected, "malformed")
		})
	}
	unsupported := edit(t, settle(t, "p1", "t1", "1"), map[string]any{"type": tap.TypePayment})
	want(t, process(t, tn, unsupported), Rejected, "unsupported-type")
	// None of them used up the id.
	want(t, process(t, tn, settle(t, "s1", "t1", "1")), Accepted, "")
}

func TestConcurrentDeliveriesApplyOnce(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	const senders, messages = 4, 10
	raws := make([][]byte, messages)
	for i := range raws {
		raws[i] = authorize(t, fmt.Sprintf("a%d", i), "t1", "")
	}
	var wg sync.WaitGroup
	first := make(chan string, senders*messages)
	for range senders {
		wg.Go(func() {
			for _, raw := range raws {
				if d, err := tn.Process(raw); err != nil {
					t.Error(err)
				} else if !d.Duplicate {
					first <- d.MessageID
				}
			}
		})
	}
	wg.Wait()
	if len(first) != messages {
		t.Fatalf("%d first deliveries, want %d", len(first), messages)
	}
	th, _ := tn.Thread("t1")
	if len(th.Events) != messages+1 {
		t.Fatalf("%d events, want %d: a repeated delivery was applied twice or not at all", len(th.Events), messages+1)
	}
}

// Every message is different and changes the same thread, so an update computed
// from a stale copy of the thread would erase another one.
func TestConcurrentUpdatesAreNotLost(t *testing.T) {
	tn := newTenant(t)
	process(t, tn, transfer(t, "t1", "100"))
	const senders, messages = 4, 10
	var wg sync.WaitGroup
	start := make(chan struct{})
	for s := range senders {
		raws := make([][]byte, messages)
		for i := range raws {
			raws[i] = authorize(t, fmt.Sprintf("a%d-%d", s, i), "t1", "")
		}
		wg.Go(func() {
			<-start
			for _, raw := range raws {
				if d, err := tn.Process(raw); err != nil {
					t.Error(err)
				} else if d.Outcome != Accepted || d.Duplicate {
					t.Errorf("%s: %+v", d.MessageID, d)
				}
			}
		})
	}
	close(start)
	wg.Wait()
	th, _ := tn.Thread("t1")
	if want := senders*messages + 1; len(th.Events) != want {
		t.Fatalf("%d events, want %d: updates were lost", len(th.Events), want)
	}
}
