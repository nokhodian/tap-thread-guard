package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"

	tap "github.com/TransactionAuthorizationProtocol/tap-go"
	didcomm "github.com/notabene-id/go-didcomm"
)

// maxIDLen bounds ids and DIDs, which are used as database keys.
const maxIDLen = 512

// message is a parsed plaintext DIDComm message with a TAP body.
type message struct {
	didcomm.Message
	body   tap.TAPBody
	amount string // body.amount exactly as sent, "" if absent
	digest string // SHA-256 of the message in canonical form
}

// thread returns the id of the original request this message claims to belong
// to. A request opens the thread named by its own id.
func (m *message) thread() string {
	if m.Type == tap.TypeTransfer || m.Thid == "" {
		return m.ID // TAIP-2: without a thid, the id is the thid
	}
	return m.Thid
}

type ruleError struct {
	rule   Rule
	detail string
}

func (e *ruleError) Error() string { return e.rule.ID + ": " + e.detail }

func malformed(format string, a ...any) error {
	return &ruleError{RuleMalformed, fmt.Sprintf(format, a...)}
}

// parse reads one message. The returned message is never nil: on error it
// holds whatever was readable, for the audit log.
func parse(raw []byte) (*message, error) {
	sum := sha256.Sum256(raw)
	m := &message{digest: hex.EncodeToString(sum[:])}

	if err := checkKeys(raw); err != nil {
		return m, malformed("%v", err)
	}
	if err := json.Unmarshal(raw, &m.Message); err != nil {
		return m, malformed("%v", err)
	}
	if err := m.Validate(); err != nil {
		return m, malformed("%v", err)
	}
	if m.From == "" {
		return m, malformed("missing from")
	}
	if len(m.ID) > maxIDLen || len(m.From) > maxIDLen || len(m.Thid) > maxIDLen {
		return m, malformed("id, from or thid is longer than %d bytes", maxIDLen)
	}
	if m.digest = canonicalDigest(raw); m.digest == "" {
		return m, malformed("cannot canonicalise")
	}

	switch m.Type {
	case tap.TypeTransfer, tap.TypeAuthorize, tap.TypeAuthorizationRequired,
		tap.TypeSettle, tap.TypeReject, tap.TypeCancel, tap.TypeRevert:
	default:
		return m, &ruleError{RuleUnsupported, "type " + m.Type}
	}
	body, err := tap.ParseBody(&m.Message)
	if err != nil {
		return m, malformed("%v", err)
	}
	m.body = body

	// Read the amount by its exact name: encoding/json, and so tap-go, would
	// also accept "Amount", which other implementations would not see.
	var fields map[string]any
	if err := json.Unmarshal(m.Body, &fields); err != nil || fields == nil {
		return m, malformed("body is not an object")
	}
	if v, ok := fields["amount"]; ok {
		s, _ := v.(string)
		if _, err := decimal(s); err != nil {
			return m, malformed("amount: %v", err)
		}
		m.amount = s
	}
	return m, nil
}

// canonicalDigest ignores whitespace and key order, so a re-encoded
// redelivery is still the same message. Numbers keep their exact spelling.
func canonicalDigest(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// checkKeys rejects objects with a repeated key, also when the spelling differs
// only in case. JSON readers disagree on which value wins, so such a message
// could be checked with one amount and settled with another.
func checkKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the message")
	}
	return nil
}

func checkValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	open, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if open == '{' {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			key := strings.ToLower(k.(string))
			if seen[key] {
				return fmt.Errorf("key %q appears twice", key)
			}
			seen[key] = true
		}
		if err := checkValue(dec); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

var decimalRE = regexp.MustCompile(`^(\d+(\.\d+)?|\.\d+)$`)

// decimal parses an amount exactly. No floats: 0.1 must stay 0.1.
func decimal(s string) (*big.Rat, error) {
	if len(s) > 200 || !decimalRE.MatchString(s) {
		return nil, fmt.Errorf("%.40q is not a decimal string", s)
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, fmt.Errorf("%.40q is not a decimal string", s)
	}
	return r, nil
}

// cmp compares two amounts that decimal has accepted before.
func cmp(a, b string) int {
	x, errX := decimal(a)
	y, errY := decimal(b)
	if errX != nil || errY != nil {
		panic("guard: unchecked amount in store")
	}
	return x.Cmp(y)
}
