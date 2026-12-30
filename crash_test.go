package guard

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The crash tests run this test binary again as a child process and kill it.
// Nothing in the child gets to clean up: no deferred call, no Close.

func TestMain(m *testing.M) {
	if mode := os.Getenv("GUARD_CRASH"); mode != "" {
		crashChild(mode, os.Getenv("GUARD_DB"))
		os.Exit(3) // not reached if the kill worked
	}
	os.Exit(m.Run())
}

func killSelf() {
	p, err := os.FindProcess(os.Getpid())
	if err == nil {
		err = p.Kill()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(4)
	}
	select {}
}

// crashChild processes the messages on stdin, prints "ack ID" after each one,
// and dies on the last one before that acknowledgement.
func crashChild(mode, db string) {
	fail := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(4)
		}
	}
	s, err := Open(db)
	fail(err)
	tn, err := s.Tenant("tenant-a")
	fail(err)
	var lines []string
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		lines = append(lines, in.Text())
	}
	fail(in.Err())
	for i, line := range lines {
		last := i == len(lines)-1
		if last && mode == "before-commit" {
			s.beforeCommit = killSelf
		}
		d, err := tn.Process([]byte(line))
		fail(err)
		if last {
			killSelf() // committed, not acknowledged
		}
		fmt.Println("ack", d.MessageID)
	}
}

// crash runs the child and returns what it acknowledged before it was killed.
func crash(t *testing.T, mode, db string, msgs ...[]byte) string {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "GUARD_CRASH="+mode, "GUARD_DB="+db)
	var in strings.Builder
	for _, m := range msgs {
		in.Write(m)
		in.WriteByte('\n')
	}
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("child was not killed: %v", err)
	}
	if exit.ExitCode() == 3 || exit.ExitCode() == 4 {
		t.Fatalf("child failed instead of being killed: %v %s", err, exit.Stderr)
	}
	t.Logf("child: %v", exit)
	return strings.TrimSpace(string(out))
}

func TestCrashBetweenCommitAndAck(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db")
	s1 := settle(t, "s1", "t1", "100")
	equal(t, crash(t, "after-commit", db, transfer(t, "t1", "100"), s1), "ack t1")

	tn := tenantOf(t, open(t, db), "tenant-a")
	equal(t, events(t, tn, "t1"), "t1 s1") // stored although never acknowledged
	d := process(t, tn, s1)                // so the sender delivers it again
	want(t, d, Accepted, "")
	if !d.Duplicate {
		t.Fatal("redelivery was processed a second time")
	}
	equal(t, events(t, tn, "t1"), "t1 s1")
	equal(t, auditLog(t, tn), "accepted:t1 accepted:s1 duplicate:s1")
}

func TestCrashBeforeCommitLeavesNothing(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db")
	s1 := settle(t, "s1", "t1", "100")
	equal(t, crash(t, "before-commit", db, transfer(t, "t1", "100"), s1), "ack t1")

	tn := tenantOf(t, open(t, db), "tenant-a")
	equal(t, events(t, tn, "t1"), "t1") // what was acknowledged is there
	equal(t, auditLog(t, tn), "accepted:t1")
	if d := process(t, tn, s1); d.Duplicate {
		t.Fatal("the message was never stored, so it is not a duplicate")
	}
	equal(t, events(t, tn, "t1"), "t1 s1")
}

// A request that releases waiting replies changes several records. A crash must
// keep all of them or none, and the caller must still be able to learn the
// decisions on the replies, which nobody will deliver again.
func TestCrashWhileReleasingPendingReplies(t *testing.T) {
	for mode, wantLog := range map[string]string{
		"before-commit": "pending:s1 pending:a1",
		"after-commit":  "pending:s1 pending:a1 accepted:t1 accepted:a1 rejected:s1",
	} {
		t.Run(mode, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "db")
			t1 := transfer(t, "t1", "100")
			equal(t, crash(t, mode, db, settle(t, "s1", "t1", "100"), authorize(t, "a1", "t1", "90"), t1), "ack s1\nack a1")
			tn := tenantOf(t, open(t, db), "tenant-a")
			equal(t, auditLog(t, tn), wantLog)
			process(t, tn, t1)
			equal(t, events(t, tn, "t1"), "t1 a1")
			want(t, process(t, tn, settle(t, "s1", "t1", "100")), Rejected, "settle-not-authorized-amount")
		})
	}
}
