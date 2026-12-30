// Command tapguard checks a stream of TAP messages against stored threads.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	guard "github.com/nokhodian/tap-thread-guard"
)

const usage = `usage: tapguard <command> --db FILE --tenant NAME [flags]

  ingest [FILE]             process messages, one JSON object per line (default: stdin)
  threads                   print the tenant's threads as JSON
  audit [--after N]         print the tenant's audit log, one JSON object per line
  expire --older-than AGE   reject replies that have waited longer than AGE for their request
`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "tapguard:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) (err error) {
	if len(args) == 0 {
		return errors.New("missing command\n" + usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	db := fs.String("db", "", "database file")
	tenantName := fs.String("tenant", "", "tenant name")
	after := fs.Uint64("after", 0, "audit: only entries above this number")
	older := fs.Duration("older-than", 24*time.Hour, "expire: minimum waiting time")
	crash := fs.String("crash-before-ack", "", "ingest, for the demo: kill this process after storing the message with this id")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *db == "" {
		return errors.New("--db is required")
	}
	store, err := guard.Open(*db)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	tenant, err := store.Tenant(*tenantName)
	if err != nil {
		return err
	}

	switch args[0] {
	case "ingest":
		if name := fs.Arg(0); name != "" && name != "-" {
			f, err := os.Open(name)
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		return ingest(tenant, in, out, *crash)
	case "threads":
		threads, err := tenant.Threads()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(threads)
	case "audit":
		entries, err := tenant.Audit(*after)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		for _, e := range entries {
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
		return nil
	case "expire":
		decisions, err := tenant.Expire(time.Now().Add(-*older))
		for _, d := range decisions {
			show(out, "", d)
		}
		return err
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func ingest(t *guard.Tenant, in io.Reader, out io.Writer, crash string) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 4<<20)
	for lines.Scan() {
		line := bytes.TrimSpace(lines.Bytes())
		if len(line) == 0 {
			continue
		}
		d, err := t.Process(line)
		if err != nil {
			return err
		}
		if crash != "" && d.MessageID == crash {
			self, err := os.FindProcess(os.Getpid())
			if err != nil {
				return err
			}
			if err := self.Kill(); err != nil {
				return err
			}
			select {} // the kill arrives before the acknowledgement below
		}
		show(out, "", d) // this line is the acknowledgement
	}
	return lines.Err()
}

func show(out io.Writer, indent string, d guard.Decision) {
	outcome := string(d.Outcome)
	if d.Duplicate {
		outcome = "duplicate"
	}
	kind := d.Type[strings.LastIndex(d.Type, "#")+1:]
	fmt.Fprintf(out, "%s%-9s  %-9s %s", indent, outcome, kind, d.MessageID)
	if d.Duplicate {
		fmt.Fprintf(out, "  (already %s, nothing applied)", d.Outcome)
	}
	fmt.Fprintln(out)
	if d.Rule != nil && !d.Duplicate {
		reason(out, indent, *d.Rule, d.Detail)
	}
	for _, c := range d.Conflicts {
		fmt.Fprintf(out, "%s  CONFLICT with %s\n", indent, c.SettleID)
		reason(out, indent, c.Rule, c.Detail)
	}
	for _, r := range d.Released {
		show(out, indent+"  released: ", r)
	}
}

func reason(out io.Writer, indent string, r guard.Rule, detail string) {
	pad := strings.Repeat(" ", len(indent)+4)
	fmt.Fprintf(out, "%s%s\n", pad, detail)
	if r.Source == guard.Spec {
		fmt.Fprintf(out, "%sspec, %s: %q\n", pad, r.Ref, r.Text)
		return
	}
	fmt.Fprintf(out, "%sown policy, %s: %s\n", pad, r.ID, r.Text)
}
