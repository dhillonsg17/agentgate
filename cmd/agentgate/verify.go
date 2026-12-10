package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/dhillonsg17/agentgate/internal/store"
)

// runVerify checks the audit log's hash chain. Exit 0: intact. Exit 1:
// tampering detected. Exit 2: couldn't check.
func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	dbPath := fs.String("db", dataPath("events.db"), "SQLite audit log")
	anchorFlag := fs.String("anchor", "", "a head recorded earlier, as seq:hash; detects truncation and rewrites")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var anchor *store.Head
	if *anchorFlag != "" {
		a, err := parseAnchor(*anchorFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentgate verify: %v\n", err)
			return 2
		}
		anchor = &a
	}
	st, err := store.OpenReadOnly(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentgate verify: %v\n", err)
		return 2
	}
	defer st.Close()
	res, err := st.Verify(context.Background(), anchor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentgate verify: %v\n", err)
		return 2
	}

	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(res)
	} else if res.OK() {
		fmt.Printf("OK: %d records, hash chain intact.\n", res.Rows)
		if anchor != nil {
			fmt.Printf("Anchor seq %d matches.\n", anchor.Seq)
		}
		fmt.Printf("Head: %d:%s\n", res.Head.Seq, res.Head.Hash)
		fmt.Println("Store the head somewhere the agent can't write; pass it as -anchor next time to detect truncation.")
	} else {
		fmt.Printf("TAMPERED: %s\n", res.Problem)
		fmt.Printf("Records before seq %d verified intact.\n", res.BadSeq)
	}
	if !res.OK() {
		return 1
	}
	return 0
}

func parseAnchor(s string) (store.Head, error) {
	seqStr, hash, ok := strings.Cut(s, ":")
	seq, err := strconv.ParseInt(seqStr, 10, 64)
	if !ok || err != nil || seq < 1 || len(hash) != 64 {
		return store.Head{}, fmt.Errorf("anchor must look like 42:<64 hex chars>, got %q", s)
	}
	return store.Head{Seq: seq, Hash: hash}, nil
}
