package app

import (
	"strings"
	"testing"
)

func TestGuardedRenameProposals(t *testing.T) {
	for _, op := range []string{"prefix", "suffix", "replace"} {
		q := renamePreviewRequest{root: "share", operation: op, text: "a", paths: []string{"dir/abc.txt"}}
		if op == "replace" {
			q.replacement = "z"
		}
		got, e := q.proposals()
		want := map[string]string{"prefix": "dir/aabc.txt", "suffix": "dir/abc.txta", "replace": "dir/zbc.txt"}[op]
		if e != nil || len(got) != 1 || got[0].Destination != want {
			t.Fatalf("%s: %v %v", op, got, e)
		}
	}
	for _, paths := range [][]string{{"a", "a"}, {"a", "A"}, {"../x"}, {"/x"}, {"a", "a/b"}, {"a//b"}, {"./a"}, {".mounvix-trash"}, {"a\\b"}, {strings.Repeat("x", 256)}} {
		q := renamePreviewRequest{root: "share", operation: "prefix", text: "x", paths: paths}
		if _, e := q.proposals(); e == nil {
			t.Fatalf("accepted invalid %q", paths)
		}
	}
	for _, q := range []renamePreviewRequest{
		{root: "share", operation: "replace", text: "a", replacement: "", paths: []string{"a"}},
		{root: "share", operation: "prefix", text: ".mounvix-", paths: []string{"trash"}},
		{root: "share", operation: "replace", text: "x", replacement: "", paths: []string{"ax", "xa"}},
		{root: "share", operation: "prefix", text: "../", paths: []string{"a"}},
	} {
		if _, e := q.proposals(); e == nil {
			t.Fatal("unsafe or collision accepted")
		}
	}
	q := renamePreviewRequest{root: "share", operation: "replace", text: "no match", replacement: "y", paths: []string{"abc.txt"}}
	got, e := q.proposals()
	if e != nil || !got[0].Unchanged {
		t.Fatal("no-op not explicit")
	}
}
