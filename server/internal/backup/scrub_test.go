package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func scrubEntry(name string, kind ScrubKind, data []byte) ScrubEntry {
	h := sha256.Sum256(data)
	return ScrubEntry{Path: name, Kind: kind, Size: int64(len(data)), SHA256: hex.EncodeToString(h[:])}
}
func mustScrubPlan(t *testing.T, entries ...ScrubEntry) *ScrubPlan {
	t.Helper()
	plan, err := NewScrubPlan(ScrubManifest{Version: 1, Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

type scrubMemoryFile struct {
	data      []byte
	stamp     ScrubStamp
	read      func(int)
	after     *ScrubStamp
	snapshots int
	closed    bool
}

func (f *scrubMemoryFile) ReadAt(buf []byte, off int64) (int, error) {
	if f.closed {
		return 0, os.ErrClosed
	}
	if f.read != nil {
		f.read(len(buf))
	}
	return bytes.NewReader(f.data).ReadAt(buf, off)
}
func (f *scrubMemoryFile) Snapshot() (ScrubStamp, error) {
	f.snapshots++
	if f.after != nil && f.snapshots > 1 {
		return *f.after, nil
	}
	return f.stamp, nil
}
func (f *scrubMemoryFile) Close() error { f.closed = true; return nil }
func memoryScrubOpen(files map[string][]byte, read func(int)) ScrubOpen {
	return func(_ context.Context, name string) (ScrubReadFile, error) {
		data, ok := files[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return &scrubMemoryFile{data: data, stamp: ScrubStamp{Size: int64(len(data)), ModifiedNS: 1, Token: "fixture:" + name}, read: read}, nil
	}
}

func TestScrubManifestStrictPathsAndLimits(t *testing.T) {
	for _, name := range []string{"", "/abs", "../escape", "a/../b", "./x", "a//b", "a/", "C:/win", "a\\b", "a\x00b", "a\nb"} {
		if _, err := NewScrubPlan(ScrubManifest{Version: 1, Entries: []ScrubEntry{scrubEntry(name, ScrubFileKind, nil)}}); err == nil {
			t.Fatalf("unsafe path accepted %q", name)
		}
	}
	for _, entries := range [][]ScrubEntry{
		{scrubEntry("a", ScrubFileKind, nil), scrubEntry("a", ScrubFileKind, nil)},
		{scrubEntry("a", ScrubFileKind, nil), scrubEntry("a-", ScrubFileKind, nil), scrubEntry("a/b", ScrubFileKind, nil)},
		{{Path: "a", Kind: ScrubFileKind, Size: -1, SHA256: strings.Repeat("a", 64)}},
		{{Path: "a", Kind: "unknown", Size: 1, SHA256: strings.Repeat("a", 64)}},
		{{Path: "a", Kind: ScrubFileKind, Size: 1, SHA256: "bad"}},
	} {
		if _, err := NewScrubPlan(ScrubManifest{Version: 1, Entries: entries}); err == nil {
			t.Fatal("invalid manifest accepted")
		}
	}
	m := ScrubManifest{Version: 1, Entries: []ScrubEntry{scrubEntry("b", ScrubFileKind, nil), scrubEntry("a", ScrubFileKind, nil)}}
	raw, _ := json.Marshal(m)
	plan, err := DecodeScrubManifest(bytes.NewReader(raw))
	if err != nil || plan.Count() != 2 {
		t.Fatalf("decode: %v", err)
	}
	sorted := mustScrubPlan(t, m.Entries[1], m.Entries[0])
	if sorted.Fingerprint() != plan.Fingerprint() {
		t.Fatal("manifest ordering not canonical")
	}
	for _, bad := range [][]byte{
		append(append([]byte(nil), raw...), []byte("{}")...),
		[]byte("{\"version\":1,\"entries\":[],\"unknown\":true}"),
		[]byte(strings.Repeat(" ", maxScrubManifestBytes+1)),
	} {
		if _, err := DecodeScrubManifest(bytes.NewReader(bad)); err == nil {
			t.Fatal("bad JSON accepted")
		}
	}
}

func TestScrubCheckpointRotatesAndBoundsBytes(t *testing.T) {
	large := bytes.Repeat([]byte{0x41}, 1900)
	files := map[string][]byte{"a-large": large, "c-corrupt": []byte("bad"), "d-good": []byte("ok")}
	p := mustScrubPlan(t, scrubEntry("d-good", ScrubFileKind, files["d-good"]), scrubEntry("a-large", ScrubFileKind, large), scrubEntry("b-missing", ScrubFileKind, []byte("lost")), scrubEntry("c-corrupt", ScrubFileKind, []byte("yes")))
	var c ScrubCursor
	budget := ScrubBudget{MaxBytes: 512, MaxItems: 2, MaxTarHeaders: 4}
	actual := 0
	opener := memoryScrubOpen(files, func(n int) { actual += n })
	got := map[string]ScrubStatus{}
	ticks := 0
	for ; ticks < 20; ticks++ {
		actual = 0
		rep, err := p.Step(context.Background(), c, budget, opener)
		if err != nil {
			t.Fatal(err)
		}
		if rep.BytesRead > budget.MaxBytes || rep.Opened > budget.MaxItems || int64(actual) != rep.BytesRead {
			t.Fatal("budget/read accounting mismatch")
		}
		for _, result := range rep.Results {
			if _, exists := got[result.Path]; exists {
				t.Fatal("duplicate verdict in cycle")
			}
			got[result.Path] = result.Status
		}
		raw, _ := json.Marshal(rep.Cursor)
		c, err = DecodeScrubCursor(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if rep.CycleComplete {
			break
		}
	}
	if ticks < 3 || ticks >= 20 || c.Index != 0 || c.Cycle != 2 {
		t.Fatalf("rotation did not complete: ticks=%d cursor=%+v", ticks, c)
	}
	want := map[string]ScrubStatus{"a-large": ScrubVerified, "b-missing": ScrubMissing, "c-corrupt": ScrubCorrupt, "d-good": ScrubVerified}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s verdict %s want %s", k, got[k], v)
		}
	}
}

func TestScrubCheckpointTamperingAndStalePlan(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 2048)
	p := mustScrubPlan(t, scrubEntry("a", ScrubFileKind, data))
	b := ScrubBudget{MaxBytes: 512, MaxItems: 1, MaxTarHeaders: 1}
	rep, err := p.Step(context.Background(), ScrubCursor{}, b, memoryScrubOpen(map[string][]byte{"a": data}, nil))
	if err != nil || rep.Cursor.Offset != 512 {
		t.Fatalf("partial checkpoint: %v %d", err, rep.Cursor.Offset)
	}
	rep.Cursor.Offset++
	opener := func(context.Context, string) (ScrubReadFile, error) {
		t.Fatal("invalid checkpoint opened file")
		return nil, os.ErrNotExist
	}
	if _, err = p.Step(context.Background(), rep.Cursor, b, opener); err == nil {
		t.Fatal("damaged checkpoint accepted")
	}
	raw, _ := json.Marshal(rep.Cursor)
	if _, err = DecodeScrubCursor(bytes.NewReader(raw)); err == nil {
		t.Fatal("damaged cursor JSON accepted")
	}
	rep.Cursor.Offset--
	changed := mustScrubPlan(t, scrubEntry("different", ScrubFileKind, data))
	if _, err = changed.Step(context.Background(), rep.Cursor, b, opener); err == nil {
		t.Fatal("checkpoint resumed different manifest")
	}
}

func TestScrubChangedAndCancelledNeverCertify(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 2048)
	p := mustScrubPlan(t, scrubEntry("a", ScrubFileKind, data))
	b := ScrubBudget{MaxBytes: 512, MaxItems: 1, MaxTarHeaders: 1}
	opener := func(_ context.Context, _ string) (ScrubReadFile, error) {
		stable := ScrubStamp{Size: int64(len(data)), Token: "before"}
		after := stable
		after.Token = "after"
		return &scrubMemoryFile{data: data, stamp: stable, after: &after}, nil
	}
	rep, err := p.Step(context.Background(), ScrubCursor{}, b, opener)
	if err != nil || len(rep.Results) != 1 || rep.Results[0].Status != ScrubChanged {
		t.Fatalf("changed file certified: %+v %v", rep.Results, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rep, err = p.Step(ctx, ScrubCursor{}, b, memoryScrubOpen(map[string][]byte{"a": data}, func(int) { cancel() }))
	if !errors.Is(err, context.Canceled) || len(rep.Results) != 0 || rep.Cursor.Checksum == "" || rep.Cursor.Offset != 0 {
		t.Fatalf("canceled verdict/checkpoint %+v %v", rep, err)
	}
	rep, err = p.Step(context.Background(), rep.Cursor, b, memoryScrubOpen(map[string][]byte{"a": data}, nil))
	if err != nil || rep.Cursor.Offset != 512 {
		t.Fatalf("safe resume failed: %+v %v", rep, err)
	}
}

func scrubTarBytes(t *testing.T, headers ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	writer := tar.NewWriter(&b)
	for _, h := range headers {
		if err := writer.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := writer.Write(bytes.Repeat([]byte{'a'}, int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func tarRegular(name string) *tar.Header {
	return &tar.Header{Name: name, Mode: 0600, Typeflag: tar.TypeReg, Size: 20, Format: tar.FormatUSTAR}
}
func tarDir(name string) *tar.Header {
	return &tar.Header{Name: name, Mode: 0700, Typeflag: tar.TypeDir, Format: tar.FormatUSTAR}
}

func TestScrubTarStrictStructureAndUnsafePaths(t *testing.T) {
	safe := scrubTarBytes(t, tarDir("./"), tarDir("docs/"), tarRegular("docs/a"))
	invalidHeader := append([]byte(nil), safe...)
	invalidHeader[0] ^= 1
	trailer := append(append([]byte(nil), safe...), make([]byte, 512)...)
	trailer[len(trailer)-1] = 1
	pax := scrubTarBytes(t, &tar.Header{Name: "p", Mode: 0600, Typeflag: tar.TypeReg, Size: 1, Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": "extended"}})
	for _, tc := range []struct {
		name string
		data []byte
		want ScrubStatus
	}{
		{"safe", safe, ScrubVerified},
		{"traversal", scrubTarBytes(t, tarRegular("../escape")), ScrubUnsafe},
		{"absolute", scrubTarBytes(t, tarRegular("/absolute")), ScrubUnsafe},
		{"symlink", scrubTarBytes(t, &tar.Header{Name: "link", Mode: 0600, Typeflag: tar.TypeSymlink, Linkname: "../outside"}), ScrubUnsafe},
		{"duplicate", scrubTarBytes(t, tarRegular("a"), tarRegular("a")), ScrubUnsafe},
		{"ancestor", scrubTarBytes(t, tarRegular("a"), tarRegular("a/b")), ScrubUnsafe},
		{"descendant", scrubTarBytes(t, tarRegular("a/b"), tarRegular("a")), ScrubUnsafe},
		{"invalid-header", invalidHeader, ScrubCorrupt},
		{"nonzero-trailer", trailer, ScrubCorrupt},
		{"missing-end", safe[:len(safe)-512], ScrubCorrupt},
		{"pax-unsupported", pax, ScrubUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := mustScrubPlan(t, scrubEntry("x.tar", ScrubTarKind, tc.data))
			var c ScrubCursor
			for tick := 0; tick < 100; tick++ {
				rep, err := p.Step(context.Background(), c, ScrubBudget{MaxBytes: 512, MaxItems: 1, MaxTarHeaders: 1}, memoryScrubOpen(map[string][]byte{"x.tar": tc.data}, nil))
				if err != nil {
					t.Fatal(err)
				}
				if rep.BytesRead > 512 || rep.TarHeaders > 1 {
					t.Fatal("tar budget exceeded")
				}
				if len(rep.Results) > 0 {
					if rep.Results[0].Status != tc.want {
						t.Fatalf("got %+v want %s", rep.Results[0], tc.want)
					}
					if tc.name == "safe" && tick < 4 {
						t.Fatal("archive certified before full hash and header pass")
					}
					return
				}
				raw, _ := json.Marshal(rep.Cursor)
				c, err = DecodeScrubCursor(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
			}
			t.Fatal("tar validation made no terminal progress")
		})
	}
}

func TestScrubShortReadIsCorruptNotVerified(t *testing.T) {
	e := scrubEntry("short", ScrubFileKind, []byte("long payload"))
	p := mustScrubPlan(t, e)
	rep, err := p.Step(context.Background(), ScrubCursor{}, DefaultScrubBudget(), func(context.Context, string) (ScrubReadFile, error) {
		// The fake stamp says expected length, but ReadAt runs out of bytes.
		return &scrubMemoryFile{data: []byte("short"), stamp: ScrubStamp{Size: e.Size, Token: "same"}}, nil
	})
	if err != nil || len(rep.Results) != 1 || rep.Results[0].Status != ScrubCorrupt || rep.Results[0].Reason != "truncated" {
		t.Fatalf("short reader: %+v %v", rep.Results, err)
	}
}

var _ io.ReaderAt = (*scrubMemoryFile)(nil)
