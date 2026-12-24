package resumable

import (
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
)

type exactTailReader struct {
	data string
	err  error
	read int
}

func (r *exactTailReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.read += n
	if len(r.data) > 0 {
		return n, nil
	}
	return n, r.err
}

type zeroProgressReader struct{ calls int }

func (r *zeroProgressReader) Read([]byte) (int, error) { r.calls++; return 0, nil }

func TestAppendExactLengthErrorsNoOffsetCommit(t *testing.T) {
	s, _, _, _, _ := fixture(t)
	st := mustCreate(t, s, "owner1", "exact.bin", 8, "")
	// Malformed input may never write bytes or advance committed offset.
	checkOffset := func(want int64) {
		t.Helper()
		got, e := s.Head("owner1", st.ID)
		if e != nil || got.Offset != want {
			t.Fatal(got.Offset, e)
		}
	}
	short := &exactTailReader{data: "ab", err: io.EOF}
	if _, e := s.Append("owner1", st.ID, 0, 4, short, nil); !errors.Is(e, ErrInvalid) {
		t.Fatal("short clean EOF", e)
	}
	checkOffset(0)
	long := &exactTailReader{data: "abcdefgh", err: io.EOF}
	if _, e := s.Append("owner1", st.ID, 0, 4, long, nil); !errors.Is(e, ErrInvalid) || long.read != 5 {
		t.Fatal("long body sentinel", long.read, e)
	}
	checkOffset(0)
	explicit := &exactTailReader{data: "abcd", err: io.ErrUnexpectedEOF}
	if _, e := s.Append("owner1", st.ID, 0, 4, explicit, nil); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal("explicit underlying error lost", e)
	}
	checkOffset(0)
	sentinel := errors.New("reader failure after declared data")
	if _, e := s.Append("owner1", st.ID, 0, 4, &exactTailReader{data: "abcd", err: sentinel}, nil); !errors.Is(e, sentinel) {
		t.Fatal("underlying error lost", e)
	}
	checkOffset(0)
	stalled := &zeroProgressReader{}
	if _, e := s.Append("owner1", st.ID, 0, 4, stalled, nil); !errors.Is(e, io.ErrNoProgress) || stalled.calls != 100 {
		t.Fatal("no progress unbounded", stalled.calls, e)
	}
	checkOffset(0)
	if _, e := s.Append("owner1", st.ID, 0, 0, strings.NewReader("x"), nil); !errors.Is(e, ErrInvalid) {
		t.Fatal("zero body allowed extra byte", e)
	}
	checkOffset(0)
	wrong := sha256.Sum256([]byte("xxxx"))
	if _, e := s.Append("owner1", st.ID, 0, 4, strings.NewReader("abcd"), &Checksum{"sha256", wrong[:]}); !errors.Is(e, ErrChecksum) {
		t.Fatal(e)
	}
	checkOffset(0)
	right := sha256.Sum256([]byte("abcd"))
	got, e := s.Append("owner1", st.ID, 0, 4, &exactTailReader{data: "abcd", err: io.EOF}, &Checksum{"sha256", right[:]})
	if e != nil || got.Offset != 4 {
		t.Fatal(got.Offset, e)
	}
	if _, e = s.Append("owner1", st.ID, 4, 0, strings.NewReader(""), nil); e != nil {
		t.Fatal("exact zero", e)
	}
	checkOffset(4)
	got, e = s.Append("owner1", st.ID, 4, 4, strings.NewReader("efgh"), nil)
	if e != nil || got.Offset != 8 {
		t.Fatal(got.Offset, e)
	}
}
