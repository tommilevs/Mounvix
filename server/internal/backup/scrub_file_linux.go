package backup

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Capture a real inode identity and modification/change timestamps. Caller
// already owns the securely opened file; this adapter makes no path opens.
func scrubFileStamp(f *os.File) (ScrubStamp, error) {
	info, err := f.Stat()
	if err != nil {
		return ScrubStamp{}, err
	}
	if !info.Mode().IsRegular() {
		return ScrubStamp{}, errors.New("scrub requires a regular file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ScrubStamp{}, errors.New("scrub inode identity unavailable")
	}
	return ScrubStamp{Size: info.Size(), ModifiedNS: info.ModTime().UnixNano(), Token: fmt.Sprintf("%d:%d:%d:%d", st.Dev, st.Ino, st.Ctim.Sec, st.Ctim.Nsec)}, nil
}
