package offdevice

import (
	"errors"
	"io"
	"os"
)

// Object admission is a small durable dirty-state fence. It contains no job,
// object, endpoint or token. A crash or uncertain cleanup never authorizes
// automatic removal on restart. The dedicated private root and route lock
// must remain exclusively owned; no external writer may replace this entry.
const workerObjectPending = ".offdevice-object-pending"

var ErrObjectCleanupUncertain = errors.New("off-device object cleanup uncertain; operator reconciliation required")

func workerObjectClean(root *os.Root) bool {
	if root == nil {
		return false
	}
	_, e := root.Lstat(workerObjectPending)
	return errors.Is(e, os.ErrNotExist)
}
func objectSyncRoot(root *os.Root) error {
	d, e := root.Open(".")
	if e != nil {
		return ErrObjectCleanupUncertain
	}
	e = d.Sync()
	closeErr := d.Close()
	if e != nil || closeErr != nil {
		return ErrObjectCleanupUncertain
	}
	return nil
}
func (g *DedicatedWorkerRoute) beginObjectFence() (os.FileInfo, error) {
	if !g.q.rootOK() {
		return nil, ErrObjectCleanupUncertain
	}
	root := g.q.root
	f, e := root.OpenFile(workerObjectPending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return nil, ErrObjectCleanupUncertain
	}
	// Once created, never remove on an uncertain creation/sync failure.
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		_ = f.Close()
		return nil, ErrObjectCleanupUncertain
	}
	n, e := io.WriteString(f, "v1\n")
	if e != nil || n != 3 || f.Sync() != nil {
		_ = f.Close()
		return nil, ErrObjectCleanupUncertain
	}
	if f.Close() != nil || objectSyncRoot(root) != nil {
		return nil, ErrObjectCleanupUncertain
	}
	current, e := root.Lstat(workerObjectPending)
	if e != nil || !os.SameFile(fi, current) || !g.q.rootOK() {
		return nil, ErrObjectCleanupUncertain
	}
	return fi, nil
}
func (g *DedicatedWorkerRoute) clearObjectFence(fi os.FileInfo) error {
	if fi == nil || !g.q.rootOK() {
		return ErrObjectCleanupUncertain
	}
	root := g.q.root
	current, e := root.Lstat(workerObjectPending)
	if e != nil || !current.Mode().IsRegular() || !os.SameFile(fi, current) {
		return ErrObjectCleanupUncertain
	}
	// Exact marker only, and only AFTER proven cleanup; no scanning or deleting
	// unknown stage/object/marker entries. Failed directory sync is sticky too.
	if root.Remove(workerObjectPending) != nil || objectSyncRoot(root) != nil {
		return ErrObjectCleanupUncertain
	}
	return nil
}
func (g *DedicatedWorkerRoute) quarantineObject(stage ObjectStage) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	g.objectCleanupErr = ErrObjectCleanupUncertain
	if stage != nil {
		g.uncertainObject = stage
	}
}
