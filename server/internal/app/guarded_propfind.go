package app

import (
	"bytes"
	"net/http"

	"golang.org/x/net/webdav"
)

const maxGuardedPropfindBody = 512 << 10
const maxGuardedPropfindRequest = 64 << 10

// Buffer only guarded listings, never file uploads/downloads. A streaming
// Multi-Status can write a 207 header and then fail mid-directory. Returning
// partial success can cause a sync client to infer deletion of missing names.
type guardedPropfindBuffer struct {
	header   http.Header
	body     bytes.Buffer
	status   int
	overflow bool
}

func (b *guardedPropfindBuffer) Header() http.Header { return b.header }
func (b *guardedPropfindBuffer) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}
func (b *guardedPropfindBuffer) Write(data []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	if b.overflow || len(data) > maxGuardedPropfindBody-b.body.Len() {
		b.overflow = true
		return 0, errGuardedDirLimit
	}
	return b.body.Write(data)
}
func finishGuardedPropfind(w http.ResponseWriter, b *guardedPropfindBuffer, state *guardedListingState, handlerErr error) {
	if b.overflow || (state != nil && state.limited.Load()) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "guarded directory listing exceeds bounded limit", http.StatusInsufficientStorage)
		return
	}
	if (state != nil && state.failed.Load()) || (b.status == http.StatusMultiStatus && handlerErr != nil) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "30")
		http.Error(w, "storage volume listing unavailable", http.StatusServiceUnavailable)
		return
	}
	for k, v := range b.header {
		w.Header()[k] = append([]string(nil), v...)
	}
	if b.status == 0 {
		b.status = http.StatusOK
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}
func serveGuardedPropfind(w http.ResponseWriter, r *http.Request, h *webdav.Handler, fs guardedWebDAVFS) {
	if r.ContentLength > maxGuardedPropfindRequest {
		http.Error(w, "guarded PROPFIND request too large", http.StatusRequestEntityTooLarge)
		return
	}
	b := &guardedPropfindBuffer{header: make(http.Header)}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(b, r.Body, maxGuardedPropfindRequest)
		defer r.Body.Close()
	}
	var handlerErr error
	original := h.Logger
	h.Logger = func(req *http.Request, err error) {
		handlerErr = err
		if original != nil {
			original(req, err)
		}
	}
	h.ServeHTTP(b, r)
	h.Logger = original
	finishGuardedPropfind(w, b, fs.state, handlerErr)
}
