// Package promsnapshot renders fixed-cardinality Prometheus exposition from
// cached identity-free metrics. No I/O or labels; authentication is caller-owned.
package promsnapshot

import (
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"math"
	"strconv"
	"strings"
)

const MaxBytes = 8 * 1024
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

type Input struct {
	HTTP          diagnosticbundle.Counts
	Active        uint64
	Host          diagnosticbundle.Host
	Capacity      diagnosticbundle.Capacity
	Disk, Network diagnosticbundle.IO
}
type writer struct{ b strings.Builder }

func (w *writer) metric(name, kind, help, value string) {
	w.b.WriteString("# HELP " + name + " " + help + "\n# TYPE " + name + " " + kind + "\n" + name + " " + value + "\n")
}
func (w *writer) count(name, help string, n uint64) {
	w.metric(name, "counter", help, strconv.FormatUint(n, 10))
}
func (w *writer) integer(name, help string, n uint64) {
	w.metric(name, "gauge", help, strconv.FormatUint(n, 10))
}
func (w *writer) gauge(name, help string, n float64) {
	w.metric(name, "gauge", help, strconv.FormatFloat(n, 'g', -1, 64))
}
func (w *writer) flag(name, help string, v bool) {
	n := uint64(0)
	if v {
		n = 1
	}
	w.integer(name, help, n)
}
func finite(n float64) bool  { return n >= 0 && !math.IsNaN(n) && !math.IsInf(n, 0) }
func percent(n float64) bool { return finite(n) && n <= 100 }
func validHost(h diagnosticbundle.Host) bool {
	if h.State != diagnosticbundle.Available || h.Current == nil {
		return false
	}
	g := h.Current
	if !percent(g.CPUPercent) || !percent(g.MemoryPercent) || g.MemoryTotalBytes == 0 || g.MemoryAvailableBytes > g.MemoryTotalBytes {
		return false
	}
	for _, n := range g.LoadAverage {
		if !finite(n) {
			return false
		}
	}
	return true
}
func validCapacity(c diagnosticbundle.Capacity) bool {
	return c.State == diagnosticbundle.Available && c.Current != nil && c.Current.ObservedFilesystems > 0 && percent(c.Current.LowestAvailablePercent)
}
func validIO(v diagnosticbundle.IO) bool {
	return v.State == diagnosticbundle.Available && v.Current != nil && v.Current.ObservedSources > 0 && finite(v.Current.MaxInBytesPerSecond) && finite(v.Current.MaxOutBytesPerSecond)
}

// Render completes the whole body before returning; a size failure cannot
// emit partial exposition. Each fixed metric family has one unlabelled sample.
func Render(in Input) ([]byte, error) {
	var w writer
	w.count("mounvix_http_requests_total", "Observed completed HTTP requests since process start.", in.HTTP.Requests)
	w.count("mounvix_http_client_errors_total", "Observed HTTP 4xx responses since process start.", in.HTTP.ClientErrors)
	w.count("mounvix_http_server_errors_total", "Observed HTTP 5xx responses since process start.", in.HTTP.ServerErrors)
	w.count("mounvix_http_body_read_bytes_total", "Observed HTTP request body bytes read since process start.", in.HTTP.InBytes)
	w.count("mounvix_http_body_written_bytes_total", "Observed HTTP response body bytes written since process start.", in.HTTP.OutBytes)
	w.integer("mounvix_http_active_requests", "Active observed HTTP requests including the current scrape.", in.Active)
	h := validHost(in.Host)
	w.flag("mounvix_host_data_known", "Fresh valid host CPU and memory sample is available.", h)
	if h {
		g := in.Host.Current
		w.gauge("mounvix_host_cpu_usage_ratio", "Observed host aggregate CPU busy ratio.", g.CPUPercent/100)
		w.gauge("mounvix_host_memory_used_ratio", "Observed host memory used ratio.", g.MemoryPercent/100)
		w.integer("mounvix_host_memory_total_bytes", "Observed host memory total bytes.", g.MemoryTotalBytes)
		w.integer("mounvix_host_memory_available_bytes", "Observed host available memory bytes.", g.MemoryAvailableBytes)
		w.gauge("mounvix_host_load1", "Observed one-minute host load average.", g.LoadAverage[0])
		w.gauge("mounvix_host_load5", "Observed five-minute host load average.", g.LoadAverage[1])
		w.gauge("mounvix_host_load15", "Observed fifteen-minute host load average.", g.LoadAverage[2])
	}
	c := validCapacity(in.Capacity)
	w.flag("mounvix_local_capacity_data_known", "Fresh valid local capacity observation is available.", c)
	if c {
		g := in.Capacity.Current
		w.flag("mounvix_local_capacity_partial", "Some local filesystem capacity observations are unavailable or limited.", in.Capacity.Partial)
		w.integer("mounvix_local_capacity_observed_filesystems", "Number of observed local filesystems, not a byte sum.", g.ObservedFilesystems)
		w.gauge("mounvix_local_capacity_min_available_ratio", "Lowest available ratio among observed local filesystems.", g.LowestAvailablePercent/100)
	}
	renderIO(&w, "mounvix_disk", in.Disk)
	renderIO(&w, "mounvix_network", in.Network)
	if w.b.Len() > MaxBytes {
		return nil, errors.New("metrics snapshot exceeds size limit")
	}
	return []byte(w.b.String()), nil
}
func renderIO(w *writer, prefix string, v diagnosticbundle.IO) {
	known := validIO(v)
	w.flag(prefix+"_data_known", "Fresh valid I/O rate observation is available.", known)
	if !known {
		return
	}
	g := v.Current
	w.flag(prefix+"_partial", "Some counters are unavailable or limited.", v.Partial)
	w.integer(prefix+"_observed_sources", "Number of observed individual logical devices or interfaces.", g.ObservedSources)
	w.gauge(prefix+"_max_individual_in_bytes_per_second", "Maximum observed individual input rate, never summed across sources.", g.MaxInBytesPerSecond)
	w.gauge(prefix+"_max_individual_out_bytes_per_second", "Maximum observed individual output rate, never summed across sources.", g.MaxOutBytesPerSecond)
}
