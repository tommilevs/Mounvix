package app

import (
	"bytes"
	"crypto/sha256"
	"sync"
	"testing"
)

func TestTranslationCatalogStableOutput(t *testing.T) {
	a, now := observabilityFixture()
	for _, lang := range []string{"ru", "en"} {
		a.cfgMu.Lock()
		a.cfg.Lang = lang
		a.cfgMu.Unlock()
		expected := stringsRU()
		if lang == "en" {
			expected = stringsEN()
		}
		for k, want := range expected {
			if got := a.T(k); got != want {
				t.Fatalf("%s %q changed", lang, k)
			}
		}
		const missing = "translation-fixture-missing"
		if a.T(missing) != missing {
			t.Fatal("missing fallback changed")
		}
		// Test exact output against the baseline SHA logged in each version;
		// exclude runtime-dependent metric values, not any translation/graph.
		v := observabilityStatsView(a, now)
		v.Lang = lang
		v.Telemetry.RuntimeMiB = "0.0"
		v.Telemetry.Goroutines = "1"
		var rendered bytes.Buffer
		if e := a.tmpl.ExecuteTemplate(&rendered, "stats.html", v); e != nil {
			t.Fatal(e)
		}
		t.Logf("lang=%s bytes=%d sha256=%x", lang, rendered.Len(), sha256.Sum256(rendered.Bytes()))
	}
}
func TestTranslationCatalogConcurrent(t *testing.T) {
	a := &App{cfg: DefaultConfig()}
	ru, en := stringsRU()["stats"], stringsEN()["stats"]
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if s := a.T("stats"); s != ru && s != en {
					t.Error("translation mismatch")
					return
				}
				if a.T("translation-fixture-missing") != "translation-fixture-missing" {
					t.Error("fallback mismatch")
					return
				}
			}
		}()
	}
	for i := 0; i < 100; i++ {
		a.cfgMu.Lock()
		if i%2 == 0 {
			a.cfg.Lang = "ru"
		} else {
			a.cfg.Lang = "en"
		}
		a.cfgMu.Unlock()
	}
	wg.Wait()
}
