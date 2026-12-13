package app

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSameOriginRequiresExactPublicSchemeAndAuthority(t *testing.T) {
	a := &App{cfg: Config{PublicScheme: "https"}}
	for _, tc := range []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{name: "exact", host: "example.test", origin: "https://example.test", want: true},
		{name: "host case insensitive", host: "example.test", origin: "https://EXAMPLE.TEST", want: true},
		{name: "default port equivalent", host: "example.test", origin: "https://example.test:443", want: true},
		{name: "wrong scheme", host: "example.test", origin: "http://example.test"},
		{name: "wrong host", host: "example.test", origin: "https://evil.test"},
		{name: "suffix host", host: "example.test", origin: "https://example.test.evil"},
		{name: "wrong port", host: "example.test:8443", origin: "https://example.test"},
		{name: "path in Origin", host: "example.test", origin: "https://example.test/path"},
		{name: "opaque origin", host: "example.test", origin: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.test/", nil)
			req.Host = tc.host
			req.Header.Set("Origin", tc.origin)
			if got := a.sameOrigin(req); got != tc.want {
				t.Fatalf("sameOrigin(%q, host %q)=%t, want %t", tc.origin, tc.host, got, tc.want)
			}
		})
	}
}

func TestSameOriginRejectsMultipleOriginHeaders(t *testing.T) {
	a := &App{cfg: Config{PublicScheme: "https"}}
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.Header.Add("Origin", "https://example.test")
	req.Header.Add("Origin", "https://evil.test")
	if a.sameOrigin(req) {
		t.Fatal("multiple Origin headers were accepted")
	}
}

func TestVideoPreviewWritesRequireSameOrigin(t *testing.T) {
	a := &App{cfg: Config{}}
	for _, tc := range []struct {
		path, method, origin string
		want                 bool
	}{
		{"/api/v1/thumbs", http.MethodPut, "http://example.test", true},
		{"/api/v1/thumbs", http.MethodPut, "http://evil.test", false},
		{"/api/v1/thumbs/select", http.MethodPost, "http://example.test", true},
		{"/api/v1/thumbs/select", http.MethodPost, "http://evil.test", false},
	} {
		req := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
		req.Host = "example.test"
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if got := a.originRequestAllowed(req, tc.path); got != tc.want {
			t.Errorf("originRequestAllowed(%s %s, Origin=%s)=%t want %t", tc.method, tc.path, tc.origin, got, tc.want)
		}
	}
}

func TestSameOriginMutationAllowsFetchMetadataOnlyWithoutOrigin(t *testing.T) {
	a := &App{cfg: Config{PublicScheme: "https"}}
	for _, tc := range []struct {
		name       string
		origins    []string
		fetchSites []string
		referers   []string
		want       bool
	}{
		{name: "exact origin", origins: []string{"https://example.test"}, want: true},
		{name: "missing origin with same-origin fetch site", fetchSites: []string{"same-origin"}, want: true},
		{name: "missing origin without fetch site"},
		{name: "missing origin with same-site fetch site", fetchSites: []string{"same-site"}},
		{name: "missing origin with cross-site fetch site", fetchSites: []string{"cross-site"}},
		{name: "missing origin with duplicate fetch site", fetchSites: []string{"same-origin", "same-origin"}},
		{name: "missing origin ignores referer", referers: []string{"https://example.test/page"}},
		{name: "foreign origin is not overridden", origins: []string{"https://evil.test"}, fetchSites: []string{"same-origin"}},
		{name: "null origin is not overridden", origins: []string{"null"}, fetchSites: []string{"same-origin"}},
		{name: "malformed origin is not overridden", origins: []string{"not-an-origin"}, fetchSites: []string{"same-origin"}},
		{name: "duplicate origins are not overridden", origins: []string{"https://example.test", "https://evil.test"}, fetchSites: []string{"same-origin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/plugins", nil)
			for _, origin := range tc.origins {
				req.Header.Add("Origin", origin)
			}
			for _, fetchSite := range tc.fetchSites {
				req.Header.Add("Sec-Fetch-Site", fetchSite)
			}
			for _, referer := range tc.referers {
				req.Header.Add("Referer", referer)
			}
			if got := a.sameOriginOrBrowserMutation(req); got != tc.want {
				t.Fatalf("sameOriginOrBrowserMutation()=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestMutationFetchMetadataDoesNotTrustForwardedHeaders(t *testing.T) {
	a := &App{cfg: Config{PublicScheme: "https"}}
	req := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/plugins", nil)
	req.Header.Set("X-Forwarded-Host", "example.test")
	req.Header.Set("X-Forwarded-Proto", "https")
	if a.sameOriginOrBrowserMutation(req) {
		t.Fatal("forwarded headers alone allowed a mutation without Origin")
	}
}

func TestMutationGuardUsesFetchMetadataOnlyForExistingOriginGuardedRoutes(t *testing.T) {
	a := &App{cfg: Config{PublicScheme: "https"}}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/ai/describe"},
		{http.MethodPut, "/api/v1/thumbs"},
		{http.MethodPost, "/api/v1/thumbs/select"},
		{http.MethodPost, "/plugins"},
		{http.MethodPost, "/api/v1/plugins"},
		{http.MethodPatch, "/api/v1/plugins/demo"},
		{http.MethodPost, "/api/v1/rclone-jobs"},
		{http.MethodPost, "/api/v1/rclone-jobs/run-1"},
		{http.MethodPut, "/api/v1/plugin-installations/demo"},
		{http.MethodPost, "/api/v1/plugin-installations"},
		{http.MethodPost, "/api/v1/jobs/run-1/cancellations"},
		{http.MethodPost, "/api/v1/notifications/event-1/read"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			if !a.originRequestAllowed(req, tc.path) {
				t.Fatal("same-origin Fetch Metadata without Origin was rejected")
			}
			req.Header.Set("Origin", "https://evil.test")
			if a.originRequestAllowed(req, tc.path) {
				t.Fatal("Fetch Metadata overrode a present foreign Origin")
			}
		})
	}
}

func TestSameOriginBrowserReadRejectsDuplicateFallbackHeaders(t *testing.T) {
	a := &App{cfg: Config{}}
	for _, tc := range []struct {
		name string
		add  func(*http.Request)
	}{
		{name: "Sec-Fetch-Site", add: func(r *http.Request) {
			r.Header.Add("Sec-Fetch-Site", "same-origin")
			r.Header.Add("Sec-Fetch-Site", "same-origin")
		}},
		{name: "Referer", add: func(r *http.Request) {
			r.Header.Add("Referer", "http://example.test/page")
			r.Header.Add("Referer", "http://evil.test/page")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.test/", nil)
			tc.add(req)
			if a.sameOriginOrBrowserRead(req) {
				t.Fatal("duplicate browser fallback headers were accepted")
			}
		})
	}
}

func TestForwardedProtoDoesNotSetOriginSchemeOrSecureCookie(t *testing.T) {
	a := &App{cfg: Config{}}
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Origin", "https://example.test")
	if a.sameOrigin(req) {
		t.Fatal("X-Forwarded-Proto changed the expected origin scheme")
	}
	if a.sessionCookieSecure(req) {
		t.Fatal("X-Forwarded-Proto enabled the Secure cookie")
	}
	req.TLS = &tls.ConnectionState{}
	if !a.sessionCookieSecure(req) {
		t.Fatal("direct TLS request did not enable the Secure cookie")
	}
}
