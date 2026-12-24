package guestdrop

import _ "embed"

//go:embed browser.mjs
var browserModule string

// BrowserModule is immutable source for explicitly opted-in landing handlers.
// Nothing registers it by default.
func BrowserModule() string { return browserModule }
