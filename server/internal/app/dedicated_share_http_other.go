//go:build !linux

package app

import "net/http"

func NewDedicatedShareHTTP(*DedicatedCookieAuth) (http.Handler, error) { return nil, ErrDedicatedState }
