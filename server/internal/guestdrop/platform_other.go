//go:build !linux

package guestdrop

import "os"

func lockState(*os.Root) (*os.File, error)         { return nil, ErrUnavailable }
func anonymousFile(*os.File) (*os.File, error)     { return nil, ErrUnavailable }
func publishFile(*os.File, *os.File, string) error { return ErrUnavailable }
func freeBytes(*os.File) (uint64, error)           { return 0, ErrUnavailable }
