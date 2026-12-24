//go:build !linux

package offdevice

import "os"

func lockWorkerRoute(*os.Root) (*os.File, error) { return nil, ErrUnavailable }
