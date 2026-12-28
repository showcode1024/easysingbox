//go:build windows

package main

import "errors"

func reexecSelf() error {
	return errors.New("self re-exec is not supported on Windows")
}
