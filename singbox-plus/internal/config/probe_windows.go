//go:build windows

package config

import "errors"

// ProbeCore is only supported on Linux /proc.
func ProbeCore(_ string, _ bool) (string, error) {
	return "", errors.New("cannot read Linux boot identity")
}
