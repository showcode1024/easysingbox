//go:build windows

package config

import (
	"context"
	"errors"
)

func background(context.Context, LocalService, string) error {
	return errors.New("service control requires Linux")
}
