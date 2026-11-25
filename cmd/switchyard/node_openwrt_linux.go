//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"switchyard/internal/platform/openwrt"
)

func runNodeOpenWrtInspect(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: switchyard node-openwrt-inspect")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result, err := openwrt.Observe(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
