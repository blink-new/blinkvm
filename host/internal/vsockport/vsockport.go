// Package vsockport asks a Firecracker VMM's vsock socket whether a guest port is open.
package vsockport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// ErrRefused is a port nothing in the guest listens on: the VMM closes the connection before "OK".
var ErrRefused = errors.New("the guest refused the port")

// Probe connects once to port through the VMM's socket uds and closes the connection: nil when the guest accepts it,
// ErrRefused when nothing listens there, another error when the VMM did not answer.
func Probe(ctx context.Context, uds string, port uint32) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", uds)
	if err != nil {
		return err
	}
	defer c.Close()
	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", port); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	switch {
	case strings.HasPrefix(line, "OK "):
		return nil
	case line == "" && errors.Is(err, io.EOF):
		return ErrRefused
	default:
		return fmt.Errorf("vsock connect to port %d: %q %v", port, strings.TrimSpace(line), err)
	}
}

// Wait probes port every interval until the guest accepts it, ctx ends or limit passes; the error then wraps the
// last probe's (ErrRefused for a guest that never listened).
func Wait(ctx context.Context, uds string, port uint32, limit, every time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		err := Probe(ctx, uds, port)
		if err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("port %d not open after %s: %w", port, limit, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("port %d: %w (last: %v)", port, ctx.Err(), err)
		case <-time.After(every):
		}
	}
}
