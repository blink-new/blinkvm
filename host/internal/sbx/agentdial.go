package sbx

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// agentFastBudget bounds the blink-guest-only attempt on a freshly restored clone whose golden is expected to run
// blink-guest (preferAgent). If blink-guest does not answer within this budget while the VM and ctx remain live,
// Activate falls back to the dual-dial path so a create never fails where today's path would succeed.
var agentFastBudget = time.Second

var errVMExitedDuringDial = errors.New("VM exited during agent dial")

// activateAgentFirst tries dialing blink-guest directly for at most budget while watching exited and ctx.
// It returns:
//   - (nil, false) when dialMux succeeded;
//   - (errVMExitedDuringDial, false) when exited closed while ctx was still live;
//   - (ctx.Err(), false) when ctx was cancelled or expired;
//   - (err, true) when dialMux failed or timed out against budget while both the VM and ctx are still live,
//     signalling the caller to fall back to the legacy dual-dial path.
func activateAgentFirst(
	ctx context.Context,
	budget time.Duration,
	exited <-chan struct{},
	dialMux func(context.Context) error,
) (err error, fallback bool) {
	if budget <= 0 {
		budget = agentFastBudget
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, budget)
	defer cancelDial()
	var vmExited atomic.Bool
	if exited != nil {
		go func() {
			select {
			case <-exited:
				vmExited.Store(true)
				cancelDial()
			case <-dialCtx.Done():
			}
		}()
	}
	err = dialMux(dialCtx)
	if err == nil {
		return nil, false
	}
	if vmExited.Load() && ctx.Err() == nil {
		return errVMExitedDuringDial, false
	}
	if ctx.Err() != nil {
		return ctx.Err(), false
	}
	// Check exited synchronously in case the VM died right as dialMux returned an error.
	if exited != nil {
		select {
		case <-exited:
			return errVMExitedDuringDial, false
		default:
		}
	}
	return err, true
}

// preDialMuxLoop retries speculative data-plane mux dials while control-agent Reconnect is settling after a vsock
// reset on restore. Once reconnectDone closes, it attempts at most one final dial (in case the previous attempt raced
// right before the guest agent became reachable) so images without a data-plane agent return immediately instead of
// burning the Activate grace window.
func preDialMuxLoop(ctx context.Context, reconnectDone <-chan struct{}, retryDelay time.Duration, dial func(context.Context) error) {
	if retryDelay <= 0 {
		retryDelay = time.Millisecond
	}
	timer := time.NewTimer(retryDelay)
	defer timer.Stop()
	for {
		if err := dial(ctx); err == nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		// Check reconnectDone before arming the timer so an already-closed reconnectDone never races timer.C.
		select {
		case <-reconnectDone:
			if ctx.Err() == nil {
				_ = dial(ctx)
			}
			return
		default:
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(retryDelay)
		select {
		case <-ctx.Done():
			return
		case <-reconnectDone:
			if ctx.Err() != nil {
				return
			}
			_ = dial(ctx)
			return
		case <-timer.C:
		}
	}
}

// dialAgent connects to a guest's data-plane agent through its VMM's vsock socket. A guest that refuses the agent's
// port before it was ever connected (a root file system without the agent) answers ErrNoDataPlane on this very call,
// with refused set, so the create's own check (agentAnswers) refuses its template (issue 510). Any other failure, or a
// refusal after an earlier connection (the agent stopped), is returned as it is.
func dialAgent(ctx context.Context, uds string, connectedBefore bool) (mc *guestmux.Client, refused bool, err error) {
	mc, err = guestmux.DialRetry(ctx, uds, connectedBefore)
	if err == nil {
		return mc, false, nil
	}
	if !connectedBefore && errors.Is(err, guestmux.ErrPortRefused) {
		return nil, true, fmt.Errorf("%w (%v)", ErrNoDataPlane, err)
	}
	return nil, false, err
}
