package guest

import (
	"errors"
	"time"
)

// A call id starts its command at most once (issue 589). The agent keeps an id as long as it keeps the process
// (callKeep after it exits). An id it does not know is either new, or one it forgot: after callKeep, or because the
// agent restarted. A repeat of a forgotten call must not start the command again, so it is refused with 410
// call_expired, and the client reports that the command may or may not have run.
//
// The client marks a call's first send (callFirst), and sends with every repeat the call's age: how long ago it was
// first sent, on the client's monotonic clock (callAgeMs). An age compares with nothing on another machine's clock, so
// clock skew cannot change the answer. A call the agent does not know starts when it is a first send, or a repeat
// whose age is under callKeep and shorter than the agent's own uptime (a call first sent after the agent started,
// that the agent does not know, never started). Otherwise it is refused.

// callKeep is how long a finished process, and its call id, is kept.
const callKeep = 10 * time.Minute

// ErrCallExpired refuses a repeated call the agent can no longer answer for: it may have run already.
var ErrCallExpired = errors.New("this call was first sent too long ago, or before the sandbox's agent started, so it cannot tell whether it already ran; it was not started again")

// callMayStart applies the rule above to a call id the agent does not know. A call that says neither (an older
// client) counts as a first send.
func callMayStart(first bool, ageMs int64, uptime time.Duration) bool {
	if first || ageMs <= 0 {
		return true
	}
	age := time.Duration(ageMs) * time.Millisecond
	return age < callKeep && age < uptime
}
