// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"testing"
	"time"
)

func TestPollBudgetEndsOnAttemptsOrElapsedTime(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	attempts := func(step time.Duration) int {
		b := pollBudget{polls: 40, elapsed: 2 * time.Second}
		n := 0
		for now := start; b.next(now); now = now.Add(step) {
			n++
			if n > 1000 {
				t.Fatal("budget never ended")
			}
		}
		return n
	}
	// Fast polls stop at the attempt count.
	if n := attempts(time.Millisecond); n != 40 {
		t.Fatal("fast polls", n)
	}
	// Under load each poll takes far longer than its 50 ms sleep; the
	// wall-clock budget must still end the wait near two seconds.
	if n := attempts(220 * time.Millisecond); n != 10 {
		t.Fatal("slow polls", n)
	}
	// A single attempt that already outlasts the budget gets no retry.
	b := pollBudget{polls: 40, elapsed: 2 * time.Second}
	if !b.next(start) || b.next(start.Add(2*time.Second)) {
		t.Fatal("first attempt or exhausted budget")
	}
}
