//go:build race

package explain

import "time"

// raceEnabled is true in builds with -race.
const raceEnabled = true

// worstCaseTimeLimit is the wall-clock bound of
// TestCompareBudgetBoundsWorstCaseTime. The race detector slows the matcher
// down about 15 times (local median 0.04 s without -race, 0.63 s with it), and
// the runner's CPU share varies, so under -race the bound is 10 s. The
// deterministic part of the test (the cost is under the budget and the
// verdict is DENY) is the same in both builds.
const worstCaseTimeLimit = 10 * time.Second
