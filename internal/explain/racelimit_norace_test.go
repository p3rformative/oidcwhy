//go:build !race

package explain

import "time"

// raceEnabled is false in builds without -race.
const raceEnabled = false

// worstCaseTimeLimit is the wall-clock bound of
// TestCompareBudgetBoundsWorstCaseTime without -race.
const worstCaseTimeLimit = 2 * time.Second
