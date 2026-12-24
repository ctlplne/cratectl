// SPDX-License-Identifier: BUSL-1.1

// Package notices carries the license texts of the third-party code that is
// linked into our programs, so that they go wherever a program goes.
package notices

import _ "embed"

// Text is written by scripts/go_notices.py from the exact linked modules.
//
//go:embed third-party-notices.txt
var Text string
