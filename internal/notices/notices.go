// SPDX-License-Identifier: BUSL-1.1

// Package notices carries our license and the license texts of the third-party
// code that is linked into our programs, so that they go wherever a program
// goes.
package notices

import (
	_ "embed"
	"strings"
)

// scripts/go_notices.py copies the first text from LICENSE and writes the
// second from the exact linked modules.
var (
	//go:embed license.txt
	license string
	//go:embed third-party-notices.txt
	thirdParty string
)

// Text is our license, then the third-party notices.
var Text = license + "\n" + strings.Repeat("=", 72) + "\n\n" + thirdParty
