// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"fmt"
	"io"

	"ctlplne.dev/cratectl/internal/consoleui"
	"ctlplne.dev/cratectl/internal/notices"
)

// writeLicenses prints the notices of the linked Go code and of the console.
func writeLicenses(w io.Writer) error {
	console, err := consoleui.Notices()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n%s", notices.Text, console)
	return err
}
