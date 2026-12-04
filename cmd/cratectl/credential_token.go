// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"

	"ctlplne.dev/cratectl/internal/configfile"
)

// Credential issue and rotation return a new token once (ADR 0092). The CLI
// never prints it: it writes the token to a new private file and prints the
// response with the token replaced.
var credentialTokenPath = regexp.MustCompile(`^/api/v1/credentials(/ctk_[a-f0-9]{32}/rotate)?$`)

const credentialResponseLimit = 64 << 10

func credentialTokenRequest(method, path string) bool {
	return method == "POST" && credentialTokenPath.MatchString(path)
}

// checkTokenOutput requires --token-output exactly for requests that return
// a token, naming a file that does not exist yet.
func checkTokenOutput(method, path, output string) error {
	issues := credentialTokenRequest(method, path)
	if issues && output == "" {
		return errors.New("issuing or rotating a credential requires --token-output; tokens are never printed")
	}
	if !issues && output != "" {
		return errors.New("--token-output applies only to POST /api/v1/credentials and /api/v1/credentials/ID/rotate")
	}
	if output != "" {
		if _, e := os.Lstat(output); !errors.Is(e, fs.ErrNotExist) {
			return errors.New("--token-output must name a new file")
		}
	}
	return nil
}

// writeCredentialResponse writes a returned token to output and prints the
// response without it.
func writeCredentialResponse(out io.Writer, body io.Reader, output string) error {
	data, e := io.ReadAll(io.LimitReader(body, credentialResponseLimit+1))
	defer clear(data)
	if e != nil || len(data) > credentialResponseLimit {
		return errors.New("credential response is incomplete or exceeds its bound")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		_, e = out.Write(data)
		return e
	}
	var token, id string
	_ = json.Unmarshal(fields["token"], &token)
	_ = json.Unmarshal(fields["id"], &id)
	if token != "" {
		raw := []byte(token + "\n")
		defer clear(raw)
		if e := configfile.WriteNewPrivate(output, raw); e != nil {
			return fmt.Errorf("credential %s was issued but its token could not be written; revoke it and issue another", id)
		}
		fields["token"] = json.RawMessage(`"written to --token-output"`)
	}
	redacted, e := json.Marshal(fields)
	if e != nil {
		return e
	}
	_, e = out.Write(redacted)
	return e
}
