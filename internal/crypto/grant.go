// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrGrant reports a download grant that is malformed, sealed for another
// scope, or expired. Callers answer it without saying which.
var ErrGrant = errors.New("invalid, differently scoped or expired download grant")

const grantFieldLimit = 4096

// SealGrant returns an opaque, authenticated and encrypted download grant
// carrying fields until expires. Fields are confidential to the holder of the
// key; scope is bound as associated data and must be presented again to open.
func (k *CursorKey) SealGrant(scope string, fields []string, expires time.Time) (string, error) {
	if k == nil || k.grant == nil || len(scope) > 8192 || len(fields) == 0 || len(fields) > 16 {
		return "", ErrGrant
	}
	total := 0
	for _, field := range fields {
		total += len(field) + 1
		if strings.ContainsRune(field, 0) || total > grantFieldLimit {
			return "", ErrGrant
		}
	}
	plain := strconv.FormatInt(expires.Unix(), 10) + "\x00" + strings.Join(fields, "\x00")
	return "g1." + base64.RawURLEncoding.EncodeToString(k.grant.Seal(nil, nil, []byte(plain), []byte(scope))), nil
}

// OpenGrant verifies a grant for scope at now and returns its fields.
func (k *CursorKey) OpenGrant(scope, token string, now time.Time) ([]string, error) {
	if k == nil || k.grant == nil || len(token) > 8192 || !strings.HasPrefix(token, "g1.") || len(scope) > 8192 {
		return nil, ErrGrant
	}
	sealed, e := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(token, "g1."))
	if e != nil {
		return nil, ErrGrant
	}
	plain, e := k.grant.Open(nil, nil, sealed, []byte(scope))
	if e != nil {
		return nil, ErrGrant
	}
	parts := strings.Split(string(plain), "\x00")
	expires, e := strconv.ParseInt(parts[0], 10, 64)
	if e != nil || len(parts) < 2 || !now.Before(time.Unix(expires, 0)) {
		return nil, ErrGrant
	}
	return parts[1:], nil
}
