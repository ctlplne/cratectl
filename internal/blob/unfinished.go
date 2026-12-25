// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// AbandonAfter is older than any upload can be that still goes on: a request ends
// after 24 hours at most.
const AbandonAfter = 48 * time.Hour

var bucketKey = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}/sha256/[0-9a-f]{2}/[0-9a-f]{64}$`)

// AbandonUploads gives up uploads in parts that began before a time and were never
// completed, and returns how many. A process that was killed leaves one behind. No
// listing shows it, and its parts take space until it is given up (ADR 0268). Only
// objects of this store are touched, because others may use the same bucket.
func (s *S3) AbandonUploads(ctx context.Context, before time.Time) (int, error) {
	abandoned := 0
	query := url.Values{"uploads": {""}, "prefix": {s.cfg.Prefix}, "max-uploads": {"1000"}}
	for range 1000 {
		u := *s.base
		u.Path, u.RawQuery = "/"+s.cfg.Bucket, query.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return abandoned, err
		}
		crypt.SignAWSV4(request, s.cfg.AccessKey, s.cfg.SecretKey, s.cfg.Region, "s3", crypt.EmptySHA256, time.Now())
		response, err := s.client.Do(request)
		if err != nil {
			return abandoned, fmt.Errorf("%w: %v", ErrRemote, err)
		}
		if response.StatusCode != http.StatusOK {
			return abandoned, remoteStatus(response)
		}
		var page struct {
			IsTruncated        bool
			NextKeyMarker      string
			NextUploadIDMarker string `xml:"NextUploadIdMarker"`
			Upload             []struct {
				Key       string
				UploadID  string `xml:"UploadId"`
				Initiated time.Time
			}
		}
		err = xml.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&page)
		response.Body.Close()
		if err != nil {
			return abandoned, fmt.Errorf("%w: upload listing", ErrRemote)
		}
		for _, upload := range page.Upload {
			key, ours := strings.CutPrefix(upload.Key, s.cfg.Prefix)
			if !ours || !bucketKey.MatchString(key) || upload.UploadID == "" || upload.Initiated.IsZero() || !upload.Initiated.Before(before) {
				continue
			}
			answer, err := s.request(ctx, http.MethodDelete, upload.Key, url.Values{"uploadId": {upload.UploadID}}, nil, 0, crypt.EmptySHA256, nil)
			if err != nil {
				return abandoned, err
			}
			if answer.StatusCode != http.StatusNoContent && answer.StatusCode != http.StatusOK {
				// Another server of the installation may have been faster.
				if err := remoteStatus(answer); !errors.Is(err, fs.ErrNotExist) {
					return abandoned, err
				}
				continue
			}
			answer.Body.Close()
			abandoned++
		}
		if !page.IsTruncated || page.NextKeyMarker == "" || page.NextKeyMarker == query.Get("key-marker") && page.NextUploadIDMarker == query.Get("upload-id-marker") {
			return abandoned, nil
		}
		query.Set("key-marker", page.NextKeyMarker)
		query.Set("upload-id-marker", page.NextUploadIDMarker)
	}
	return abandoned, nil
}
