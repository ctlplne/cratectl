// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// Of a bucket that others use too, only old uploads of this store's own objects are
// given up, over all pages of the listing. One that another server has just given up
// does not matter, and a listing that repeats itself ends.
func TestOnlyOldUploadsOfTheStoreAreAbandoned(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	digest := strings.Repeat("ab", 32)
	ours := "site-a/acme/sha256/ab/" + digest
	upload := func(key, id string, age time.Duration) string {
		return fmt.Sprintf("<Upload><Key>%s</Key><UploadId>%s</UploadId><Initiated>%s</Initiated></Upload>", key, id, now.Add(-age).Format(time.RFC3339Nano))
	}
	pages := map[string]string{
		"": "<IsTruncated>true</IsTruncated><NextKeyMarker>k1</NextKeyMarker><NextUploadIdMarker>u1</NextUploadIdMarker>" + upload(ours, "old-1", 50*time.Hour) + upload(ours, "young", 47*time.Hour) +
			upload("site-a/backup.tar", "another-program", 99*time.Hour) + upload("site-a/acme/sha256/ab/"+digest+".tmp", "no-object", 99*time.Hour) + "<Upload><Key>" + ours + "</Key><UploadId>no-date</UploadId></Upload>",
		"k1": "<IsTruncated>true</IsTruncated><NextKeyMarker>k2</NextKeyMarker><NextUploadIdMarker>u2</NextUploadIdMarker>" + upload(ours, "gone", 80*time.Hour) + upload(ours, "old-2", 490*time.Hour),
		"k2": "<IsTruncated>true</IsTruncated><NextKeyMarker>k2</NextKeyMarker><NextUploadIdMarker>u2</NextUploadIdMarker>" + upload("site-b/acme/sha256/ab/"+digest, "another-site", 99*time.Hour),
	}
	given := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method == http.MethodDelete {
			if q.Get("uploadId") == "gone" {
				w.WriteHeader(404)
				return
			}
			given = append(given, r.URL.Path+" "+q.Get("uploadId"))
			w.WriteHeader(204)
			return
		}
		if !q.Has("uploads") || q.Get("prefix") != "site-a/" || r.URL.Path != "/shared" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			t.Error("listing", r.URL)
		}
		_, _ = fmt.Fprint(w, `<?xml version="1.0"?><ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`+pages[q.Get("key-marker")]+"</ListMultipartUploadsResult>")
	}))
	defer server.Close()
	remote, err := NewS3(S3Config{Endpoint: server.URL, Bucket: "shared", Prefix: "site-a/", Region: "us-east-1", AccessKey: "a", SecretKey: "s"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	n, err := remote.AbandonUploads(t.Context(), now.Add(-AbandonAfter))
	if want := []string{"/shared/" + ours + " old-1", "/shared/" + ours + " old-2"}; err != nil || n != 2 || !slices.Equal(given, want) {
		t.Fatal(n, err, given)
	}
	server.Close()
	if _, err := remote.AbandonUploads(t.Context(), now); err == nil {
		t.Fatal("a bucket that does not answer")
	}
}
