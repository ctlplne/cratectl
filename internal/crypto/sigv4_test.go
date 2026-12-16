// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// AWS's documented S3 example: GET Object with a Range header.
func TestSignAWSV4MatchesTheS3Example(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	SignAWSV4(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "s3", EmptySHA256, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatal(got)
	}
	if !strings.HasPrefix(uriEncode("a b/c~", false), "a%20b/c~") {
		t.Fatal("uri encoding")
	}
}
