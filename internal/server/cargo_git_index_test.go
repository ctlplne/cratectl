// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/vcs"
)

func TestReadUploadPackWants(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	body := vcs.Pkt("want "+a+" multi_ack side-band-64k agent=git/2.54.0\n") + vcs.Pkt("want "+b+"\n") + vcs.Flush +
		vcs.Pkt("have "+strings.Repeat("c", 40)+"\n") + vcs.Pkt("done\n")
	wants, err := readUploadPackWants(httptest.NewRequest("POST", "/", strings.NewReader(body)))
	if err != nil || len(wants) != 2 || wants[0] != a || wants[1] != b {
		t.Fatal(wants, err)
	}
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	_, _ = z.Write([]byte(body))
	_ = z.Close()
	request := httptest.NewRequest("POST", "/", &zipped)
	request.Header.Set("Content-Encoding", "gzip")
	if wants, err := readUploadPackWants(request); err != nil || len(wants) != 2 {
		t.Fatal("gzip request", wants, err)
	}
	for _, bad := range []string{"", vcs.Flush + vcs.Pkt("done\n"), vcs.Pkt("want nothex\n") + vcs.Flush, strings.Repeat("x", maxUploadPackRequest+10)} {
		if _, err := readUploadPackWants(httptest.NewRequest("POST", "/", strings.NewReader(bad))); err == nil {
			t.Fatalf("accepted %.40q", bad)
		}
	}
}
