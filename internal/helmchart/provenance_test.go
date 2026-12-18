// SPDX-License-Identifier: BUSL-1.1
package helmchart

import (
	"os"
	"strings"
	"testing"
)

// testdata/web-1.0.0.tgz.prov was written by stock Helm v4.2.2
// (helm package --sign) with a throwaway GnuPG 2.5 RSA key.
const stockDigest = "ca00a40927e4e9c1400520f84d02cc3100ed765bd6c39b869b3b03911d90b143"

func stockProvenance(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/web-1.0.0.tgz.prov")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseProvenanceReadsStockHelmFile(t *testing.T) {
	stock := stockProvenance(t)
	web := Coordinate{Name: "web", Version: "1.0.0"}
	for name, data := range map[string]string{"stock": stock, "crlf": strings.ReplaceAll(stock, "\n", "\r\n"), "trailing newline": stock + "\n"} {
		p, err := ParseProvenance([]byte(data), web)
		if err != nil || p.Digest != stockDigest || p.Chart.Name != "web" || p.Chart.Version != "1.0.0" || p.Chart.Description != "signed web" {
			t.Fatal(name, p, err)
		}
	}
	// A dash-escaped message line is unescaped before the YAML is read.
	escaped := strings.Replace(stock, "type: application\n", "type: application\nkeywords:\n- - web\n", 1)
	if p, err := ParseProvenance([]byte(escaped), web); err != nil || len(p.Chart.Keywords) != 1 || p.Chart.Keywords[0] != "web" {
		t.Fatal("dash-escaped line", p, err)
	}
}

// testdata/cert-manager-v1.19.6.tgz.prov is the provenance file
// charts.jetstack.io publishes for cert-manager v1.19.6, signed by the
// cert-manager maintainers' key 1020CF3C033D4F35BAE1C19E1226061C665DF13E. Its
// metadata has dash-escaped list items and a block scalar annotation.
func TestParseProvenanceReadsPublishedCertManagerFile(t *testing.T) {
	data, err := os.ReadFile("testdata/cert-manager-v1.19.6.tgz.prov")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseProvenance(data, Coordinate{Name: "cert-manager", Version: "v1.19.6"})
	if err != nil || p.Digest != "da30bd46705092fdc086571f1dfa18bd626872966eb70cd99fc7bf8f1165a850" || len(p.Chart.Keywords) == 0 || p.Chart.Keywords[0] != "cert-manager" ||
		!strings.Contains(p.Chart.Annotations["artifacthub.io/signKey"], "1020CF3C033D4F35BAE1C19E1226061C665DF13E") {
		t.Fatal(p, err)
	}
}

func TestParseProvenanceRefusesUnboundOrMalformedFiles(t *testing.T) {
	stock := stockProvenance(t)
	web := Coordinate{Name: "web", Version: "1.0.0"}
	digestLine := "  web-1.0.0.tgz: sha256:" + stockDigest + "\n"
	for name, c := range map[string]struct {
		data       string
		coordinate Coordinate
	}{
		"other version":      {stock, Coordinate{Name: "web", Version: "2.0.0"}},
		"other chart":        {stock, Coordinate{Name: "api", Version: "1.0.0"}},
		"second file":        {strings.Replace(stock, digestLine, digestLine+"  api-1.0.0.tgz: sha256:"+stockDigest+"\n", 1), web},
		"other file name":    {strings.Replace(stock, "  web-1.0.0.tgz:", "  web-1.0.1.tgz:", 1), web},
		"short digest":       {strings.Replace(stock, stockDigest, stockDigest[:63], 1), web},
		"other algorithm":    {strings.Replace(stock, "sha256:"+stockDigest, "sha512:"+stockDigest, 1), web},
		"no document marker": {strings.Replace(stock, "\n...\n", "\n", 1), web},
		"two markers":        {strings.Replace(stock, "\n...\n", "\n...\n...\n", 1), web},
		"unescaped dash":     {strings.Replace(stock, "type: application\n", "type: application\n-keywords: x\n", 1), web},
		"unsigned":           {strings.SplitN(stock, "-----BEGIN PGP SIGNATURE-----", 2)[0], web},
		"no end marker":      {strings.Replace(stock, "-----END PGP SIGNATURE-----", "", 1), web},
		"trailing data":      {stock + "\nextra\n", web},
		"bad armor":          {strings.Replace(stock, "wsE5", "ws!5", 1), web},
		"bad header":         {strings.Replace(stock, "Hash: SHA512", "Hash: SHA512\nX-Other: value", 1), web},
		"not clear-signed":   {strings.Replace(stock, "-----BEGIN PGP SIGNED MESSAGE-----", "-----BEGIN PGP MESSAGE-----", 1), web},
		"alias":              {strings.Replace(stock, "files:\n", "files: &f\n", 1), web},
		"oversized":          {strings.Replace(stock, "description: signed web", "description: "+strings.Repeat("x", MaxProvenanceBytes), 1), web},
		"NUL":                {strings.Replace(stock, "signed web", "signed\x00web", 1), web},
		"empty":              {"", web},
	} {
		if p, err := ParseProvenance([]byte(c.data), c.coordinate); err == nil {
			t.Fatal(name, "accepted", p)
		}
	}
}

func TestProvenancePathsNameTheChartArchive(t *testing.T) {
	if c, ok := ParseProvenancePath("charts/web-api-1.2.3-rc.1.tgz.prov"); !ok || c != (Coordinate{Name: "web-api", Version: "1.2.3-rc.1"}) {
		t.Fatal(c, ok)
	}
	for _, path := range []string{"charts/web-1.0.0.tgz", "charts/web-1.0.0.prov", "web-1.0.0.tgz.prov", "charts/web-1.0.0.tgz.prov.prov"} {
		if c, ok := ParseProvenancePath(path); ok {
			t.Fatal(path, c)
		}
	}
	pinned := Coordinate{Name: "web", Version: "1.0.0"}.PinnedPath(stockDigest) + ProvenanceSuffix
	if c, digest, ok := ParsePinnedProvenancePath(pinned); !ok || digest != stockDigest || c.Name != "web" {
		t.Fatal(pinned, c, digest, ok)
	}
	if _, _, ok := ParsePinnedProvenancePath(Coordinate{Name: "web", Version: "1.0.0"}.PinnedPath(stockDigest)); ok {
		t.Fatal("archive locator parsed as provenance")
	}
}
