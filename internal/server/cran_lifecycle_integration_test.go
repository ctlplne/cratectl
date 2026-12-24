//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Download the current graph first so connectivity, credentials or a broken
// R installation can never masquerade as retirement of the older version.
const cranLifecycleClient = cranReplicationClient + `
want <- Sys.getenv("CRATECTL_OLD_VISIBLE") == "yes"
stopifnot(index[app,"Version"] == "2.0.0")
for (key in c("SOURCE","MAC","WINDOWS")) {
  path <- Sys.getenv(paste0("CRATECTL_OLD_",key))
  dst <- file.path(Sys.getenv("CRATECTL_CRAN_DOWNLOADS"),key)
  rc <- tryCatch(suppressWarnings(utils::download.file(paste0(repo,"/",path),dst,
           method="libcurl",mode="wb",headers=hdr,quiet=TRUE)),error=function(e) 1L)
  stopifnot((rc == 0L) == want)
}
cat("cratectl-lifecycle-checked\n")
`

func TestCRANRetirementRestoreAndCollectionWithStockR(t *testing.T) {
	const tenant = "cran-lifecycle"
	const repo = "retained-r"
	const route = "/cran/" + repo + "/"
	rHome := stockRHome(t)
	series := stockRSeries(t, rHome)
	f := newReclaimProcesses(t, tenant)
	driver := filepath.Join(f.private, "client.R")
	if err := os.WriteFile(driver, []byte(cranLifecycleClient), 0600); err != nil {
		t.Fatal(err)
	}
	// Separate versions and a dependency across all three index families.
	const dependency = "src/contrib/Cratectl.ReplicaData_2.2-0.tar.gz"
	files := map[string][]byte{dependency: cranSource(t, "Cratectl.ReplicaData", "2.2-0", "", "Current data.\n")}
	paths := func(version string) map[string]string {
		name := "CratectlReplica_" + version
		return map[string]string{
			"SOURCE":  "src/contrib/" + name + ".tar.gz",
			"MAC":     "bin/macosx/sonoma-arm64/contrib/" + series + "/" + name + ".tgz",
			"WINDOWS": "bin/windows/contrib/" + series + "/" + name + ".zip",
		}
	}
	for _, version := range []string{"1.0.0", "2.0.0"} {
		targets := paths(version)
		files[targets["SOURCE"]] = cranSource(t, "CratectlReplica", version, "Cratectl.ReplicaData (>= 2.2-0)", "Source "+version+"\n")
		files[targets["MAC"]] = cranBinaryPackageFixture(t, "CratectlReplica", version, "R "+series+".0; aarch64-apple-darwin23; 2026-11-19; unix", "macOS "+version+"\n", false)
		files[targets["WINDOWS"]] = cranBinaryPackageFixture(t, "CratectlReplica", version, "R "+series+".0; ; 2026-11-19; windows", "Windows "+version+"\n", true)
	}
	old, latest := paths("1.0.0"), paths("2.0.0")
	// The historical source alias and canonical binary URLs must agree.
	previous := map[string]string{"SOURCE": "src/contrib/Archive/CratectlReplica/" + filepath.Base(old["SOURCE"]), "MAC": old["MAC"], "WINDOWS": old["WINDOWS"]}
	check := func(stage string, visible bool, reader string) {
		token := filepath.Join(f.private, "reader.token")
		if err := os.WriteFile(token, []byte(reader+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Helper()
		flag, status := "no", 404
		if visible {
			flag, status = "yes", 200
		}
		extra := []string{"CRATECTL_OLD_VISIBLE=" + flag}
		for k, p := range previous {
			extra = append(extra, "CRATECTL_OLD_"+k+"="+p)
			if code, b := f.hosted("GET", route+p, nil); code != status || visible && !bytes.Equal(b, files[old[k]]) {
				t.Fatal(stage, p, code)
			}
		}
		dir := t.TempDir()
		out, err := runCRANDownload(t, rHome, t.TempDir(), dir, driver, f.ca, f.url()+"/cran/"+repo, token, extra...)
		if err != nil || !strings.Contains(out, "cratectl-lifecycle-checked") {
			t.Fatal(stage, err, strings.ReplaceAll(out, reader, "[private]"))
		}
		exact := func(local, target string) {
			t.Helper()
			got, err := os.ReadFile(filepath.Join(dir, local))
			if err != nil || !bytes.Equal(got, files[target]) {
				t.Fatal(stage, "download mismatch", target, err)
			}
		}
		exact(filepath.Base(dependency), dependency)
		for k, folder := range map[string]string{"SOURCE": "", "MAC": "mac.binary.sonoma-arm64", "WINDOWS": "win.binary"} {
			exact(filepath.Join(folder, filepath.Base(latest[k])), latest[k])
			if visible {
				exact(k, old[k])
			}
		}
	}
	retired := []string{old["SOURCE"], old["MAC"], old["WINDOWS"]}
	exerciseHostedLifecycle(f, tenant, "cran", repo, files, retired, retired, check)
}
