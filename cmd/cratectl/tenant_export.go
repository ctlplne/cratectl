// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// The files of an exported folder (ADR 0264). What a run writes has the suffix
// .new until the run has everything, so an earlier export stays complete until then.
const (
	exportReceiptFile = "export.json"
	exportRecordsFile = "records.jsonl"
	exportJournalFile = "journal.jsonl"
	exportObjects     = "objects/sha256"
	exportTree        = "files"
	exportNew         = ".new"
	exportPartial     = ".partial"
	exportUnfinished  = "UNFINISHED"
	exportNotice      = "cratectl export has not finished in this folder. Run the same command again.\n"
	// maxExportLine bounds one record. The largest is an SBOM of 16 MiB in
	// hexadecimal digits beside its components.
	maxExportLine = 64 << 20
	// exportSilence is how long the server may send nothing. Before the first byte
	// of a file it reads all of it.
	exportSilence = 10 * time.Minute
	// exportAttempts is how often a request may fail in a row, and exportFailures
	// how many files may.
	exportAttempts = 6
	exportFailures = 20
)

// exportReceipt says what a folder holds. It is written last.
type exportReceipt struct {
	Version       int                 `json:"version"`
	Tenant        string              `json:"tenant"`
	Server        string              `json:"server"`
	TakenAt       time.Time           `json:"taken_at"`
	Journal       crypt.JournalAnchor `json:"journal"`
	RecordsSHA256 string              `json:"records_sha256"`
	JournalSHA256 string              `json:"journal_sha256"`
	Counts        map[string]int64    `json:"counts"`
	Objects       int                 `json:"objects"`
	Bytes         int64               `json:"bytes"`
	// Withheld are the files that policy lets nobody have or that were deleted,
	// by SHA-256. Their records are there. LeftOut are cached files of proxies.
	Withheld []string `json:"withheld"`
	LeftOut  int      `json:"cached_files_left_out"`
	// TreeSkipped are the paths that this file system cannot hold.
	Tree        bool     `json:"tree"`
	TreeSkipped []string `json:"tree_skipped,omitempty"`
}

// exportedFile is one file that a record names, and exportedTag a tag of an image.
type exportedFile struct {
	Repository, Path, Digest, media string
	Size                            int64
	cached, available               bool
}
type exportedTag struct{ Repository, Image, Tag, Digest string }

// exportRecords is what the records say about files.
type exportRecords struct {
	header  store.TenantExportHeader
	files   []exportedFile
	tags    []exportedTag
	formats map[string]string
	counts  map[string]int64
}

func runTenantExport(args []string, out io.Writer) error {
	f := flag.NewFlagSet("export", flag.ContinueOnError)
	configuration := f.String("config", "", "private client JSON of a tenant administrator")
	output := f.String("output", "", "folder for the export: a new one, or an earlier export to complete or bring up to date")
	caches := f.Bool("with-caches", false, "also export the files that proxies have cached")
	tree := f.Bool("tree", false, "also link the files below files/REPOSITORY, for tools that read a folder")
	transfers := f.Int("transfers", 4, "files to fetch at the same time, 1-16")
	timeout := f.Duration("timeout", 24*time.Hour, "time for the whole export, at most 168h")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *configuration == "" || *output == "" || *transfers < 1 || *transfers > 16 || *timeout < time.Second || *timeout > 168*time.Hour {
		return errors.New("supply config and output, 1-16 transfers and a timeout up to 168h")
	}
	source, done, err := openAgentClient(*configuration)
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	unlock, err := openExportFolder(*output)
	if err != nil {
		return err
	}
	defer unlock()
	source.client.Timeout = 0
	e := &exporter{source: source, folder: *output, caches: *caches, transfers: *transfers, silence: exportSilence, progress: os.Stderr,
		receipt: exportReceipt{Version: store.TenantExportVersion, Server: source.base, Withheld: []string{}, Tree: *tree}}
	if err := e.run(ctx); err != nil {
		return fmt.Errorf("the export is incomplete; run the same command again to go on: %w", err)
	}
	return printExport(out, e.receipt)
}

func printExport(out io.Writer, r exportReceipt) error {
	return json.NewEncoder(out).Encode(map[string]any{"complete": true, "tenant": r.Tenant, "taken_at": r.TakenAt, "journal": r.Journal, "objects": r.Objects, "bytes": r.Bytes,
		"withheld": len(r.Withheld), "cached_files_left_out": r.LeftOut, "tree_skipped": len(r.TreeSkipped)})
}

// openExportFolder makes the folder, or takes one that an export has made, and
// keeps other exports out of it. It never writes among other files.
func openExportFolder(folder string) (func(), error) {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return nil, err
	}
	directory, err := os.Open(folder)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (func(), error) { directory.Close(); return nil, err }
	if err := lockCollection(directory); err != nil {
		return fail(err)
	}
	entries, err := directory.ReadDir(1)
	if err != nil && err != io.EOF {
		return fail(err)
	}
	if len(entries) > 0 {
		notice, _ := os.ReadFile(filepath.Join(folder, exportUnfinished))
		if _, err := readExportReceipt(folder); err != nil && string(notice) != exportNotice {
			return fail(errors.New("the output folder holds other files; name a new one"))
		}
	} else if err := os.WriteFile(filepath.Join(folder, exportUnfinished), []byte(exportNotice), 0o600); err != nil {
		return fail(err)
	}
	return func() { directory.Close() }, nil
}

// exporter makes one export.
type exporter struct {
	source    agentClient
	folder    string
	caches    bool
	transfers int
	progress  io.Writer
	receipt   exportReceipt
	export    int64
	silence   time.Duration
	have      map[string]bool // the files that the folder has, by SHA-256
}

func (e *exporter) path(name string) string {
	return filepath.Join(e.folder, filepath.FromSlash(name))
}

func (e *exporter) run(ctx context.Context) error {
	if err := os.RemoveAll(e.path(exportTree + exportNew)); err != nil {
		return err
	}
	records, err := e.records(ctx)
	if err != nil {
		return fmt.Errorf("the records: %w", err)
	}
	e.export = records.header.Export
	if err := e.objects(ctx, e.wanted(records)); err != nil {
		return err
	}
	if err := e.journal(ctx, records.header); err != nil {
		return fmt.Errorf("the journal: %w", err)
	}
	if e.receipt.Tree {
		if err := e.tree(records); err != nil {
			return err
		}
	}
	return e.finish()
}

// get asks the server. The answer breaks off when nothing arrives for a while.
func (e *exporter) get(ctx context.Context, path string, from int64) (*http.Response, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	silence := time.AfterFunc(e.silence, cancel)
	stop := func() { silence.Stop(); cancel() }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, e.source.base+path, nil)
	if err != nil {
		stop()
		return nil, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+e.source.token)
	if from > 0 {
		request.Header.Set("Range", "bytes="+strconv.FormatInt(from, 10)+"-")
	}
	response, err := e.source.client.Do(request)
	if err != nil {
		stop()
		return nil, nil, err
	}
	body := response.Body
	response.Body = struct {
		io.Reader
		io.Closer
	}{heard{body, silence, e.silence}, body}
	return response, func() { stop(); body.Close() }, nil
}

type heard struct {
	io.Reader
	silence *time.Timer
	limit   time.Duration
}

func (h heard) Read(p []byte) (int, error) {
	n, err := h.Reader.Read(p)
	if n > 0 {
		h.silence.Reset(h.limit)
	}
	return n, err
}

// refusal is an answer other than the one that was asked for.
type refusal struct {
	status int
	code   string
}

func (r refusal) Error() string { return fmt.Sprintf("the server answered %d %s", r.status, r.code) }

func refused(response *http.Response) refusal {
	var answer struct{ Error struct{ Code string } }
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	_ = json.Unmarshal(raw, &answer)
	return refusal{response.StatusCode, answer.Error.Code}
}

// passing reports whether a request that failed like this can succeed later.
func passing(err error) bool {
	var answer refusal
	if errors.As(err, &answer) {
		return answer.status == http.StatusTooManyRequests || answer.status >= 500 && answer.code != "integrity_failure"
	}
	var local *fs.PathError
	return !errors.As(err, &local)
}

// pause waits before the attempt after a number of failures in a row.
func pause(ctx context.Context, failures int) {
	select {
	case <-time.After(time.Second << failures):
	case <-ctx.Done():
	}
}

func (e *exporter) records(ctx context.Context) (exportRecords, error) {
	for failures := 1; ; failures++ {
		records, err := e.readRecords(ctx)
		if err == nil || !passing(err) || failures == exportAttempts || ctx.Err() != nil {
			return records, err
		}
		pause(ctx, failures)
	}
}

func (e *exporter) readRecords(ctx context.Context) (exportRecords, error) {
	var records exportRecords
	response, stop, err := e.get(ctx, "/api/v1/export/records", 0)
	if err != nil {
		return records, err
	}
	defer stop()
	if response.StatusCode != http.StatusOK {
		return records, refused(response)
	}
	target, err := os.OpenFile(e.path(exportRecordsFile+exportNew), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return records, err
	}
	defer target.Close()
	digest := crypt.SHA256()
	if records, err = readExportRecords(io.TeeReader(response.Body, io.MultiWriter(target, digest))); err != nil {
		return records, err
	}
	header := records.header
	e.receipt.Tenant, e.receipt.TakenAt, e.receipt.Journal, e.receipt.Counts = header.Tenant, header.TakenAt, header.Journal, records.counts
	e.receipt.RecordsSHA256 = hex.EncodeToString(digest.Sum(nil))
	return records, target.Sync()
}

// readExportRecords reads all records, checks that none is missing and returns
// what they say about files.
func readExportRecords(input io.Reader) (exportRecords, error) {
	r := exportRecords{formats: map[string]string{}, counts: map[string]int64{}}
	modes, lines := map[string]string{}, bufio.NewReaderSize(input, 1<<20)
	fail := func(text string) (exportRecords, error) { return r, errors.New(text) }
	for number := 0; ; number++ {
		line, err := readExportLine(lines)
		if err != nil {
			return r, err
		}
		var entry struct {
			Kind      string
			Available bool
			Record    json.RawMessage
			Counts    map[string]int64
		}
		if json.Unmarshal(line, &entry) != nil {
			return fail("a line of the records is not JSON")
		}
		if number == 0 {
			if json.Unmarshal(line, &r.header) != nil || r.header.Kind != "export" || r.header.Version != store.TenantExportVersion || !r.header.Journal.Valid() || r.header.Journal.Tenant != r.header.Tenant {
				return fail("these are not the records of an export that this version reads")
			}
			for _, kind := range r.header.Kinds {
				r.counts[kind] = 0
			}
			continue
		}
		if entry.Kind == "end" {
			if rest, err := io.Copy(io.Discard, lines); err != nil {
				return r, err
			} else if rest != 0 || !maps.Equal(entry.Counts, r.counts) {
				return fail("records are missing, or there are too many")
			}
			break
		}
		if _, known := r.counts[entry.Kind]; !known {
			return fail("a record of a kind that the first line does not name")
		}
		r.counts[entry.Kind]++
		var record struct {
			Name, Mode, Format, Repository, Path, Digest, Image, Tag string
			Media                                                    string `json:"media_type"`
			Size                                                     int64
			Deleted                                                  bool
		}
		switch entry.Kind {
		case "repositories", "artifacts", "release_closure_objects", "tags":
			if json.Unmarshal(entry.Record, &record) != nil {
				return fail("a record of the kind " + entry.Kind + " is not complete")
			}
		}
		switch entry.Kind {
		case "repositories":
			modes[record.Name], r.formats[record.Name] = record.Mode, record.Format
		case "artifacts", "release_closure_objects":
			if !validExportDigest(record.Digest) || record.Size < 0 {
				return fail("a file without its SHA-256")
			}
			file := exportedFile{Repository: record.Repository, Path: record.Path, Digest: record.Digest, media: record.Media, Size: record.Size, available: entry.Available, cached: true}
			if entry.Kind != "artifacts" {
				// A release keeps these files, also when their own path is gone.
				file.Path, file.cached = "", false
			}
			r.files = append(r.files, file)
		case "tags":
			if !record.Deleted {
				r.tags = append(r.tags, exportedTag{record.Repository, record.Image, record.Tag, record.Digest})
			}
		}
	}
	// Repositories come after their files.
	for n := range r.files {
		r.files[n].cached = r.files[n].cached && modes[r.files[n].Repository] == "proxy"
	}
	return r, nil
}

func validExportDigest(digest string) bool {
	raw, err := hex.DecodeString(digest)
	return err == nil && len(raw) == 32 && strings.ToLower(digest) == digest
}

func readExportLine(lines *bufio.Reader) ([]byte, error) {
	line := []byte{}
	for {
		part, err := lines.ReadSlice('\n')
		if line = append(line, part...); len(line) > maxExportLine {
			return nil, errors.New("a record is larger than 64 MiB")
		}
		switch err {
		case nil:
			return line, nil
		case bufio.ErrBufferFull:
		case io.EOF:
			return nil, errors.New("the records end before their last line")
		default:
			return nil, err
		}
	}
}

// wanted are the files to fetch, by SHA-256, with their sizes.
func (e *exporter) wanted(records exportRecords) map[string]int64 {
	wanted, withheld := map[string]int64{}, map[string]bool{}
	for _, file := range records.files {
		switch {
		case file.cached && !e.caches:
			e.receipt.LeftOut++
		case file.available || file.Path == "":
			wanted[file.Digest] = file.Size
		default:
			withheld[file.Digest] = true
		}
	}
	for digest := range withheld {
		if _, ok := wanted[digest]; !ok {
			e.receipt.Withheld = append(e.receipt.Withheld, digest)
		}
	}
	return wanted
}

func exportObjectPath(folder, digest string) string {
	return filepath.Join(folder, filepath.FromSlash(exportObjects), digest[:2], digest)
}

// objects fetches the files that the folder does not have yet. A file that the
// server cannot give does not keep the others from being fetched.
func (e *exporter) objects(ctx context.Context, wanted map[string]int64) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	e.have = map[string]bool{}
	digests, failed := make(chan string), []string{}
	var mu sync.Mutex
	var all sync.WaitGroup
	inARow, reported := 0, time.Now()
	settle := func(digest string, withheld bool, err error) {
		mu.Lock()
		defer mu.Unlock()
		var answer refusal
		switch {
		case err == nil && withheld:
			e.receipt.Withheld = append(e.receipt.Withheld, digest)
		case err == nil:
			e.have[digest] = true
			e.receipt.Objects++
			e.receipt.Bytes += wanted[digest]
		default:
			failed = append(failed, digest+": "+err.Error())
			if inARow++; inARow >= exportFailures || !errors.As(err, &answer) || answer.code == "export_expired" {
				cancel(fmt.Errorf("the file %s: %w", digest, err))
			}
			return
		}
		inARow = 0
		if time.Since(reported) > 30*time.Second {
			reported = time.Now()
			fmt.Fprintf(e.progress, "%d of %d files, %d MiB\n", e.receipt.Objects, len(wanted), e.receipt.Bytes>>20)
		}
	}
	for range e.transfers {
		all.Go(func() {
			for digest := range digests {
				withheld, err := e.object(ctx, digest, wanted[digest])
				settle(digest, withheld, err)
			}
		})
	}
feed:
	for _, digest := range slices.Sorted(maps.Keys(wanted)) {
		select {
		case digests <- digest:
		case <-ctx.Done():
			break feed
		}
	}
	close(digests)
	all.Wait()
	slices.Sort(e.receipt.Withheld)
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d files cannot be read, and everything else is here. Repair or delete them first: %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

func (e *exporter) object(ctx context.Context, digest string, size int64) (withheld bool, err error) {
	path := exportObjectPath(e.folder, digest)
	// A file has this name only since its bytes were checked and durable.
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() == size {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	target, err := os.OpenFile(path+exportPartial, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return false, err
	}
	defer target.Close()
	// Go on after what an earlier run has received. The last byte always comes
	// from the server, which says whether the file may still leave.
	digester := crypt.SHA256()
	have, err := io.Copy(digester, io.LimitReader(target, max(size-1, 0)))
	if err != nil {
		return false, err
	}
	right := func() bool { return hex.EncodeToString(digester.Sum(nil)) == digest }
	withheld, err = e.receive(ctx, target, digester, digest, have, size)
	if err == nil && !withheld && !right() && have > 0 {
		// What was there may have been damaged with the machine. Begin once more.
		digester.Reset()
		withheld, err = e.receive(ctx, target, digester, digest, 0, size)
	}
	if err != nil {
		return false, err
	}
	if withheld {
		return true, os.Remove(target.Name())
	}
	if !right() {
		return false, errors.Join(os.Remove(target.Name()), refusal{http.StatusOK, "other bytes than those of the record"})
	}
	if err := target.Sync(); err != nil {
		return false, err
	}
	return false, os.Rename(target.Name(), path)
}

// receive asks for the rest of a file until all of it is there.
func (e *exporter) receive(ctx context.Context, target *os.File, digester hash.Hash, digest string, have, size int64) (withheld bool, err error) {
	for failures := 0; ; {
		before := have
		if have, err = e.part(ctx, target, digester, digest, have, size); err == nil {
			return false, nil
		}
		var answer refusal
		if errors.As(err, &answer) && answer.status == http.StatusForbidden {
			return true, nil
		}
		if have > before {
			failures = 0
		}
		if failures++; !passing(err) || failures == exportAttempts || ctx.Err() != nil {
			return false, err
		}
		pause(ctx, failures)
	}
}

// part receives the rest of a file, or as much of it as arrives, and returns how
// much of the file is there now.
func (e *exporter) part(ctx context.Context, target *os.File, digester hash.Hash, digest string, have, size int64) (int64, error) {
	response, stop, err := e.get(ctx, "/api/v1/export/objects/"+digest+"?export="+strconv.FormatInt(e.export, 10), have)
	if err != nil {
		return have, err
	}
	defer stop()
	switch {
	case response.StatusCode == http.StatusPartialContent && strings.HasPrefix(response.Header.Get("Content-Range"), "bytes "+strconv.FormatInt(have, 10)+"-"):
	case response.StatusCode == http.StatusOK:
		have = 0
		digester.Reset()
	default:
		return have, refused(response)
	}
	if _, err := target.Seek(have, io.SeekStart); err != nil {
		return have, err
	}
	if err := target.Truncate(have); err != nil {
		return have, err
	}
	n, err := io.Copy(io.MultiWriter(target, digester), io.LimitReader(response.Body, size-have+1))
	if have += n; err == nil && have != size {
		err = refusal{response.StatusCode, "a file of another size"}
	}
	return have, err
}

func (e *exporter) journal(ctx context.Context, header store.TenantExportHeader) error {
	path := e.path(exportJournalFile + exportNew)
	target, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer target.Close()
	client := *e.source.client
	client.Timeout = 2 * time.Minute
	if _, err := collectJournal(ctx, &client, e.source.base, e.source.token, target, crypt.JournalAnchor{Tenant: header.Tenant}, header.Journal, crypt.MaxJournalPageEvents, crypt.MaxJournalInputBytes); err != nil {
		return err
	}
	e.receipt.JournalSHA256, _, err = fileDigest(path)
	return err
}

func fileDigest(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	digest := crypt.SHA256()
	size, err := io.Copy(digest, file)
	return hex.EncodeToString(digest.Sum(nil)), size, err
}

// finish makes what this run has received the export of the folder.
func (e *exporter) finish() error {
	partial, _ := filepath.Glob(e.path(exportObjects + "/*/*" + exportPartial))
	for _, path := range partial {
		_ = os.Remove(path)
	}
	raw, err := json.MarshalIndent(e.receipt, "", " ")
	if err != nil {
		return err
	}
	receipt := e.path(exportReceiptFile)
	if err := writeDurably(receipt+exportNew, append(raw, '\n')); err != nil {
		return err
	}
	folders, _ := filepath.Glob(e.path(exportObjects + "/*"))
	for _, folder := range append(folders, e.path(exportObjects), e.path("objects")) {
		if err := syncFolder(folder); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(receipt); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(e.path(exportTree)); err != nil {
		return err
	}
	names := []string{exportRecordsFile, exportJournalFile, exportReceiptFile}
	if e.receipt.Tree {
		names = slices.Insert(names, 0, exportTree)
	}
	for _, name := range names {
		if name == exportReceiptFile {
			if err := syncFolder(e.folder); err != nil {
				return err
			}
		}
		if err := os.Rename(e.path(name+exportNew), e.path(name)); err != nil {
			return err
		}
	}
	if err := os.Remove(e.path(exportUnfinished)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncFolder(e.folder)
}

func writeDurably(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(content); err != nil {
		return err
	}
	return file.Sync()
}

func syncFolder(path string) error {
	folder, err := os.Open(path)
	if err != nil {
		return err
	}
	defer folder.Close()
	return folder.Sync()
}

// treeFile is a file of the tree: one of the objects, or a document of its own.
type treeFile struct {
	digest string
	size   int64
	text   []byte
}

// exportTreeFiles are the files of the tree by their path. Files keep the path that
// clients know. An image has the layout that the OCI describes for a folder, which
// container tools read. Without caches, files that proxies have cached are not there.
func exportTreeFiles(records exportRecords, have map[string]bool, caches bool) map[string]treeFile {
	type descriptor struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Size        int64             `json:"size"`
		Annotations map[string]string `json:"annotations,omitempty"`
	}
	tree, images, tags := map[string]treeFile{}, map[string][]descriptor{}, map[string][]string{}
	for _, tag := range records.tags {
		key := tag.Repository + "/" + tag.Image + "@" + tag.Digest
		tags[key] = append(tags[key], tag.Tag)
	}
	for _, file := range records.files {
		if !file.available || file.Path == "" || file.cached && !caches || !have[file.Digest] {
			continue
		}
		entry := treeFile{digest: file.Digest, size: file.Size}
		parts := strings.Split(file.Path, "/")
		algorithm, value, content := strings.Cut(parts[len(parts)-1], ":")
		if records.formats[file.Repository] != "oci" || len(parts) < 3 || !content || !slices.Contains([]string{"manifests", "blobs"}, parts[len(parts)-2]) {
			tree[file.Repository+"/"+file.Path] = entry
			continue
		}
		image := file.Repository + "/" + strings.Join(parts[:len(parts)-2], "/")
		tree[image+"/blobs/"+algorithm+"/"+value] = entry
		if parts[len(parts)-2] == "blobs" {
			continue
		}
		manifest := descriptor{MediaType: file.media, Digest: algorithm + ":" + value, Size: file.Size}
		named := tags[image+"@"+manifest.Digest]
		if len(named) == 0 {
			images[image] = append(images[image], manifest)
		}
		slices.Sort(named)
		for _, tag := range named {
			manifest.Annotations = map[string]string{"org.opencontainers.image.ref.name": tag}
			images[image] = append(images[image], manifest)
		}
	}
	for image, manifests := range images {
		slices.SortStableFunc(manifests, func(a, b descriptor) int { return cmp.Compare(a.Digest, b.Digest) })
		index, _ := json.Marshal(struct {
			SchemaVersion int          `json:"schemaVersion"`
			MediaType     string       `json:"mediaType"`
			Manifests     []descriptor `json:"manifests"`
		}{2, "application/vnd.oci.image.index.v1+json", manifests})
		tree[image+"/index.json"] = treeFile{text: index, size: int64(len(index))}
		layout := []byte(`{"imageLayoutVersion":"1.0.0"}`)
		tree[image+"/oci-layout"] = treeFile{text: layout, size: int64(len(layout))}
	}
	return tree
}

// tree gives the exported files their own paths again.
func (e *exporter) tree(records exportRecords) error {
	fresh := e.path(exportTree + exportNew)
	if err := os.Mkdir(fresh, 0o700); err != nil {
		return err
	}
	files := exportTreeFiles(records, e.have, e.caches)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		file, local := files[name], filepath.FromSlash(name)
		path := filepath.Join(fresh, local)
		if !filepath.IsLocal(local) || filepath.ToSlash(filepath.Clean(local)) != name || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
			e.receipt.TreeSkipped = append(e.receipt.TreeSkipped, name)
			continue
		}
		var err error
		if file.text != nil {
			err = writeDurably(path, file.text)
		} else {
			err = os.Link(exportObjectPath(e.folder, file.digest), path)
		}
		if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("this file system cannot give a file a second name; export without --tree: %w", err)
		}
		if err != nil {
			e.receipt.TreeSkipped = append(e.receipt.TreeSkipped, name)
		}
	}
	return nil
}

func runTenantExportVerify(args []string, out io.Writer) error {
	f := flag.NewFlagSet("export-verify", flag.ContinueOnError)
	input := f.String("input", "", "folder that cratectl export completed")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *input == "" {
		return errors.New("supply input, the folder of an export")
	}
	receipt, err := verifyTenantExport(context.Background(), *input)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"verified": true, "tenant": receipt.Tenant, "taken_at": receipt.TakenAt, "journal": receipt.Journal,
		"records": receipt.Counts, "objects": receipt.Objects, "bytes": receipt.Bytes, "withheld": len(receipt.Withheld), "tree": receipt.Tree})
}

func readExportReceipt(folder string) (exportReceipt, error) {
	var receipt exportReceipt
	raw, err := os.ReadFile(filepath.Join(folder, exportReceiptFile))
	if err != nil {
		return receipt, errors.New("the folder has no export.json: the export was not completed")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || receipt.Version != store.TenantExportVersion || !validExportDigest(receipt.RecordsSHA256) || !validExportDigest(receipt.JournalSHA256) {
		return receipt, errors.New("this version does not read export.json")
	}
	return receipt, nil
}

// verifyTenantExport reads every byte of an export again, without a server.
func verifyTenantExport(ctx context.Context, folder string) (exportReceipt, error) {
	receipt, err := readExportReceipt(folder)
	if err != nil {
		return receipt, err
	}
	source, err := os.Open(filepath.Join(folder, exportRecordsFile))
	if err != nil {
		return receipt, err
	}
	defer source.Close()
	digester := crypt.SHA256()
	records, err := readExportRecords(io.TeeReader(source, digester))
	if err != nil {
		return receipt, err
	}
	if hex.EncodeToString(digester.Sum(nil)) != receipt.RecordsSHA256 || records.header.Tenant != receipt.Tenant || records.header.Journal != receipt.Journal || !records.header.TakenAt.Equal(receipt.TakenAt) || !maps.Equal(records.counts, receipt.Counts) {
		return receipt, errors.New("records.jsonl is not the file that export.json names")
	}
	withheld, checked, total, leftOut := map[string]bool{}, map[string]bool{}, int64(0), 0
	for _, digest := range receipt.Withheld {
		withheld[digest] = true
	}
	for _, file := range records.files {
		if file.cached && receipt.LeftOut > 0 {
			leftOut++
			continue
		}
		if checked[file.Digest] || withheld[file.Digest] {
			continue
		}
		digest, size, err := fileDigest(exportObjectPath(folder, file.Digest))
		if err != nil || digest != file.Digest || size != file.Size {
			return receipt, fmt.Errorf("%s/%s: its bytes %s are missing or changed", file.Repository, file.Path, file.Digest)
		}
		checked[file.Digest] = true
		total += size
	}
	if len(checked) != receipt.Objects || total != receipt.Bytes || leftOut != receipt.LeftOut {
		return receipt, errors.New("the files are not those that export.json counts")
	}
	if receipt.Tree {
		if err := verifyExportTree(folder, exportTreeFiles(records, checked, receipt.LeftOut == 0), receipt.TreeSkipped); err != nil {
			return receipt, err
		}
	}
	path := filepath.Join(folder, exportJournalFile)
	if digest, _, err := fileDigest(path); err != nil || digest != receipt.JournalSHA256 {
		return receipt, errors.New("journal.jsonl is not the file that export.json names")
	}
	journal, err := os.Open(path)
	if err != nil {
		return receipt, err
	}
	defer journal.Close()
	if _, err := crypt.VerifyJournalExport(ctx, journal, crypt.JournalAnchor{Tenant: receipt.Tenant}, receipt.Journal, crypt.MaxJournalInputBytes); err != nil {
		return receipt, fmt.Errorf("the journal: %w", err)
	}
	return receipt, nil
}

// verifyExportTree checks that the tree has the exported files, and nothing else.
// They are links to the objects, unless somebody copied the folder.
func verifyExportTree(folder string, files map[string]treeFile, skipped []string) error {
	for _, name := range skipped {
		if _, ok := files[name]; !ok {
			return errors.New("export.json names a skipped path that no record has: " + name)
		}
		delete(files, name)
	}
	root := filepath.Join(folder, exportTree)
	for name, file := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != file.size {
			return errors.New("files/" + name + " is missing or changed")
		}
		if file.text != nil {
			if text, err := os.ReadFile(path); err != nil || !bytes.Equal(text, file.text) {
				return errors.New("files/" + name + " is changed")
			}
		} else if object, err := os.Lstat(exportObjectPath(folder, file.digest)); err != nil || !os.SameFile(object, info) {
			if digest, _, err := fileDigest(path); err != nil || digest != file.digest {
				return errors.New("files/" + name + " is changed")
			}
		}
	}
	found := 0
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			found++
		}
		return err
	}); err != nil {
		return err
	}
	if found != len(files) {
		return fmt.Errorf("the folder files holds %d files that no record names", found-len(files))
	}
	return nil
}
