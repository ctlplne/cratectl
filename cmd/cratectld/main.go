// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/observability"
	"ctlplne.dev/cratectl/internal/server"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: cratectld init|migrate|provision|revoke|serve|worker")
	}
	ctx := context.Background()
	switch os.Args[1] {
	case "init":
		return runInit()
	case "worker":
		return runWorker()
	case "migrate":
		f := flag.NewFlagSet("migrate", flag.ContinueOnError)
		planOnly := f.Bool("plan", false, "inspect versions and safety without schema changes")
		adopt := f.Bool("adopt-legacy", false, "adopt an unversioned database after stopping registry and workers")
		if e := f.Parse(os.Args[2:]); e != nil {
			return e
		}
		if f.NArg() != 0 || (*planOnly && *adopt) {
			return errors.New("use migrate [--plan | --adopt-legacy]")
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		dsn := os.Getenv("CRATECTL_OWNER_DSN")
		if *planOnly {
			plan, e := store.MigrationPlan(ctx, dsn)
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(plan)
		}
		if e := store.MigrateWithOptions(ctx, dsn, store.MigrationOptions{AdoptLegacy: *adopt}); e != nil {
			return e
		}
		fmt.Println("Schema is current. Applied changes and receipts committed together.")
		return nil
	case "provision":
		f := flag.NewFlagSet("provision", flag.ContinueOnError)
		tenant := f.String("tenant", "", "tenant")
		actor := f.String("actor", "", "actor")
		role := f.String("role", "reader", "admin, writer, reader, worker (worker credentials cannot use the public API)")
		out := f.String("token-file", "", "new private credential file")
		expiresIn := f.Duration("expires-in", 24*time.Hour, "credential lifetime")
		if e := f.Parse(os.Args[2:]); e != nil {
			return e
		}
		if *expiresIn <= 0 {
			return errors.New("expires-in must be positive")
		}
		if *out == "" {
			return errors.New("token-file required")
		}
		token, e := crypt.Token()
		if e != nil {
			return e
		}
		credential := make([]byte, 0, len(token)+1)
		credential = append(credential, token...)
		credential = append(credential, '\n')
		defer clear(credential)
		if e = configfile.WriteNewPrivateThen(*out, credential, func() error {
			return store.Provision(ctx, os.Getenv("CRATECTL_OWNER_DSN"), *tenant, *actor, *role, token, time.Now().Add(*expiresIn))
		}); e != nil {
			return e
		}
		fmt.Println("Created expiring tenant-scoped credential. Credential is in the private file.")
		return nil
	case "emergency-access":
		// Exceptional access with explicit authority (the database owner),
		// a deadline and its own audit record.
		f := flag.NewFlagSet("emergency-access", flag.ContinueOnError)
		tenant := f.String("tenant", "", "existing tenant")
		operator := f.String("operator", "", "the operator taking emergency access")
		reason := f.String("reason", "", "why normal sign-in cannot be used (10–1024 characters)")
		out := f.String("token-file", "", "new private credential file")
		expiresIn := f.Duration("expires-in", 30*time.Minute, "credential lifetime, at most 4h")
		if e := f.Parse(os.Args[2:]); e != nil {
			return e
		}
		if *out == "" || *expiresIn <= 0 || *expiresIn > store.MaxEmergencyAccess {
			return errors.New("token-file and an expires-in of at most 4h are required")
		}
		token, e := crypt.Token()
		if e != nil {
			return e
		}
		credential := append([]byte(token), '\n')
		defer clear(credential)
		var grant store.EmergencyGrant
		if e = configfile.WriteNewPrivateThen(*out, credential, func() error {
			var err error
			grant, err = store.ProvisionEmergency(ctx, os.Getenv("CRATECTL_OWNER_DSN"), *tenant, *operator, *reason, token, time.Now().Add(*expiresIn))
			return err
		}); e != nil {
			return e
		}
		fmt.Printf("Created emergency administrator credential %s for %s until %s; the tenant's administrators can review it.\n", grant.CredentialID, grant.Actor, grant.ExpiresAt.Format(time.RFC3339))
		return nil
	case "revoke":
		f := flag.NewFlagSet("revoke", flag.ContinueOnError)
		file := f.String("token-file", "", "credential to revoke")
		if e := f.Parse(os.Args[2:]); e != nil {
			return e
		}
		b, e := configfile.ReadBytes(*file, 257, true)
		if e != nil {
			return errors.New("revocation requires a private regular token file within 257 bytes")
		}
		defer clear(b)
		if e = store.Revoke(ctx, os.Getenv("CRATECTL_OWNER_DSN"), strings.TrimSpace(string(b))); e != nil {
			return e
		}
		fmt.Println("Credential revoked; subsequent authentication fails.")
		return nil
	case "serve":
		f := flag.NewFlagSet("serve", flag.ContinueOnError)
		config := f.String("config", "", "private runtime JSON from cratectld init")
		listen := f.String("listen", "127.0.0.1:38443", "listener")
		public := f.String("public-url", "https://localhost:38443", "client-visible authority")
		root := f.String("objects", ".private/objects", "durable object directory")
		cert := f.String("tls-cert", "", "TLS certificate")
		key := f.String("tls-key", "", "TLS key file")
		paginationKey := f.String("pagination-key-file", "", "private shared cursor key; created atomically if missing")
		metricsToken := f.String("metrics-token-file", "", "private credential for opt-in TLS process metrics")
		samlKey := f.String("saml-encryption-key", "", "private PEM RSA key that decrypts encrypted SAML assertions")
		samlCertificate := f.String("saml-encryption-certificate", "", "PEM certificate of the SAML encryption key, published in SP metadata")
		otlpEndpoint := f.String("otlp-metrics-endpoint", "", "OTLP/HTTP metrics URL (for example https://collector.example/v1/metrics) to export process metrics to")
		otlpFile := f.String("otlp-metrics-file", "", "absolute path of a private file that receives one OTLP JSON metrics request per line")
		otlpInterval := f.Duration("otlp-interval", time.Minute, "OTLP metrics export interval, 1s to 1h")
		otlpTraces := f.String("otlp-traces-endpoint", "", "OTLP/HTTP traces URL (for example https://collector.example/v1/traces) to export sampled request spans to")
		otlpTracesFile := f.String("otlp-traces-file", "", "absolute path of a private file that receives one OTLP JSON traces request per line")
		traceRatio := f.Float64("otlp-trace-ratio", 0.01, "share of requests without a sampled W3C traceparent to trace, 0 to 1")
		otlpLogs := f.String("otlp-logs-endpoint", "", "OTLP/HTTP logs URL (for example https://collector.example/v1/logs) to export request refusal and failure events to")
		otlpLogsFile := f.String("otlp-logs-file", "", "absolute path of a private file that receives one OTLP JSON logs request per line")
		bundleRate := f.Int64("bundle-bytes-per-second", 0, "bandwidth limit for each release bundle download; 0 is unlimited")
		objectStore := f.String("object-store-config", "", "private JSON file naming an S3-compatible bucket (endpoint, bucket, region, prefix, access_key_id, secret_access_key) that holds every object durably")
		dev := f.Bool("dev-loopback-http", false, "explicit development HTTP exception")
		max := f.Int64("max-object-bytes", 1<<30, "per-object byte limit")
		privateNetworks := f.String("allow-private-upstreams", "", "operator-authorized private upstream CIDRs, comma separated")
		transfers := f.Int("transfer-concurrency", 16, "maximum admitted requests")
		transferTimeout := f.Duration("transfer-timeout", 5*time.Minute, "request read/write deadline, 1 second–24 hours")
		fills := f.Int("proxy-concurrency", 4, "maximum local proxy retrievals; reserve capacity for cached reads")
		tenantFills := f.Int("tenant-proxy-concurrency", 32, "maximum durable active retrievals per tenant across nodes")
		proxyLease := f.Duration("proxy-lease", 150*time.Second, "renewed proxy retrieval lease; 1 second–5 minutes")
		uploads := f.Int("tenant-upload-concurrency", 32, "maximum active OCI upload sessions per tenant")
		uploadParts := f.Int("upload-part-budget", 4096, "maximum immutable parts per OCI upload")
		uploadMetadata := f.Int64("upload-metadata-bytes", 1<<20, "maximum upload part metadata bytes")
		uploadLease := f.Duration("upload-lease", 30*time.Second, "renewed OCI operation lease; 1 second–5 minutes")
		uploadTTL := f.Duration("upload-ttl", 30*time.Minute, "rolling OCI session lifetime; at least the lease and at most 24 hours")
		sweepTargets := f.Int("integrity-sweep-target-budget", 100000, "maximum immutable targets admitted in one referenced-storage snapshot")
		inventoryEntries := f.Int("inventory-entry-budget", 1000000, "maximum directory entries retained in one tenant storage inventory")
		inventoryDirectory := f.Int("inventory-directory-entry-budget", 1000000, "maximum entries scanned to compute one ordered directory page")

		nativeTags := f.Int("native-tag-budget", 128, "maximum tags in a complete native package index")
		nativeVersions := f.Int("native-version-budget", 10000, "maximum versions in a complete native index")
		managementBytes := f.Int("management-metadata-bytes", 8<<20, "maximum metadata bytes per management page or reference, 1024–67108864")
		nativeBytes := f.Int64("native-metadata-bytes", 8<<20, "maximum metadata bytes in a complete native index")
		npmPublish := f.Int64("npm-publish-bytes", 24<<20, "maximum encoded npm publication document bytes")
		npmExpanded := f.Int64("npm-expanded-bytes", 64<<20, "maximum expanded npm tarball bytes, including headers and padding")
		npmFiles := f.Int("npm-file-budget", 10000, "maximum npm archive entries")
		npmJSON := f.Int64("npm-package-json-bytes", 1<<20, "maximum package.json bytes in an npm archive")
		pythonUpload := f.Int64("python-upload-bytes", 64<<20, "maximum encoded Python publication or cached distribution bytes")
		pythonExpanded := f.Int64("python-expanded-bytes", 256<<20, "maximum expanded Python archive bytes")
		pythonFiles := f.Int("python-file-budget", 10000, "maximum Python archive entries")
		pythonMetadata := f.Int64("python-metadata-bytes", 1<<20, "maximum embedded Python core metadata bytes")
		goUpload := f.Int64("go-module-upload-bytes", 64<<20, "maximum Go module ZIP32 bytes, up to 1 GiB")
		goExpanded := f.Int64("go-module-expanded-bytes", 256<<20, "maximum expanded Go module ZIP32 bytes, up to 1 TiB")
		goDirectory := f.Int64("go-module-directory-bytes", 4<<20, "maximum Go module ZIP central-directory bytes, up to 16 MiB")
		goFiles := f.Int("go-module-file-budget", 10000, "maximum Go module ZIP entries, up to 16384")
		nugetUpload := f.Int64("nuget-upload-bytes", 64<<20, "maximum NuGet package bytes, up to 1 GiB; multipart overhead has a separate 1 MiB allowance")
		nugetExpanded := f.Int64("nuget-expanded-bytes", 256<<20, "maximum expanded NuGet ZIP32 bytes, up to 1 TiB")
		nugetFiles := f.Int("nuget-file-budget", 10000, "maximum NuGet ZIP32 entries, up to 16384")
		ociGraphBytes := f.Int64("oci-graph-bytes", 4<<30, "maximum aggregate bytes staged by one OCI graph/catalog retrieval")
		ociPages := f.Int("oci-catalog-pages", 32, "maximum pages in one complete OCI upstream discovery walk")
		ociPageSize := f.Int("oci-page-size", 1000, "default and maximum entries in an OCI discovery response page")
		ociDescriptorURLs := f.Int("oci-descriptor-urls", 32, "maximum alternate descriptor URI candidates per OCI retrieval; zero disables fallback")
		ociDescriptorParents := f.Int("oci-descriptor-parents", 64, "maximum retained parent manifests inspected for a direct OCI member refresh")
		ociRedirects := f.Int("oci-delivery-redirects", 5, "maximum approved delivery redirect hops per OCI request; zero disables redirects")
		ociURLBytes := f.Int("oci-delivery-url-bytes", 16384, "maximum ephemeral OCI delivery URL bytes, within the response-header ceiling")
		ociQueryBytes := f.Int("oci-delivery-query-bytes", 8192, "maximum opaque query bytes on explicitly approved OCI sources")
		ociQueryPairs := f.Int("oci-delivery-query-pairs", 64, "maximum opaque OCI delivery query parameter pairs")
		exportSessions := f.Int("export-session-limit", 1024, "maximum retained open or acknowledged export sessions per tenant, including unreconciled expiry")

		credentials := f.String("upstream-credentials", "", "private JSON map of named upstream tokens; values never enter repository configuration")
		upstreamCA := f.String("upstream-ca-file", "", "PEM bundle of private CAs that upstream TLS connections trust besides the system roots")
		if e := f.Parse(os.Args[2:]); e != nil {
			return e
		}
		dsn := os.Getenv("CRATECTL_DSN")
		if *config != "" {
			c, e := runtimeConfiguration(*config)
			if e != nil {
				return e
			}
			set := flagSet(f)
			dsn = c.DSN
			if !set["transfer-timeout"] && c.TransferTimeoutSeconds > 0 {
				*transferTimeout = time.Duration(c.TransferTimeoutSeconds) * time.Second
			}
			if !set["pagination-key-file"] {
				*paginationKey = c.PaginationKeyFile
				if *paginationKey == "" {
					*paginationKey = filepath.Join(filepath.Dir(*config), "pagination.key")
				}
			}
			if !set["listen"] {
				*listen = c.Listen
			}
			if !set["public-url"] {
				*public = c.PublicURL
			}
			if !set["objects"] {
				*root = c.Objects
			}
			if !set["tls-cert"] {
				*cert = c.TLSCert
			}
			if !set["tls-key"] {
				*key = c.TLSKey
			}
			if !set["metrics-token-file"] {
				*metricsToken = c.MetricsTokenFile
			}
		}
		if *transferTimeout < time.Second || *transferTimeout > 24*time.Hour {
			return errors.New("transfer-timeout must be 1 second–24 hours")
		}
		host, _, e := net.SplitHostPort(*listen)
		if e != nil {
			return e
		}
		u, e := url.Parse(*public)
		if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			return errors.New("public-url must contain only scheme and authority")
		}
		if *dev {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() || u.Scheme != "http" {
				return errors.New("HTTP development mode requires a literal loopback listener and HTTP public URL")
			}
		} else if *cert == "" || *key == "" || u.Scheme != "https" {
			return errors.New("TLS certificate/key and HTTPS public URL required")
		}
		var metricsCredential []byte
		if *metricsToken != "" {
			if *dev {
				return errors.New("process metrics require the TLS registry listener")
			}
			metricsCredential, e = configfile.ReadBytes(*metricsToken, 257, true)
			if e != nil {
				return errors.New("process metrics require a private regular token file within 257 bytes")
			}
			defer clear(metricsCredential)
		}
		if err := trustUpstreamCA(*upstreamCA); err != nil {
			return err
		}
		var upstreamCredentials map[string]server.UpstreamCredential
		if *credentials != "" {
			data, err := configfile.ReadBytes(*credentials, 64<<10, true)
			if err != nil {
				return errors.New("private regular upstream credential file within 64 KiB required")
			}
			err = json.Unmarshal(data, &upstreamCredentials)
			clear(data)
			if err != nil {
				return errors.New("invalid private upstream credentials JSON")
			}
		}
		db, e := store.Open(ctx, dsn)
		if e != nil {
			return e
		}
		defer db.Pool.Close()
		b, e := blob.New(*root, *max)
		if e != nil {
			return e
		}
		if *objectStore != "" {
			data, err := configfile.ReadBytes(*objectStore, 16<<10, true)
			if err != nil {
				return errors.New("private regular object store configuration file within 16 KiB required")
			}
			var config struct {
				blob.S3Config
				Encryption *struct {
					Current  string            `json:"current_key_id"`
					KeyFiles map[string]string `json:"key_files"`
					// Keys a customer's AWS KMS-compatible service wrapped,
					// unwrapped through it at startup (ADR 0185).
					KMS             *blob.KMSConfig   `json:"kms"`
					WrappedKeyFiles map[string]string `json:"wrapped_key_files"`
				} `json:"encryption"`
			}
			err = json.Unmarshal(data, &config)
			clear(data)
			if err != nil {
				return errors.New("invalid object store configuration JSON")
			}
			var sealing *crypt.Keyring
			if config.Encryption != nil {
				sealing = &crypt.Keyring{Current: config.Encryption.Current, Keys: map[string][]byte{}}
				for id, file := range config.Encryption.KeyFiles {
					raw, err := configfile.ReadBytes(file, 128, true)
					if err != nil {
						return errors.New("each encryption key must be a private regular file")
					}
					key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
					clear(raw)
					if err != nil || len(key) != 32 {
						return errors.New("each encryption key file must hold 64 hexadecimal characters (256 bits)")
					}
					sealing.Keys[id] = key
				}
				if (config.Encryption.KMS == nil) != (len(config.Encryption.WrappedKeyFiles) == 0) {
					return errors.New("wrapped encryption keys need a key management service, and a key management service needs wrapped keys")
				}
				if config.Encryption.KMS != nil {
					wrapped := map[string][]byte{}
					for id, file := range config.Encryption.WrappedKeyFiles {
						raw, err := configfile.ReadBytes(file, 16<<10, true)
						if err != nil {
							return errors.New("each wrapped encryption key must be a private regular file")
						}
						ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
						if err != nil || sealing.Keys[id] != nil {
							return errors.New("each wrapped key file must hold its key management service's base64 ciphertext, under a key ID no key file uses")
						}
						wrapped[id] = ciphertext
					}
					unwrapped, err := blob.UnwrapKeys(ctx, *config.Encryption.KMS, wrapped, nil)
					if err != nil {
						return err
					}
					for id, key := range unwrapped {
						sealing.Keys[id] = key
					}
				}
				if !sealing.Valid() {
					return errors.New("encryption needs a current_key_id among key_files or wrapped_key_files, and key IDs of 1-64 letters, digits, '.', '_' or '-'")
				}
			}
			remote, err := blob.NewS3(config.S3Config, nil)
			if err != nil {
				return err
			}
			if _, err := remote.Head(ctx, config.Prefix+"cratectl-reachability-check"); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("object store unreachable: %w", err)
			}
			if err := remote.CheckBucket(ctx); err != nil {
				return err
			}
			b.SetRemote(remote, sealing)
		}
		h := server.New(db, b, *public)
		if (*samlKey == "") != (*samlCertificate == "") {
			return errors.New("saml-encryption-key and saml-encryption-certificate must be given together")
		}
		if *samlKey != "" {
			keyPEM, e := configfile.ReadBytes(*samlKey, 64<<10, true)
			if e != nil {
				return errors.New("cannot read the private SAML encryption key; check its path and permissions")
			}
			certificatePEM, e := configfile.ReadBytes(*samlCertificate, 64<<10, false)
			if e != nil {
				return errors.New("cannot read the SAML encryption certificate")
			}
			if h.SAMLEncryption, e = crypt.LoadSAMLEncryptionKey(keyPEM, certificatePEM, time.Now()); e != nil {
				return e
			}
		}
		if *bundleRate < 0 {
			return errors.New("bundle-bytes-per-second must not be negative")
		}
		h.BundleBytesPerSecond.Store(*bundleRate)
		if *managementBytes < 1024 || *managementBytes > 64<<20 {
			return errors.New("management-metadata-bytes must be 1024–67108864")
		}
		h.ManagementMetadataBytes = *managementBytes
		if *exportSessions < 1 || *exportSessions > 1000000 {
			return errors.New("export-session-limit must be 1–1000000")
		}
		h.ExportSessionLimit = *exportSessions
		if *paginationKey == "" {
			absolute, e := filepath.Abs(*root)
			if e != nil {
				return e
			}
			*paginationKey = filepath.Join(filepath.Dir(absolute), "."+filepath.Base(absolute)+"-pagination.key")
		}
		h.PaginationKey, e = configfile.PaginationKey(*paginationKey)
		if e != nil {
			return errors.New("cannot load or publish private pagination key; check pagination-key-file permissions and path")
		}
		if e := h.ConfigureInventory(*inventoryEntries, *inventoryDirectory); e != nil {
			return errors.New("inventory budgets must be 1–2147483646")
		}
		if e := h.ConfigureSweepBudget(*sweepTargets); e != nil {
			return errors.New("integrity sweep target budget must be 1–2147483646")
		}
		if *proxyLease < time.Second || *proxyLease > 5*time.Minute {
			return errors.New("proxy lease must be 1 second–5 minutes")
		}
		h.ProxyLease = *proxyLease
		if e := h.ConfigureUploads(*uploads, *uploadParts, *uploadMetadata, *uploadLease, *uploadTTL); e != nil {
			return errors.New("invalid upload session, part, byte or lease budgets")
		}
		if *nativeVersions <= 0 || *nativeBytes <= 0 || *nativeTags <= 0 {
			return errors.New("native metadata budgets must be positive")
		}
		h.NativeTagLimit = *nativeTags
		h.NativeVersionLimit = *nativeVersions
		h.NativeMetadataBytes = *nativeBytes
		if *npmPublish <= 0 || *npmExpanded <= 0 || *npmExpanded >= 1<<62 || *npmFiles <= 0 || *npmJSON <= 0 || *npmJSON > *npmExpanded {
			return errors.New("npm publication and archive budgets must be positive; package.json must fit the expanded-byte budget")
		}
		h.NPMPublishBytes, h.NPMExpandedBytes, h.NPMFileLimit, h.NPMPackageJSONBytes = *npmPublish, *npmExpanded, *npmFiles, *npmJSON
		if *pythonUpload <= 0 || *pythonExpanded <= 0 || *pythonExpanded >= 1<<62 || *pythonFiles <= 0 || *pythonMetadata <= 0 || *pythonMetadata > *pythonExpanded {
			return errors.New("Python upload/archive budgets must be positive and core metadata must fit expanded bytes")
		}
		h.PythonUploadBytes, h.PythonExpandedBytes, h.PythonFileLimit, h.PythonMetadataBytes = *pythonUpload, *pythonExpanded, *pythonFiles, *pythonMetadata
		if *nugetUpload <= 0 || *nugetUpload > 1<<30 || *nugetExpanded <= 0 || *nugetExpanded > 1<<40 || *nugetFiles <= 0 || *nugetFiles > 16384 {
			return errors.New("NuGet package/expanded/file budgets must be positive and within 1 GiB/1 TiB/16384")
		}
		if *goUpload <= 0 || *goUpload > 1<<30 || *goExpanded <= 0 || *goExpanded > 1<<40 || *goDirectory <= 0 || *goDirectory > 16<<20 || *goFiles <= 0 || *goFiles > 16384 {
			return errors.New("Go module ZIP budgets must be positive and within 1 GiB/1 TiB/16 MiB/16384")
		}
		h.GoModuleUploadBytes, h.GoModuleExpandedBytes, h.GoModuleDirectoryBytes, h.GoModuleFileLimit = *goUpload, *goExpanded, *goDirectory, *goFiles
		h.NuGetUploadBytes, h.NuGetExpandedBytes, h.NuGetFileLimit = *nugetUpload, *nugetExpanded, *nugetFiles
		if *ociGraphBytes <= 0 || *ociGraphBytes >= 1<<62 {
			return errors.New("OCI graph byte budget must be positive and below 2^62")
		}
		h.OCIGraphBytes = *ociGraphBytes
		if *ociPages <= 0 || *ociPages > 4096 || *ociPageSize <= 0 || *ociPageSize > 100000 {
			return errors.New("OCI catalog pages must be 1–4096 and response page size 1–100000")
		}
		h.OCICatalogPages, h.OCIPageSize = *ociPages, *ociPageSize
		if *ociDescriptorURLs < 0 || *ociDescriptorURLs > 4096 || *ociDescriptorParents < 1 || *ociDescriptorParents > 4096 {
			return errors.New("OCI descriptor URL budget must be 0–4096 and parent budget 1–4096")
		}
		h.OCIDescriptorURLs, h.OCIDescriptorParents = *ociDescriptorURLs, *ociDescriptorParents
		if e := h.ConfigureOCIDelivery(*ociRedirects, upstream.RegistryDeliveryLimits{URLBytes: *ociURLBytes, QueryBytes: *ociQueryBytes, QueryPairs: *ociQueryPairs}); e != nil {
			return e
		}
		if e := h.ConfigureConcurrency(*transfers, *fills, *tenantFills); e != nil {
			return e
		}
		if *privateNetworks != "" {
			for _, cidr := range strings.Split(*privateNetworks, ",") {
				if _, e := netip.ParsePrefix(cidr); e != nil {
					return errors.New("invalid private upstream network")
				}
				h.PrivateUpstreamNetworks = append(h.PrivateUpstreamNetworks, cidr)
			}
		}
		if *credentials != "" {
			h.UpstreamCredentials = upstreamCredentials
			if e := h.ValidateCredentials(); e != nil {
				return e
			}
		}
		var handler http.Handler = h
		var metrics *observability.Metrics
		if *metricsToken != "" {
			var err error
			metrics, err = observability.NewHTTP(h, metricsCredential, h.TransferAdmission)
			clear(metricsCredential)
			if err != nil {
				return err
			}
			handler = metrics
		}
		if *otlpEndpoint != "" || *otlpFile != "" || *otlpTraces != "" || *otlpTracesFile != "" || *otlpLogs != "" || *otlpLogsFile != "" {
			if metrics == nil {
				var err error
				if metrics, err = observability.NewCollector(h, h.TransferAdmission); err != nil {
					return err
				}
				handler = metrics
			}
			host, _ := os.Hostname()
			if *otlpTraces != "" || *otlpTracesFile != "" {
				if err := metrics.EnableTracing(*traceRatio); err != nil {
					return err
				}
			}
			if *otlpLogs != "" || *otlpLogsFile != "" {
				metrics.EnableLogs()
			}
			exporter := &observability.OTLPExporter{Metrics: metrics, Endpoint: *otlpEndpoint, File: *otlpFile, TracesEndpoint: *otlpTraces, TracesFile: *otlpTracesFile,
				LogsEndpoint: *otlpLogs, LogsFile: *otlpLogsFile, Interval: *otlpInterval, Instance: host + ":" + *listen}
			for _, file := range []string{*otlpTracesFile, *otlpLogsFile} {
				if file != "" && !filepath.IsAbs(file) {
					return errors.New("OTLP trace and log files must be absolute paths")
				}
			}
			if *otlpFile != "" && !filepath.IsAbs(*otlpFile) {
				return errors.New("the OTLP metrics file must be an absolute path")
			}
			if err := exporter.Validate(); err != nil {
				return err
			}
			exportContext, stopExport := context.WithCancel(ctx)
			defer stopExport()
			go exporter.Run(exportContext, func(err error) { fmt.Fprintln(os.Stderr, "OTLP metrics export failed:", err) })
		}
		if metrics != nil {
			metrics.SetProjectionBacklog(db.ProjectionBacklog)
		}
		srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: *transferTimeout, WriteTimeout: *transferTimeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		stop, cancel := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		go func() {
			<-stop.Done()
			c, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			srv.Shutdown(c)
		}()
		fmt.Printf("cratectl listening on %s\n", *listen)
		if *dev {
			e = srv.ListenAndServe()
		} else {
			e = srv.ListenAndServeTLS(*cert, *key)
		}
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	default:
		return errors.New("unknown command")
	}
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "cratectld failed:", e)
		os.Exit(1)
	}
}
