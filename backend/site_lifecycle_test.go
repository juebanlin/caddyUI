package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupSiteLifecycle(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	withTempRuntimePaths(t, dir)
	oldWAF, oldReload, oldValidate := wafConfPath, reloadCaddyFunc, validateCaddyConfigExec
	wafConfPath = filepath.Join(dir, "waf.conf")
	t.Cleanup(func() { wafConfPath, reloadCaddyFunc, validateCaddyConfigExec = oldWAF, oldReload, oldValidate })
	reloadCaddyFunc = func() error { return nil }
	validateCaddyConfigExec = func() error {
		// Same failure as Caddy's adapter when two sites claim the same name.
		seen := map[string]bool{}
		for _, conf := range siteConfs(t) {
			for _, line := range strings.Split(conf, "\n") {
				if !strings.HasSuffix(line, " {") || strings.HasPrefix(line, " ") {
					continue
				}
				if seen[line] {
					return fmt.Errorf("ambiguous site definition: %s", line)
				}
				seen[line] = true
			}
		}
		if bin := os.Getenv("CADDY_LIFECYCLE_BINARY"); bin != "" {
			if err := os.WriteFile(caddyfile, []byte("{\n admin off\n}\nimport sites/*.conf\n"), 0600); err != nil {
				return err
			}
			cmd := exec.Command(bin, "validate", "--config", caddyfile, "--adapter", "caddyfile")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("caddy validate: %s: %w", strings.Join(strings.Fields(string(out)), " "), err)
			}
		}
		return nil
	}
}
func siteConfs(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	files, err := filepath.Glob(filepath.Join(sitesDir, "*"+confSuffix))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = string(b)
	}
	return out
}
func seedStandalone(t *testing.T, domain string) string {
	t.Helper()
	base := filepath.Join(sitesDir, managedCertPrefix+domain)
	if err := saveJSONFile(base+metaSuffix, placeholderMeta{Domain: domain, CredentialID: "saved", Issuer: IssuerConfig{Provider: "letsencrypt"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+confSuffix, []byte(domain+" {\n    respond 404\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return base
}
func TestSiteLifecycleCertificateFirst(t *testing.T) {
	setupSiteLifecycle(t)
	const domain = "nas.example.org"
	if err := saveCredentials([]Credential{{ID: "saved", Name: "existing", Provider: "dnspod", DNSPodToken: "123,test-only"}}); err != nil {
		t.Fatal(err)
	}
	cert, err := createCertificateFromNPM(npmCertificate{Provider: "letsencrypt", DomainNames: []string{domain}, Meta: map[string]any{"dns_challenge": true, "credential_id": "saved"}})
	if err != nil {
		t.Fatal(err)
	}
	seedStandalone(t, "other.example.org")
	file := filepath.Join(caddyCertsDir, "issuer", domain, domain+".crt")
	writeTestCert(t, file, domain, domain)
	oldCert, _ := os.ReadFile(file)
	oldCreds, _ := os.ReadFile(credentialPath)
	binding := CertificateBinding{
		Domain: domain, Mode: "selected", CertificateID: cert.ID, CertificateDomain: domain,
		CredentialID: "saved", ChallengePref: "dns", Issuer: IssuerConfig{Provider: "letsencrypt"},
	}
	body, err := json.Marshal(npmProxyHost{
		DomainNames: []string{domain}, ForwardScheme: "https", ForwardHost: "192.0.2.10", ForwardPort: 443,
		SSLForced: true, CertificateID: -1, Meta: map[string]any{"certificate_bindings": []CertificateBinding{binding}},
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	npmProxyHostsHandler(w, httptest.NewRequest(http.MethodPost, "/caddy/proxy-hosts", bytes.NewReader(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	sites, err := readAllSites()
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%d err=%v", len(sites), err)
	}
	s := sites[0]
	verify := func() {
		t.Helper()
		confs := siteConfs(t)
		proxy := confs[s.Name+confSuffix]
		if len(confs) != 2 || !strings.Contains(proxy, "192.0.2.10:443") || !strings.Contains(proxy, "dns dnspod") || !strings.Contains(confs[managedCertPrefix+"other.example.org"+confSuffix], "respond 404") {
			t.Fatalf("unexpected routes: %v", confs)
		}
	}
	verify()
	if err := cleanupManagedCertConflicts(); err != nil {
		t.Fatal(err)
	}
	if err := renderSitesAndReload(); err != nil {
		t.Fatal(err)
	}
	verify()
	s.Disabled = true
	if err := saveSiteFromNPM(s); err != nil {
		t.Fatal(err)
	}
	if _, ok := siteConfs(t)[s.Name+confSuffix]; ok {
		t.Fatal("disabled proxy still rendered")
	}
	s.Disabled = false
	if err := saveSiteFromNPM(s); err != nil {
		t.Fatal(err)
	}
	verify()
	w = httptest.NewRecorder()
	deleteSite(w, s.Name)
	if w.Code != 204 {
		t.Fatal(w.Body.String())
	}
	if _, ok := siteConfs(t)[s.Name+confSuffix]; ok {
		t.Fatal("deleted route still active")
	}
	for path, want := range map[string][]byte{file: oldCert, credentialPath: oldCreds} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("modified %s", path)
		}
	}
}
func TestSiteLifecycleRollback(t *testing.T) {
	setupSiteLifecycle(t)
	const domain = "rollback.example.org"
	base := seedStandalone(t, domain)
	if err := saveCredentials([]Credential{{ID: "saved", Provider: "dnspod", DNSPodToken: "123,test-only"}}); err != nil {
		t.Fatal(err)
	}
	if err := renderSitesAndReload(); err != nil {
		t.Fatal(err)
	}
	oldMeta, _ := os.ReadFile(base + metaSuffix)
	oldConf, _ := os.ReadFile(base + confSuffix)
	reloadCaddyFunc = func() error { return errors.New("simulated reload failure") }
	err := saveSiteFromNPM(Site{Name: "new-site", Domain: domain, Backend: "http://127.0.0.1:9000", TrustForwardedProto: true})
	if err == nil || !strings.Contains(err.Error(), "simulated reload failure") {
		t.Fatalf("got %v", err)
	}
	for path, want := range map[string][]byte{base + metaSuffix: oldMeta, base + confSuffix: oldConf} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("not restored: %s", path)
		}
	}
	for _, path := range []string{trustedProxiesConfPath, filepath.Join(sitesDir, "new-site"+metaSuffix), filepath.Join(sitesDir, "new-site"+confSuffix)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("leftover: %s", path)
		}
	}
}
func TestSiteLifecyclePortAliases(t *testing.T) {
	setupSiteLifecycle(t)
	s := Site{Name: "one", Domain: "one.example.org", Backend: "http://127.0.0.1:9000"}
	if err := saveSiteFromNPM(s); err != nil {
		t.Fatal(err)
	}
	s.Name = "two"
	s.Domain = "ONE.example.org:443"
	if err := saveSiteFromNPM(s); err == nil {
		t.Fatal("duplicate default port allowed")
	}
	s.Domain = "one.example.org:9443"
	if err := saveSiteFromNPM(s); err != nil {
		t.Fatal(err)
	}
}
func TestSiteLifecycleCertificateDates(t *testing.T) {
	for _, status := range []string{"pending", "failed"} {
		if certOverviewToNPM(CertOverview{Domain: "test.example.org", Status: status}).ExpiresOn != "" {
			t.Fatal("fabricated expiry")
		}
	}
	expires := time.Now().Add(12 * time.Hour)
	if certOverviewToNPM(CertOverview{Domain: "test.example.org", NotAfter: expires}).ExpiresOn != localTimestamp(expires) {
		t.Fatal("wrong expiry")
	}
}

func TestSiteLifecycleWildcardDeletion(t *testing.T) {
	setupSiteLifecycle(t)
	// The Cloudflare module checks token length during offline validation.
	if err := saveCredentials([]Credential{{ID: "wild", Provider: "cloudflare", CFToken: strings.Repeat("test", 10)}}); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"first", "second"} {
		s := Site{Name: label, Domain: label + ".example.org", Wildcard: true, ChallengePref: "dns", CredentialID: "wild", Backend: "http://127.0.0.1:8080"}
		if err := saveSiteFromNPM(s); err != nil {
			t.Fatal(err)
		}
	}
	if !deleteSite(httptest.NewRecorder(), "first") {
		t.Fatal("delete failed")
	}
	confs := siteConfs(t)
	if len(confs) != 1 || !strings.Contains(confs["second"+confSuffix], "second.example.org") || strings.Contains(confs["second"+confSuffix], "first.example.org") {
		t.Fatalf("stale wildcard group: %#v", confs)
	}
}

func TestSiteLifecycleStandaloneUpgrade(t *testing.T) {
	setupSiteLifecycle(t)
	const domain = "unbound.example.org"
	if err := saveCredentials([]Credential{{ID: "saved", Name: "ACME " + domain, Provider: "dnspod", DNSPodToken: "123,test-only"}}); err != nil {
		t.Fatal(err)
	}
	base := seedStandalone(t, domain)
	if err := saveJSONFile(base+metaSuffix, placeholderMeta{Domain: domain, CredentialID: "saved", CreatedOn: seedTimestamp()}); err != nil {
		t.Fatal(err)
	}
	if err := cleanupLegacyExactManagedCertPlaceholders(); err != nil {
		t.Fatal(err)
	}
	if err := saveSiteFromNPM(Site{Name: "http-only", NoTLS: true, Domain: domain, Backend: "http://127.0.0.1:9090"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(base + confSuffix); err != nil {
		t.Fatal("HTTP stole the standalone TLS placeholder")
	}
}

// Executed inside the candidate image with --network none. Real Caddy terminates
// HTTPS, verifies the loopback HTTPS origin and serves the selected host/path.
func TestSiteLifecycleHTTPSRoundTrip(t *testing.T) {
	bin := os.Getenv("CADDY_LIFECYCLE_BINARY")
	if bin == "" {
		t.Skip("requires packaged Caddy")
	}
	setupSiteLifecycle(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.URL.RequestURI() != "/probe?keep=1" {
			http.Error(w, "unexpected origin request", 400)
			return
		}
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	dir := filepath.Dir(caddyfile)
	ca := filepath.Join(dir, "test-origin.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	domain := "localhost"
	base := seedStandalone(t, domain)
	if err := saveJSONFile(base+metaSuffix, placeholderMeta{Domain: domain, Issuer: IssuerConfig{Provider: "internal"}}); err != nil {
		t.Fatal(err)
	}
	if err := saveSiteFromNPM(Site{Name: "roundtrip", Domain: domain + ":" + strings.Split(addr, ":")[1], Backend: origin.URL, Issuer: IssuerConfig{Provider: "internal"}}); err != nil {
		t.Fatal(err)
	}
	cfg := "{\n admin off\n skip_install_trust\n auto_https disable_redirects\n default_bind 127.0.0.1\n}\nimport sites/*.conf\n"
	if err := os.WriteFile(caddyfile, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "--config", caddyfile, "--adapter", "caddyfile")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir, "SSL_CERT_FILE="+ca)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()
	root := filepath.Join(dir, "caddy", "pki", "authorities", "local", "root.crt")
	for ctx.Err() == nil {
		time.Sleep(150 * time.Millisecond)
		pemBytes, err := os.ReadFile(root)
		if err != nil {
			continue
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			continue
		}
		client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: domain}, DisableKeepAlives: true}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/probe?keep=1", nil)
		req.Host = domain + ":3443"
		res, err := client.Do(req)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || string(data) != "origin-ok" {
			t.Fatalf("unexpected proxy response %d %q", res.StatusCode, data)
		}
		return
	}
	t.Fatal("Caddy did not serve the test origin")
}
