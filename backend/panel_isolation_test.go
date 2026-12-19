package main

import (
	"bytes"
	"crypto/tls"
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

func TestPanelOptionalHostAndIndependentCertificate(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c, _ := loadPanelAccess()
	if c.Host != "" {
		t.Fatal("fresh host must be optional")
	}
	cf, kf, err := localPanelPair("certificate.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveJSONFile(customCertMeta, []customCertRecord{{ID: 91, Name: "test", DomainNames: []string{"certificate.example.test"}, CertFile: cf, KeyFile: kf}}); err != nil {
		t.Fatal(err)
	}
	c.CertificateID = 91
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	_, source, warning, err := renderPanelAccess(c, true)
	if err != nil || source != "selected" || warning != "" {
		t.Fatalf("%s %s %v", source, warning, err)
	}
	c.Host = "different.example.test"
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	_, source, warning, err = renderPanelAccess(c, true)
	if err != nil || source != "selected" || !strings.Contains(warning, "不匹配") {
		t.Fatalf("%s %s %v", source, warning, err)
	}
	if err := os.WriteFile(kf, []byte("invalid key"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := renderPanelAccess(c, true); err == nil {
		t.Fatal("invalid key accepted")
	}
	_, source, warning, err = renderPanelAccess(c, false)
	if err != nil || source != "internal" || warning == "" {
		t.Fatal("bad key did not fall back")
	}
}

func TestPanelHealthPinsCertificateWithoutNameMatch(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	cf, kf, err := localPanelPair("certificate.example.test")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	c := defaultPanelAccess()
	c.HTTPSBind = "127.0.0.1"
	c.HTTPSPort = server.Listener.Addr().(*net.TCPAddr).Port
	c.Host = "different.example.test"
	conf := fmt.Sprintf("tls %q %q\n", cf, kf)
	if err := os.WriteFile(panelListenerPath(), []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkPanelEndpoint(c, true); err != nil {
		t.Fatal("optional name broke health", err)
	}
	c.Host = ""
	if err := checkPanelEndpoint(c, true); err != nil {
		t.Fatal("empty name broke health", err)
	}
	other, key, err := localPanelPair("another.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(panelListenerPath(), []byte(fmt.Sprintf("tls %q %q\n", other, key)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkPanelEndpoint(c, true); err == nil {
		t.Fatal("health accepted a different certificate")
	}
}

func TestPanelStandaloneConfiguration(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(panelCaddyfilePath())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"auto_https off", "persist_config off", panelAdminAddress, "storage file_system", filepath.ToSlash(panelListenerPath())} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %s", want)
		}
	}
	if strings.Contains(string(data), "sites/*.conf") || strings.Contains(string(data), "global.d") {
		t.Fatal("panel imports business config")
	}
}

func startPanelTestCaddy(t *testing.T, bin, config, dir string) {
	t.Helper()
	logFile, err := os.Create(filepath.Join(dir, "caddy-test.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "--config", config, "--adapter", "caddyfile")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			logs, _ := os.ReadFile(logFile.Name())
			t.Log(string(logs))
		}
	})
}

func panelTestPeer(t *testing.T, addr, host string) tls.ConnectionState {
	t.Helper()
	var last error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		if err == nil {
			state := conn.ConnectionState()
			conn.Close()
			return state
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("TLS %s: %v", addr, last)
	return tls.ConnectionState{}
}

// Offline end-to-end regression: same SNI, separate management/manual and
// business/automated certificates. The internal business issuer exercises the
// same automatic-HTTPS skip-loaded-cert gate without contacting a public CA.
func TestPanelBusinessCertificateIsolation(t *testing.T) {
	bin := os.Getenv("CADDY_LIFECYCLE_BINARY")
	if bin == "" {
		t.Skip("requires real Caddy binary")
	}
	setupPanelAccess(t)
	t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	const host = "shared.example.test"
	t.Setenv("CADDY_UI_TLS_HOST", host)
	t.Setenv("CADDY_UI_HTTPS_BIND", "127.0.0.1")
	t.Setenv("CADDY_UI_HTTPS_PORT", fmt.Sprint(panelFreePort(t)))
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c, _ := loadPanelAccess()
	startPanelTestCaddy(t, bin, panelCaddyfilePath(), panelDir())
	panelAddr := fmt.Sprintf("127.0.0.1:%d", c.HTTPSPort)
	panel := panelTestPeer(t, panelAddr, host).PeerCertificates[0]
	if panel.Issuer.CommonName != "Caddy UI local management CA" {
		t.Fatal(panel.Issuer)
	}

	businessDir := t.TempDir()
	businessPort := panelFreePort(t)
	businessAdmin := fmt.Sprintf("127.0.0.1:%d", panelFreePort(t))
	root := fmt.Sprintf("{\n admin %s\n skip_install_trust\n auto_https disable_redirects\n storage file_system {\n root %q\n }\n}\nhttps://%s:%d {\n bind 127.0.0.1\n tls internal\n respond business-ok\n}\n", businessAdmin, filepath.ToSlash(businessDir), host, businessPort)
	businessFile := filepath.Join(businessDir, "Caddyfile")
	if err := os.WriteFile(businessFile, []byte(root), 0600); err != nil {
		t.Fatal(err)
	}
	startPanelTestCaddy(t, bin, businessFile, businessDir)
	businessAddr := fmt.Sprintf("127.0.0.1:%d", businessPort)
	business := panelTestPeer(t, businessAddr, host).PeerCertificates[0]
	if bytes.Equal(panel.Raw, business.Raw) || business.Issuer.CommonName == panel.Issuer.CommonName {
		t.Fatal("management certificate leaked into business listener")
	}
	if err := business.VerifyHostname(host); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(businessDir, "certificates", "*", host, "*.crt"))
	if len(files) == 0 {
		t.Fatal("business certificate was not automatically issued and persisted")
	}

	// Pick an unrelated certificate. This must remain usable on the panel only,
	// and must not force a business reload or change its certificate.
	cf, kf, err := localPanelPair("unrelated.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveJSONFile(customCertMeta, []customCertRecord{{ID: 99, Name: "other", DomainNames: []string{"unrelated.example.test"}, CertFile: cf, KeyFile: kf}}); err != nil {
		t.Fatal(err)
	}
	panelReload = reloadPanelCaddy
	c.CertificateID = 99
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	replaced := panelTestPeer(t, panelAddr, host).PeerCertificates[0]
	if bytes.Equal(panel.Raw, replaced.Raw) || replaced.VerifyHostname("unrelated.example.test") != nil {
		t.Fatal("panel replacement not served")
	}
	unchanged := panelTestPeer(t, businessAddr, host).PeerCertificates[0]
	if !bytes.Equal(business.Raw, unchanged.Raw) {
		t.Fatal("panel replacement changed business certificate")
	}
	if err := detachPanelCertificate(99, ""); err != nil {
		t.Fatal(err)
	}
	fallback := panelTestPeer(t, panelAddr, host).PeerCertificates[0]
	if fallback.VerifyHostname(host) != nil || fallback.Issuer.CommonName != panel.Issuer.CommonName {
		t.Fatal("fallback did not restore matching management certificate")
	}
	unchanged = panelTestPeer(t, businessAddr, host).PeerCertificates[0]
	if !bytes.Equal(business.Raw, unchanged.Raw) {
		t.Fatal("panel fallback changed business certificate")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, _ := http.NewRequest("GET", "https://"+businessAddr, nil)
	req.Host = host
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(body) != "business-ok" {
		t.Fatalf("business routing changed: %d %s", res.StatusCode, body)
	}
}
