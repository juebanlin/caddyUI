package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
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

func setupPanelAccess(t *testing.T) {
	t.Helper()
	withTempRuntimePaths(t, t.TempDir())
	oldReload, oldMeta, oldDir := panelReload, customCertMeta, customCertsDir
	panelReload = func() error { return nil }
	customCertMeta = filepath.Join(filepath.Dir(settingsPath), "custom.json")
	customCertsDir = filepath.Join(filepath.Dir(settingsPath), "custom")
	t.Cleanup(func() { panelReload = oldReload; customCertMeta = oldMeta; customCertsDir = oldDir })
	for _, key := range []string{"CADDY_UI_ADMIN_MODE", "CADDY_UI_HTTP_BIND", "CADDY_UI_HTTPS_BIND", "CADDY_UI_HTTP_PORT", "CADDY_UI_HTTPS_PORT", "CADDY_UI_TLS_HOST", "CADDY_UI_RECOVERY_HTTP"} {
		t.Setenv(key, "")
	}
}
func TestPanelAccessBootstrap(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint(legacy), func(t *testing.T) {
			setupPanelAccess(t)
			if legacy {
				if err := os.WriteFile(filepath.Join(filepath.Dir(settingsPath), passwordHashFile), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := initializePanelAccess(); err != nil {
				t.Fatal(err)
			}
			c, err := loadPanelAccess()
			if err != nil {
				t.Fatal(err)
			}
			want := "https"
			if legacy {
				want = "http"
			}
			if c.Mode != want {
				t.Fatalf("got %s want %s", c.Mode, want)
			}
			t.Setenv("CADDY_UI_ADMIN_MODE", "mixed")
			if err := initializePanelAccess(); err != nil {
				t.Fatal(err)
			}
			c, _ = loadPanelAccess()
			if c.Mode != want {
				t.Fatal("environment overwrote existing preference")
			}
		})
	}
}
func TestPanelAccessModesAndValidation(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c := defaultPanelAccess()
	c.HTTPBind = "127.0.0.1"
	for _, mode := range []string{"http", "https", "mixed"} {
		c.Mode = mode
		conf, _, _, err := renderPanelAccess(c, true)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(conf), "http://:8888") != (mode != "https") || strings.Contains(string(conf), "https://:8443") != (mode != "http") {
			t.Fatal(string(conf))
		}
	}
	for _, edit := range []func(*panelAccess){func(c *panelAccess) { c.Mode = "bad" }, func(c *panelAccess) { c.HTTPBind = "*" }, func(c *panelAccess) { c.HTTPSPort = 9001 }, func(c *panelAccess) { c.HTTPPort = 443 }, func(c *panelAccess) { c.Mode = "mixed"; c.HTTPSPort = c.HTTPPort }, func(c *panelAccess) { c.Host = "a.example\nrespond 200" }, func(c *panelAccess) { c.Host = "*.example.com" }} {
		bad := defaultPanelAccess()
		edit(&bad)
		if validatePanelAccess(bad) == nil {
			t.Fatalf("accepted %#v", bad)
		}
	}
}
func TestPanelAccessCertificateLifecycle(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c := defaultPanelAccess()
	cf, kf, err := localPanelPair(c.Host)
	if err != nil {
		t.Fatal(err)
	}
	cf2, _, err := localPanelPair(c.Host)
	if err != nil || cf2 != cf {
		t.Fatal("default certificate was regenerated")
	}
	originalCA, _ := os.ReadFile(filepath.Join(panelDir(), "root.crt"))
	// A newly requested host must get matching SANs without changing its CA.
	other, _, err := localPanelPair("panel.example.com")
	if err != nil || other == cf {
		t.Fatal("host change did not replace leaf")
	}
	currentCA, _ := os.ReadFile(filepath.Join(panelDir(), "root.crt"))
	if !bytes.Equal(originalCA, currentCA) {
		t.Fatal("CA changed")
	}
	if err := saveJSONFile(customCertMeta, []customCertRecord{{ID: 91, Name: "test", DomainNames: []string{"localhost"}, CertFile: cf, KeyFile: kf}}); err != nil {
		t.Fatal(err)
	}
	c.CertificateID = 91
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	_, source, warning, err := renderPanelAccess(c, false)
	if err != nil || source != "selected" || warning != "" {
		t.Fatalf("%s %s %v", source, warning, err)
	}
	old, _ := os.ReadFile(panelListenerPath())
	panelReload = func() error { return errors.New("port occupied") }
	if err := detachPanelCertificate(91, ""); err == nil {
		t.Fatal("delete continued after failed fallback")
	}
	got, _ := loadPanelAccess()
	if got.CertificateID != 91 {
		t.Fatal("reference lost on rollback")
	}
	conf, _ := os.ReadFile(panelListenerPath())
	if !bytes.Equal(old, conf) {
		t.Fatal("listener not restored")
	}
	panelReload = func() error { return nil }
	if err := detachPanelCertificate(91, ""); err != nil {
		t.Fatal(err)
	}
	got, _ = loadPanelAccess()
	if got.CertificateID != 0 {
		t.Fatal("reference was not detached")
	}
	c.CertificateID = 999
	conf, source, warning, err = renderPanelAccess(c, false)
	if err != nil || source != "internal" || warning == "" || !strings.Contains(string(conf), "https://") {
		t.Fatal("missing TLS fallback")
	}
	if _, _, _, err := renderPanelAccess(c, true); err == nil {
		t.Fatal("invalid user selection accepted")
	}
}
func TestPanelAccessRecovery(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(panelAccessPath())
	t.Setenv("CADDY_UI_RECOVERY_HTTP", "1")
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(panelListenerPath())
	if !strings.Contains(string(conf), "bind 127.0.0.1") || strings.Contains(string(conf), "https://") {
		t.Fatal(string(conf))
	}
	now, _ := os.ReadFile(panelAccessPath())
	if !bytes.Equal(old, now) {
		t.Fatal("recovery changed saved config")
	}
	if err := os.WriteFile(panelAccessPath(), []byte("broken JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := initializePanelAccess(); err != nil {
		t.Fatal("rescue could not recover invalid settings", err)
	}
	now, _ = os.ReadFile(panelAccessPath())
	if string(now) != "broken JSON" {
		t.Fatal("rescue overwrote broken settings")
	}
}
func TestPanelAccessSchemeIsolation(t *testing.T) {
	t.Setenv("CADDY_UI_ADMIN_PASSWORD", "test-password")
	t.Setenv("CADDY_UI_ADMIN_PASSWORD_FILE", "")
	a := newTestPanel(t, t.TempDir())
	cookie := panelRequest(t, a, "/auth/login", `{"username":"admin","password":"test-password"}`, nil, 204)
	if !strings.HasPrefix(cookie.Name, "__Secure-") {
		t.Fatal("HTTPS cookie is not protected")
	}
	r := httptest.NewRequest("GET", "http://panel.test/private", nil)
	r.AddCookie(&http.Cookie{Name: panelCookie, Value: cookie.Value})
	w := httptest.NewRecorder()
	a.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })).ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("TLS session reused on plaintext channel")
	}
}
func panelFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func TestPanelAccessRenewalAndMissingCertificate(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c := defaultPanelAccess()
	cf, kf, err := localPanelPair(c.Host)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(caddyCertsDir, "test-issuer", "localhost")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "localhost.crt"), filepath.Join(dir, "localhost.key")
	copyPair := func(cf, kf string) {
		t.Helper()
		cp, err := os.ReadFile(cf)
		if err != nil {
			t.Fatal(err)
		}
		kp, err := os.ReadFile(kf)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certFile, cp, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, kp, 0600); err != nil {
			t.Fatal(err)
		}
	}
	copyPair(cf, kf)
	c.CertificateID = stableID("cert:localhost")
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(panelListenerPath())
	if err := os.Remove(filepath.Join(panelDir(), "local.crt")); err != nil {
		t.Fatal(err)
	}
	cf, kf, err = localPanelPair(c.Host)
	if err != nil {
		t.Fatal(err)
	}
	copyPair(cf, kf)
	if err := refreshPanelAccess(); err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(panelListenerPath())
	if bytes.Equal(old, now) {
		t.Fatal("renewed cert was not reloaded")
	}
	if err := os.WriteFile(keyFile, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := refreshPanelAccess(); err != nil {
		t.Fatal(err)
	}
	_, source, warning, err := renderPanelAccess(c, false)
	if err != nil || source != "internal" || warning == "" {
		t.Fatal("corrupt key did not fall back")
	}
	copyPair(cf, kf)
	if err := refreshPanelAccess(); err != nil {
		t.Fatal(err)
	}
	_, source, warning, err = renderPanelAccess(c, false)
	if err != nil || source != "selected" || warning != "" {
		t.Fatal("repaired cert did not recover")
	}
}

func TestPanelAccessRejectsBusinessPortCollision(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	s := Site{Name: "collision", Domain: "example.com:8443", Backend: "http://127.0.0.1:9000"}
	if err := checkSitePanelPorts(s, defaultPanelAccess()); err == nil {
		t.Fatal("collision allowed")
	}
	s.Domain = "example.com:443"
	if err := checkSitePanelPorts(s, defaultPanelAccess()); err != nil {
		t.Fatal(err)
	}
}

// Runs in CI inside the exact candidate image, using its real Caddy binary.
func TestPanelAccessRealCaddy(t *testing.T) {
	bin := os.Getenv("CADDY_LIFECYCLE_BINARY")
	if bin == "" {
		t.Skip("requires real Caddy binary")
	}
	setupPanelAccess(t)
	t.Setenv("CADDY_UI_ADMIN_MODE", "mixed")
	t.Setenv("CADDY_UI_HTTP_BIND", "127.0.0.1")
	t.Setenv("CADDY_UI_HTTPS_BIND", "127.0.0.1")
	t.Setenv("CADDY_UI_HTTP_PORT", fmt.Sprint(panelFreePort(t)))
	t.Setenv("CADDY_UI_HTTPS_PORT", fmt.Sprint(panelFreePort(t)))
	t.Setenv("CADDY_UI_TLS_HOST", "127.0.0.1")
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c, _ := loadPanelAccess()
	listener, err := net.Listen("tcp", "127.0.0.1:9001")
	if err != nil {
		t.Fatal(err)
	}
	apiServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"authenticated":false}`)
	})}
	go apiServer.Serve(listener)
	t.Cleanup(func() { apiServer.Close() })
	admin := fmt.Sprintf("127.0.0.1:%d", panelFreePort(t))
	caddyAdmin = "http://" + admin
	root := fmt.Sprintf("{\n admin %s\n}\nimport %q\n", admin, filepath.ToSlash(panelListenerPath()))
	if err := os.WriteFile(caddyfile, []byte(root), 0600); err != nil {
		t.Fatal(err)
	}
	logfile, err := os.Create(filepath.Join(panelDir(), "test.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logfile.Close()
	cmd := exec.Command(bin, "run", "--config", caddyfile, "--adapter", "caddyfile")
	cmd.Stdout = logfile
	cmd.Stderr = logfile
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+panelDir(), "XDG_CONFIG_HOME="+panelDir())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			logs, _ := os.ReadFile(logfile.Name())
			t.Log(string(logs))
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err = checkPanelHealth(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	panelReload = func() error {
		out, err := exec.Command(bin, "reload", "--config", caddyfile, "--adapter", "caddyfile", "--address", admin).CombinedOutput()
		if err != nil {
			return fmt.Errorf("reload: %s: %w", out, err)
		}
		return nil
	}
	c.Mode = "https"
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	if err := checkPanelHealth(); err != nil {
		t.Fatal(err)
	}
	// IP access without TLS SNI must also work with an explicitly selected cert.
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", c.HTTPSPort), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	c.Mode = "http"
	if err := commitPanelAccess(c, true); err != nil {
		t.Fatal(err)
	}
	if err := checkPanelHealth(); err != nil {
		t.Fatal(err)
	}
	// A non-existent bind address must leave the old working listener available.
	invalid := c
	invalid.HTTPBind = "192.0.2.254"
	if err := commitPanelAccess(invalid, true); err == nil {
		t.Fatal("invalid bind accepted")
	}
	if err := checkPanelHealth(); err != nil {
		t.Fatal("rollback lost HTTP", err)
	}
}
func TestPanelAccessAPI(t *testing.T) {
	setupPanelAccess(t)
	if err := initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	c := defaultPanelAccess()
	c.HTTPPort = 9001
	b, _ := json.Marshal(c)
	w := httptest.NewRecorder()
	panelAccessHandler(w, httptest.NewRequest("PUT", "/caddy/panel-access", bytes.NewReader(b)))
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	c.HTTPPort = 8888
	c.Mode = "mixed"
	b, _ = json.Marshal(c)
	w = httptest.NewRecorder()
	panelAccessHandler(w, httptest.NewRequest("PUT", "/caddy/panel-access", bytes.NewReader(b)))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
}
