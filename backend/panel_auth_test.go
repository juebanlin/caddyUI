package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestPanel(t *testing.T, dir string) *panelAuth {
	t.Helper()
	a, err := newPanelAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func panelRequest(t *testing.T, a *panelAuth, path, body string, c *http.Cookie, status int) *http.Cookie {
	t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "https://panel.test"+path, strings.NewReader(body))
	r.Header.Set("X-Caddy-UI", "1")
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	a.protect(newAPIMux()).ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s: got %d want %d", path, w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable response")
	}
	if cookies := w.Result().Cookies(); len(cookies) > 0 {
		return cookies[0]
	}
	return nil
}

func TestPanelLoginLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CADDY_UI_ADMIN_PASSWORD", "")
	t.Setenv("CADDY_UI_ADMIN_PASSWORD_FILE", "")
	a := newTestPanel(t, dir)
	path := filepath.Join(dir, initialPasswordFile)
	b, err := os.ReadFile(path)
	if err != nil || len(b) < 32 {
		t.Fatal("missing initial password")
	}
	password := strings.TrimSpace(string(b))
	login := `{"username":"admin","password":"` + password + `"}`
	for _, p := range []string{"/", "/credentials", "/logs", "/sites", "/nginx/proxy-hosts", "/caddy/settings"} {
		panelRequest(t, a, p, "", nil, 401)
	}
	panelRequest(t, a, "/auth/password", login, nil, 401)
	panelRequest(t, a, "/auth/login", `{"username":"admin","password":"wrong"}`, nil, 401)
	c := panelRequest(t, a, "/auth/login", login, nil, 204)
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/api/" {
		t.Fatal("invalid cookie")
	}
	panelRequest(t, a, "/", "", c, 200)
	other := panelRequest(t, a, "/auth/login", login, nil, 204)
	panelRequest(t, a, "/auth/password", `{"password":"wrong","newPassword":"new-test-password"}`, c, 401)
	panelRequest(t, a, "/auth/password", `{"password":"`+password+`","newPassword":"short"}`, c, 400)
	panelRequest(t, a, "/auth/password", `{"password":"`+password+`","newPassword":"new-test-password"}`, c, 204)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("old bootstrap file left behind")
	}
	panelRequest(t, a, "/", "", c, 401)
	panelRequest(t, a, "/", "", other, 401)
	t.Setenv("CADDY_UI_ADMIN_PASSWORD", password)
	a = newTestPanel(t, dir)
	panelRequest(t, a, "/auth/login", login, nil, 401)
	login = `{"username":"admin","password":"new-test-password"}`
	c = panelRequest(t, a, "/auth/login", login, nil, 204)
	panelRequest(t, a, "/auth/logout", `{}`, c, 204)
	panelRequest(t, a, "/", "", c, 401)
	c = panelRequest(t, a, "/auth/login", login, nil, 204)
	a.sessions[c.Value] = time.Now().Add(-time.Second)
	panelRequest(t, a, "/", "", c, 401)
}

func TestPanelBootstrapAndGuards(t *testing.T) {
	for _, source := range []string{"env", "file"} {
		t.Run(source, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("CADDY_UI_ADMIN_PASSWORD_FILE", "")
			t.Setenv("CADDY_UI_ADMIN_PASSWORD", "test-password")
			if source == "file" {
				p := filepath.Join(dir, "secret")
				if err := os.WriteFile(p, []byte("test-password\n"), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("CADDY_UI_ADMIN_PASSWORD_FILE", p)
				if _, err := newPanelAuth(dir); err == nil {
					t.Fatal("ambiguous password source accepted")
				}
				t.Setenv("CADDY_UI_ADMIN_PASSWORD", "")
			}
			a := newTestPanel(t, dir)
			if _, err := os.Stat(filepath.Join(dir, initialPasswordFile)); !os.IsNotExist(err) {
				t.Fatal("plaintext password persisted")
			}
			c := panelRequest(t, a, "/auth/login", `{"username":"admin","password":"test-password"}`, nil, 204)
			for _, path := range []string{"/auth/login", "/auth/password", "/auth/logout", "/reload"} {
				r := httptest.NewRequest("POST", path, nil)
				r.AddCookie(c)
				w := httptest.NewRecorder()
				a.protect(newAPIMux()).ServeHTTP(w, r)
				if w.Code != 403 {
					t.Fatalf("missing CSRF header accepted for %s", path)
				}
			}
			for i := 0; i < 5; i++ {
				panelRequest(t, a, "/auth/login", `{"password":"invalid"}`, nil, 401)
			}
			panelRequest(t, a, "/auth/login", `{"password":"invalid"}`, nil, 429)
			if err := os.WriteFile(filepath.Join(dir, passwordHashFile), []byte("invalid"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := newPanelAuth(dir); err == nil {
				t.Fatal("corrupted hash replaced")
			}
		})
	}
}
