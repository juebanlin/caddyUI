package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	panelCookie         = "caddy_ui_session"
	sessionTTL          = 12 * time.Hour
	initialPasswordFile = "initial-admin-password"
	passwordHashFile    = "admin-password.hash"
)

// 单管理员。只持久化密码哈希，重启后所有会话失效。
type panelAuth struct {
	dir            string
	mu             sync.Mutex
	hash           []byte
	sessions       map[string]time.Time
	secureSessions map[string]bool
	failures       int
	retryAt        time.Time
}

func panelToken() (string, error) {
	var b [32]byte
	_, err := rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]), err
}

func writePanelSecret(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".panel-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(content)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func validPanelPassword(p string) bool {
	return utf8.RuneCountInString(p) >= 8 && len(p) <= 72 && strings.TrimSpace(p) != ""
}

func newPanelAuth(dir string) (*panelAuth, error) {
	a := &panelAuth{dir: dir, sessions: make(map[string]time.Time), secureSessions: make(map[string]bool)}
	path := filepath.Join(dir, passwordHashFile)
	hash, err := os.ReadFile(path)
	if err == nil {
		if _, err := bcrypt.Cost(hash); err != nil {
			return nil, fmt.Errorf("invalid admin password hash: %w", err)
		}
		a.hash = hash
		return a, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	password := os.Getenv("CADDY_UI_ADMIN_PASSWORD")
	if file := os.Getenv("CADDY_UI_ADMIN_PASSWORD_FILE"); file != "" {
		if password != "" {
			return nil, errors.New("set only one admin password source")
		}
		secret, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		password = strings.TrimRight(string(secret), "\r\n")
		if password == "" {
			return nil, errors.New("empty admin password file")
		}
	}
	if password == "" {
		password, err = panelToken()
		if err != nil {
			return nil, err
		}
		if err = writePanelSecret(filepath.Join(dir, initialPasswordFile), []byte(password+"\n")); err != nil {
			return nil, err
		}
	}
	if !validPanelPassword(password) {
		return nil, errors.New("initial password requires at least 8 characters and at most 72 bytes")
	}
	a.hash, err = bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	return a, writePanelSecret(path, a.hash)
}

func (a *panelAuth) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// 自定义请求头使跨源写请求必须预检；不向其他源开放 CORS。
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Caddy-UI") != "1" {
			http.Error(w, "禁止跨站请求", http.StatusForbidden)
			return
		}
		token := ""
		if c, err := r.Cookie(panelCookieName(r)); err == nil {
			token = c.Value
		}
		a.mu.Lock()
		valid := time.Now().Before(a.sessions[token]) && a.secureSessions[token] == panelSecureRequest(r)
		a.mu.Unlock()
		if r.URL.Path == "/auth/session" && r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]bool{"authenticated": valid})
			return
		}
		if r.URL.Path == "/auth/login" && r.Method == http.MethodPost {
			a.passwordRequest(w, r, "")
			return
		}
		if !valid {
			http.Error(w, "请先登录", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/auth/password", "/auth/logout":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", 405)
				return
			}
			if r.URL.Path == "/auth/password" {
				a.passwordRequest(w, r, token)
				return
			}
			a.mu.Lock()
			delete(a.sessions, token)
			delete(a.secureSessions, token)
			a.mu.Unlock()
			setPanelCookie(w, r, "")
			w.WriteHeader(http.StatusNoContent)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func panelSecureRequest(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func panelCookieName(r *http.Request) string {
	if panelSecureRequest(r) {
		return "__Secure-" + panelCookie
	}
	return panelCookie
}

func setPanelCookie(w http.ResponseWriter, r *http.Request, token string) {
	maxAge := int(sessionTTL.Seconds())
	if token == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{Name: panelCookieName(r), Value: token, Path: "/api/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: panelSecureRequest(r)})
}

func (a *panelAuth) passwordRequest(w http.ResponseWriter, r *http.Request, session string) {
	var body struct{ Username, Password, NewPassword string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "请求格式无效", 400)
		return
	}
	// 串行校验，防止并发登录在改密完成后仍以旧密码创建会话。
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if session != "" && !now.Before(a.sessions[session]) {
		http.Error(w, "登录已失效", 401)
		return
	}
	if now.Before(a.retryAt) {
		http.Error(w, "尝试次数过多，请稍后重试", 429)
		return
	}
	if len(body.Password) > 72 || bcrypt.CompareHashAndPassword(a.hash, []byte(body.Password)) != nil || (session == "" && body.Username != "admin") {
		a.failures++
		if a.failures >= 5 {
			a.retryAt = now.Add(30 * time.Second)
			a.failures = 0
		}
		http.Error(w, "账号或密码错误", 401)
		return
	}
	a.failures = 0
	if session != "" {
		if !validPanelPassword(body.NewPassword) || body.NewPassword == body.Password {
			http.Error(w, "新密码须与原密码不同，至少 8 个字符且不超过 72 字节", 400)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(body.NewPassword), bcrypt.DefaultCost)
		if err != nil || writePanelSecret(filepath.Join(a.dir, passwordHashFile), hash) != nil {
			http.Error(w, "无法保存新密码", 500)
			return
		}
		a.hash = hash
		clear(a.sessions)
		clear(a.secureSessions)
		setPanelCookie(w, r, "")
		if err := os.Remove(filepath.Join(a.dir, initialPasswordFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			w.Header().Set("X-Initial-Password-File", "remove-manually")
		}
	} else {
		token, err := panelToken()
		if err != nil {
			http.Error(w, "无法创建会话", 500)
			return
		}
		for key, expires := range a.sessions {
			if !now.Before(expires) {
				delete(a.sessions, key)
				delete(a.secureSessions, key)
			}
		}
		if len(a.sessions) >= 32 {
			for key := range a.sessions {
				delete(a.sessions, key)
				delete(a.secureSessions, key)
				break
			}
		}
		a.sessions[token] = now.Add(sessionTTL)
		a.secureSessions[token] = panelSecureRequest(r)
		setPanelCookie(w, r, token)
	}
	w.WriteHeader(http.StatusNoContent)
}
