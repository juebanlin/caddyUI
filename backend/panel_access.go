package main

// Panel access is deliberately independent from business sites. All generated
// files live in the persistent config volume; failed reloads restore the old
// listener, while missing/expired user certificates fall back to local TLS.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type panelAccess struct {
	Mode          string `json:"mode"`
	HTTPBind      string `json:"http_bind"`
	HTTPPort      int    `json:"http_port"`
	HTTPSBind     string `json:"https_bind"`
	HTTPSPort     int    `json:"https_port"`
	Host          string `json:"host"`
	CertificateID int    `json:"certificate_id"`
}
type panelAccessStatus struct {
	panelAccess
	Warning           string `json:"warning"`
	CertificateSource string `json:"certificate_source"`
	Recovery          bool   `json:"recovery"`
}

var panelAccessMu sync.Mutex
var panelReload = reloadPanelCaddy

// A separate process, storage and admin socket are essential: Caddy shares its
// certificate cache across listeners in one process. A manual panel certificate
// must never suppress business ACME issuance or be selected on a business port.
var panelAdminAddress = "unix//tmp/caddy-ui-panel-admin.sock"

func panelCaddyfilePath() string { return filepath.Join(panelDir(), "Caddyfile") }

func renderPanelCaddyfile() []byte {
	return []byte(fmt.Sprintf("{\n    admin %s\n    auto_https off\n    persist_config off\n    storage file_system {\n        root %q\n    }\n}\n\nimport %q\n", panelAdminAddress, filepath.ToSlash(filepath.Join(panelDir(), "storage")), filepath.ToSlash(panelListenerPath())))
}

func reloadPanelCaddy() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Caddy's /load is transactional; invalid configuration leaves the old
	// listener active. This address is never the business admin endpoint.
	cmd := exec.CommandContext(ctx, "caddy", "reload", "--config", panelCaddyfilePath(), "--adapter", "caddyfile", "--address", panelAdminAddress)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("panel reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func panelDir() string          { return filepath.Join(filepath.Dir(settingsPath), "panel") }
func panelAccessPath() string   { return filepath.Join(panelDir(), "access.json") }
func panelListenerPath() string { return filepath.Join(panelDir(), "listener.conf") }

func defaultPanelAccess() panelAccess {
	return panelAccess{Mode: "https", HTTPBind: "0.0.0.0", HTTPPort: 8888, HTTPSBind: "0.0.0.0", HTTPSPort: 8443}
}
func validatePanelAccess(c panelAccess) error {
	if c.Mode != "http" && c.Mode != "https" && c.Mode != "mixed" {
		return errors.New("模式必须是 http、https 或 mixed")
	}
	for _, b := range []string{c.HTTPBind, c.HTTPSBind} {
		if net.ParseIP(b) == nil {
			return errors.New("绑定地址必须是 IP，例如 127.0.0.1、0.0.0.0 或 ::")
		}
	}
	for _, p := range []int{c.HTTPPort, c.HTTPSPort} {
		if p < 1024 || p > 65535 || p == 9001 || p == 9002 || p == 9003 || p == 2019 {
			return errors.New("后台端口须为 1024–65535，且不能使用内部 API 端口 2019、9001–9003")
		}
	}
	if c.Mode == "mixed" && c.HTTPPort == c.HTTPSPort {
		return errors.New("HTTP 与 HTTPS 必须使用不同端口")
	}
	if c.CertificateID < 0 {
		return errors.New("证书 ID 无效")
	}
	if len(c.Host) > 253 || strings.ContainsAny(c.Host, "\"/ :{};\t\r\n") && net.ParseIP(c.Host) == nil {
		return errors.New("访问名称须为单个域名或 IP，不含协议、端口或通配符")
	}
	if c.Host != "" && net.ParseIP(c.Host) == nil {
		for _, label := range strings.Split(c.Host, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("访问域名无效")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return errors.New("访问域名须为 ASCII 域名或 IP")
				}
			}
		}
	}
	return nil
}

// Environment seeds only the first configuration. A separate explicit recovery
// switch overrides it without overwriting persisted preferences.
func initializePanelAccess() error {
	panelAccessMu.Lock()
	defer panelAccessMu.Unlock()
	if err := os.MkdirAll(panelDir(), 0700); err != nil {
		return err
	}
	_, err := os.Stat(panelAccessPath())
	if errors.Is(err, os.ErrNotExist) {
		c := defaultPanelAccess()
		if _, err := os.Stat(filepath.Join(filepath.Dir(settingsPath), passwordHashFile)); err == nil {
			c.Mode = "http"
		}
		for key, dst := range map[string]*string{"CADDY_UI_ADMIN_MODE": &c.Mode, "CADDY_UI_HTTP_BIND": &c.HTTPBind, "CADDY_UI_HTTPS_BIND": &c.HTTPSBind, "CADDY_UI_TLS_HOST": &c.Host} {
			if s := strings.TrimSpace(os.Getenv(key)); s != "" {
				*dst = s
			}
		}
		for key, dst := range map[string]*int{"CADDY_UI_HTTP_PORT": &c.HTTPPort, "CADDY_UI_HTTPS_PORT": &c.HTTPSPort} {
			if s := os.Getenv(key); s != "" {
				n, e := strconv.Atoi(s)
				if e != nil {
					return fmt.Errorf("%s: %w", key, e)
				}
				*dst = n
			}
		}
		if err := validatePanelAccess(c); err != nil {
			return err
		}
		if err := savePanelAccess(c); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	c, err := loadPanelAccess()
	if err != nil {
		return err
	}
	c = effectivePanelAccess(c)
	conf, _, _, err := renderPanelAccess(c, false)
	if err != nil {
		return err
	}
	if err := writePanelSecret(panelListenerPath(), conf); err != nil {
		return err
	}
	return writePanelSecret(panelCaddyfilePath(), renderPanelCaddyfile())
}
func loadPanelAccess() (panelAccess, error) {
	c, err := readPanelAccess()
	if err != nil && panelRecovery() {
		return defaultPanelAccess(), nil
	}
	return c, err
}

func readPanelAccess() (panelAccess, error) {
	c := defaultPanelAccess()
	b, err := os.ReadFile(panelAccessPath())
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	return c, validatePanelAccess(c)
}
func savePanelAccess(c panelAccess) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writePanelSecret(panelAccessPath(), b)
}
func panelRecovery() bool { return os.Getenv("CADDY_UI_RECOVERY_HTTP") == "1" }
func effectivePanelAccess(c panelAccess) panelAccess {
	if panelRecovery() {
		c.Mode = "http"
		c.HTTPBind = "127.0.0.1"
		c.HTTPPort = 8888
	}
	return c
}

func panelCertificatePair(certFile, keyFile, host string) ([]byte, []byte, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, nil, err
	}
	if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, nil, nil, errors.New("证书未生效或已过期")
	}
	if host != "" {
		if err = leaf.VerifyHostname(host); err != nil {
			return nil, nil, nil, err
		}
	}
	return certPEM, keyPEM, leaf, nil
}

// Content-addressed snapshots keep Caddy reloads atomic even when the selected
// managed certificate is concurrently renewed or deleted.
func storePanelPair(certPEM, keyPEM []byte) (string, string, error) {
	sum := sha256.Sum256(append(append([]byte{}, certPEM...), keyPEM...))
	dir := filepath.Join(panelDir(), "certificates", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	storedCert, certErr := os.ReadFile(certFile)
	storedKey, keyErr := os.ReadFile(keyFile)
	if certErr == nil && keyErr == nil && bytes.Equal(storedCert, certPEM) && bytes.Equal(storedKey, keyPEM) {
		return certFile, keyFile, nil
	}
	if err := writePanelSecret(certFile, certPEM); err != nil {
		return "", "", err
	}
	if err := writePanelSecret(keyFile, keyPEM); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func localPanelPair(host string) (string, string, error) {
	if host == "" {
		host = "localhost"
	}
	// Persist a local CA, and renew its leaf automatically. Never request ACME
	// certificates for the management endpoint merely because it was enabled.
	caCertFile, caKeyFile := filepath.Join(panelDir(), "root.crt"), filepath.Join(panelDir(), "root.key")
	var ca *x509.Certificate
	var caKey *ecdsa.PrivateKey
	certBytes, certErr := os.ReadFile(caCertFile)
	keyBytes, keyErr := os.ReadFile(caKeyFile)
	if certErr == nil && keyErr == nil {
		cb, _ := pem.Decode(certBytes)
		kb, _ := pem.Decode(keyBytes)
		if cb != nil && kb != nil {
			ca, _ = x509.ParseCertificate(cb.Bytes)
			k, _ := x509.ParsePKCS8PrivateKey(kb.Bytes)
			caKey, _ = k.(*ecdsa.PrivateKey)
		}
	}
	if ca == nil || caKey == nil || time.Until(ca.NotAfter) < 366*24*time.Hour || !caKey.PublicKey.Equal(ca.PublicKey) {
		var err error
		caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", "", err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return "", "", err
		}
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Caddy UI local management CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
		if err != nil {
			return "", "", err
		}
		ca, _ = x509.ParseCertificate(der)
		keyDER, _ := x509.MarshalPKCS8PrivateKey(caKey)
		certBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := writePanelSecret(caCertFile, certBytes); err != nil {
			return "", "", err
		}
		if err := writePanelSecret(caKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
			return "", "", err
		}
	}
	leafCert, leafKey := filepath.Join(panelDir(), "local.crt"), filepath.Join(panelDir(), "local.key")
	cp, kp, leaf, err := panelCertificatePair(leafCert, leafKey, host)
	if err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && leaf.CheckSignatureFrom(ca) == nil {
		return storePanelPair(cp, kp)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else if host != "localhost" {
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	cp = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), certBytes...)
	kp = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	if err := writePanelSecret(leafCert, cp); err != nil {
		return "", "", err
	}
	if err := writePanelSecret(leafKey, kp); err != nil {
		return "", "", err
	}
	return storePanelPair(cp, kp)
}

func selectedPanelPair(c panelAccess) (string, string, error) {
	cert, ok := npmCertificateByID(c.CertificateID)
	if !ok {
		return "", "", errors.New("引用证书不存在")
	}
	for _, rec := range mustLoadCustomCertRecords() {
		if rec.ID == c.CertificateID {
			cp, kp, _, err := panelCertificatePair(rec.CertFile, rec.KeyFile, "")
			if err != nil {
				return "", "", err
			}
			if chain, err := os.ReadFile(filepath.Join(filepath.Dir(rec.CertFile), "intermediate.pem")); err == nil {
				cp = append(append(cp, '\n'), chain...)
			}
			return storePanelPair(cp, kp)
		}
	}
	allowed := map[string]bool{}
	for _, d := range cert.DomainNames {
		allowed[strings.ToLower(certFolderName(d))] = true
	}
	var best *x509.Certificate
	var cp, kp []byte
	_ = filepath.Walk(caddyCertsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".crt") || !allowed[strings.ToLower(filepath.Base(filepath.Dir(path)))] {
			return nil
		}
		cb, kb, leaf, e := panelCertificatePair(path, strings.TrimSuffix(path, ".crt")+".key", "")
		if e == nil && (best == nil || leaf.NotAfter.After(best.NotAfter)) {
			best = leaf
			cp = cb
			kp = kb
		}
		return nil
	})
	if best == nil {
		return "", "", errors.New("引用证书文件不可用或已过期")
	}
	return storePanelPair(cp, kp)
}

func renderPanelAccess(c panelAccess, strict bool) ([]byte, string, string, error) {
	if err := validatePanelAccess(c); err != nil {
		return nil, "", "", err
	}
	sites, err := readAllSites()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", "", err
	}
	for _, site := range sites {
		if err := checkSitePanelPorts(site, c); err != nil {
			return nil, "", "", err
		}
	}
	var b strings.Builder
	source, warning := "none", ""
	route := `
    header X-Frame-Options DENY
    handle_path /api/* {
        reverse_proxy 127.0.0.1:9001 {
            header_up X-Forwarded-Proto {http.request.scheme}
        }
    }
    handle {
        root * /srv/ui
        try_files {path} /index.html
        file_server
    }
}

`
	if c.Mode != "https" {
		fmt.Fprintf(&b, "http://:%d {\n    bind %s\n", c.HTTPPort, c.HTTPBind)
		b.WriteString(route)
	}
	if c.Mode != "http" {
		cf, kf, err := localPanelPair(c.Host)
		if err != nil {
			return nil, "", "", err
		}
		source = "internal"
		if c.CertificateID > 0 {
			sc, sk, e := selectedPanelPair(c)
			if e != nil {
				if strict {
					return nil, "", "", e
				}
				warning = "引用证书不可用，已回退默认内部证书：" + e.Error()
			} else {
				cf, kf = sc, sk
				source = "selected"
				if c.Host != "" {
					if _, _, _, e := panelCertificatePair(cf, kf, c.Host); e != nil {
						warning = "引用证书与访问名称不匹配；已使用该证书，但浏览器访问时可能报告名称不匹配"
					}
				}
			}
		}
		fmt.Fprintf(&b, "https://:%d {\n    bind %s\n    tls %q %q\n", c.HTTPSPort, c.HTTPSBind, filepath.ToSlash(cf), filepath.ToSlash(kf))
		b.WriteString(route)
	}
	return []byte(b.String()), source, warning, nil
}

func panelUsesPort(c panelAccess, port int) bool {
	return (c.Mode != "https" && c.HTTPPort == port) || (c.Mode != "http" && c.HTTPSPort == port)
}

func checkSitePanelPorts(s Site, c panelAccess) error {
	if s.Disabled {
		return nil
	}
	for _, domain := range splitDomains(s.Domain) {
		_, port, explicit := splitHostListenPort(domain)
		if explicit && panelUsesPort(c, port) {
			return fmt.Errorf("端口 %d 已用于管理后台，不能与业务站点 %s 共用", port, s.Name)
		}
	}
	return nil
}

func commitPanelAccess(c panelAccess, strict bool) error {
	conf, _, _, err := renderPanelAccess(effectivePanelAccess(c), strict)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(panelListenerPath())
	if err != nil {
		return err
	}
	if err = writePanelSecret(panelListenerPath(), conf); err != nil {
		return err
	}
	rollback := func() {
		_ = writePanelSecret(panelListenerPath(), old)
		if e := panelReload(); e != nil {
			log.Printf("panel rollback reload: %v", e)
		}
	}
	if err = panelReload(); err != nil {
		rollback()
		return err
	}
	if err = savePanelAccess(c); err != nil {
		rollback()
		return err
	}
	return nil
}

func panelAccessHandler(w http.ResponseWriter, r *http.Request) {
	panelAccessMu.Lock()
	defer panelAccessMu.Unlock()
	switch r.Method {
	case http.MethodGet:
		c, err := loadPanelAccess()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_, src, warning, err := renderPanelAccess(effectivePanelAccess(c), false)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, 200, panelAccessStatus{c, warning, src, panelRecovery()})
	case http.MethodPut:
		if panelRecovery() {
			http.Error(w, "救援模式已启用；请先移除 CADDY_UI_RECOVERY_HTTP 并重建容器", 409)
			return
		}
		var c panelAccess
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			http.Error(w, "配置格式无效", 400)
			return
		}
		c.Host = strings.TrimSpace(c.Host)
		if err := commitPanelAccess(c, true); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_, source, warning, _ := renderPanelAccess(effectivePanelAccess(c), false)
		writeJSON(w, 200, panelAccessStatus{c, warning, source, panelRecovery()})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

// Called before destructive deletion, while files still exist. A reload failure
// aborts deletion. Missing panel config means a legacy test/tool, not a reference.
func detachPanelCertificate(id int, domain string) error {
	panelAccessMu.Lock()
	defer panelAccessMu.Unlock()
	c, err := loadPanelAccess()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if c.CertificateID == 0 {
		return nil
	}
	matches := id > 0 && c.CertificateID == id
	if domain != "" {
		if cert, ok := npmCertificateByID(c.CertificateID); ok {
			for _, d := range cert.DomainNames {
				if strings.EqualFold(d, domain) {
					matches = true
				}
			}
		}
	}
	if !matches {
		return nil
	}
	c.CertificateID = 0
	return commitPanelAccess(c, false)
}

func refreshPanelAccess() error {
	panelAccessMu.Lock()
	defer panelAccessMu.Unlock()
	c, err := loadPanelAccess()
	if err != nil {
		return err
	}
	conf, _, warning, err := renderPanelAccess(effectivePanelAccess(c), false)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(panelListenerPath())
	if err != nil {
		return err
	}
	if bytes.Equal(conf, old) {
		return nil
	}
	if err = writePanelSecret(panelListenerPath(), conf); err != nil {
		return err
	}
	if err = panelReload(); err != nil {
		_ = writePanelSecret(panelListenerPath(), old)
		return err
	}
	if warning != "" {
		log.Print(warning)
	}
	return nil
}
func runPanelAccessLoop() {
	for {
		// Explicit panel changes reload immediately; only out-of-band renewals need polling.
		time.Sleep(2 * time.Minute)
		if err := refreshPanelAccess(); err != nil {
			log.Printf("panel refresh: %v", err)
		}
	}
}

// Probe the actual management listener, pinning the locally stored certificate
// trust material instead of disabling TLS verification.
func checkPanelHealth() error {
	c, err := loadPanelAccess()
	if err != nil {
		return err
	}
	c = effectivePanelAccess(c)
	if c.Mode != "https" {
		if err := checkPanelEndpoint(c, false); err != nil {
			return err
		}
	}
	if c.Mode != "http" {
		return checkPanelEndpoint(c, true)
	}
	return nil
}

func checkPanelEndpoint(c panelAccess, secure bool) error {
	scheme, bind, port := "http", c.HTTPBind, c.HTTPPort
	transport := &http.Transport{}
	if secure {
		scheme, bind, port = "https", c.HTTPSBind, c.HTTPSPort
		conf, err := os.ReadFile(panelListenerPath())
		if err != nil {
			return err
		}
		var certPath string
		for _, line := range strings.Split(string(conf), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "tls ") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					certPath, _ = strconv.Unquote(fields[1])
				}
			}
		}
		cp, err := os.ReadFile(certPath)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cp) {
			return errors.New("invalid health certificate")
		}
		block, _ := pem.Decode(cp)
		if block == nil {
			return errors.New("invalid health certificate PEM")
		}
		expected, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		// The configured access name is optional and may deliberately differ.
		// Pin the exact configured leaf AND validate its chain/time/EKU instead
		// of using hostname validation for this local process-health probe.
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: c.Host,
			InsecureSkipVerify: true, // verified below; not an unverified TLS client
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, expected.Raw) {
					return errors.New("panel health certificate does not match configured certificate")
				}
				intermediates := x509.NewCertPool()
				for _, cert := range cs.PeerCertificates[1:] {
					intermediates.AddCert(cert)
				}
				_, err := expected.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates})
				return err
			},
		}
	}
	if bind == "0.0.0.0" {
		bind = "127.0.0.1"
	}
	if bind == "::" {
		bind = "::1"
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	defer transport.CloseIdleConnections()
	resp, err := client.Get(scheme + "://" + net.JoinHostPort(bind, strconv.Itoa(port)) + "/api/auth/session")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("panel health HTTP %d", resp.StatusCode)
	}
	return nil
}
