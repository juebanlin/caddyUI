package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// A site edit may also change shared wildcard routes and global directives.
// Serialize the check and commit so two saves cannot claim the same address.
var siteChangeMu sync.Mutex

func removeSiteConfig(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func backupSiteFile(path string) (fileBackup, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		err = nil
	}
	return fileBackup{path: path, data: data}, err
}

// A certificate-only request creates a 404 site until a TLS site takes over.
// Keep the issuer and credential metadata. Never touch Caddy's certificate store.
func syncManagedPlaceholders() ([]fileBackup, error) {
	sites, err := readAllSites()
	if err != nil {
		return nil, err
	}
	covered := make(map[string]bool)
	for _, site := range sites {
		if site.Disabled || site.NoTLS {
			continue
		}
		for _, d := range splitDomains(site.Domain) {
			covered[certDomainKey(d)] = true
		}
		for _, d := range renderedWildcardDomainsForSite(site) {
			covered[certDomainKey(d)] = true
		}
	}
	if len(covered) == 0 {
		return nil, nil
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return nil, err
	}
	var backups []fileBackup
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), managedCertPrefix) || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		path := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return backups, err
		}
		var meta placeholderMeta
		if json.Unmarshal(data, &meta) != nil || !covered[certDomainKey(meta.Domain)] {
			continue
		}
		conf, err := backupSiteFile(strings.TrimSuffix(path, metaSuffix) + confSuffix)
		if err != nil {
			return backups, err
		}
		if !meta.Disabled {
			meta.Disabled = true
			backups = append(backups, fileBackup{path: path, data: data})
			if err := saveJSONFile(path, meta); err != nil {
				return backups, err
			}
		}
		if conf.data != nil {
			backups = append(backups, conf)
			if err := removeSiteConfig(conf.path); err != nil {
				return backups, err
			}
		}
	}
	return backups, nil
}

// A nil next deletes the site. All callers regenerate grouped routes before
// validation, including deletion of the last member of a wildcard group.
func commitSiteChange(name string, next *Site, creds []Credential) error {
	siteChangeMu.Lock()
	defer siteChangeMu.Unlock()
	if next != nil {
		if err := checkDomainConflict(*next); err != nil {
			return err
		}
	}
	var files []fileBackup
	for _, suffix := range []string{metaSuffix, confSuffix} {
		backup, err := backupSiteFile(filepath.Join(sitesDir, name+suffix))
		if err != nil {
			return err
		}
		files = append(files, backup)
	}
	rollbackChange := func(cause error) error {
		restoreBackups(files)
		return errors.Join(cause, renderAllSiteConfs(creds), syncTrustedProxiesConf())
	}
	if next == nil {
		for _, f := range files {
			if err := removeSiteConfig(f.path); err != nil {
				return rollbackChange(err)
			}
		}
	} else if err := saveJSONFile(files[0].path, *next); err != nil {
		return rollbackChange(err)
	}
	if err := renderAndReloadSites(creds); err != nil {
		return rollbackChange(err)
	}
	return nil
}

func renderAndReloadSites(creds []Credential) (err error) {
	backups, err := syncManagedPlaceholders()
	defer func() {
		if err != nil {
			restoreBackups(backups)
		}
	}()
	if err != nil {
		return err
	}
	if err = renderAllSiteConfs(creds); err != nil {
		return err
	}
	if err = syncTrustedProxiesConf(); err != nil {
		return err
	}
	if err = validateAndReloadCaddy(); err != nil {
		return fmt.Errorf("reload failed: %w", err)
	}
	return nil
}
