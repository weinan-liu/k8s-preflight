package webhook

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// CertReloader loads a TLS certificate pair and hot-reloads it atomically when files rotate on disk
// (e.g., cert-manager or Kubernetes Secret volume projection updates) without restarting the server.
type CertReloader struct {
	certPath string
	keyPath  string
	metrics  *Metrics
	logger   *slog.Logger

	mu          sync.Mutex
	certModTime time.Time
	keyModTime  time.Time
	active      atomic.Pointer[tls.Certificate]
}

// NewCertReloader performs the initial TLS certificate load and fails fast if files are invalid.
func NewCertReloader(certPath, keyPath string, metrics *Metrics, logger *slog.Logger) (*CertReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &CertReloader{
		certPath: certPath,
		keyPath:  keyPath,
		metrics:  metrics,
		logger:   logger,
	}
	if err := r.reload(true); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate satisfies tls.Config.GetCertificate with lock-free atomic reads.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := r.active.Load()
	if cert == nil {
		return nil, fmt.Errorf("no TLS certificate loaded")
	}
	return cert, nil
}

// Watch polls certificate modification times until ctx is canceled.
func (r *CertReloader) Watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.reload(false); err != nil {
				r.logger.Error("tls certificate hot-reload failed; keeping previous certificate", "error", err)
			}
		}
	}
}

func (r *CertReloader) reload(force bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return fmt.Errorf("stat tls cert %q: %w", r.certPath, err)
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return fmt.Errorf("stat tls key %q: %w", r.keyPath, err)
	}

	if !force && certInfo.ModTime().Equal(r.certModTime) && keyInfo.ModTime().Equal(r.keyModTime) {
		return nil
	}

	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("load tls key pair: %w", err)
	}

	var expiryUnix int64
	if len(cert.Certificate) > 0 {
		if leaf, parseErr := x509.ParseCertificate(cert.Certificate[0]); parseErr == nil {
			cert.Leaf = leaf
			expiryUnix = leaf.NotAfter.Unix()
		}
	}

	r.active.Store(&cert)
	r.certModTime = certInfo.ModTime()
	r.keyModTime = keyInfo.ModTime()
	if r.metrics != nil {
		r.metrics.RecordCertReload(expiryUnix)
	}
	r.logger.Info("loaded tls certificate", "cert", r.certPath, "expires_unix", expiryUnix)
	return nil
}
