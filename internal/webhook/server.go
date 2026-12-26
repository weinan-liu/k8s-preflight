package webhook

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/weinan-liu/k8s-preflight/internal/checker"
)

const maxAdmissionBodyBytes = 1 << 20 // 1 MiB DoS cap

// Config controls ValidatingAdmissionWebhook server behavior.
type Config struct {
	ListenAddr        string
	OpsAddr           string
	CertFile          string
	KeyFile           string
	CertReloadEvery   time.Duration
	InsecureHTTP      bool
	Strict            bool
	AuditOnly         bool
	ExemptNamespaces  []string
	Logger            *slog.Logger
	Metrics           *Metrics
}

// AdmissionReview mirrors admission.k8s.io/v1 AdmissionReview without pulling heavy k8s.io deps.
type AdmissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *AdmissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

// AdmissionRequest represents the relevant fields of admission.k8s.io/v1 AdmissionRequest.
type AdmissionRequest struct {
	UID       string          `json:"uid"`
	Kind      GroupVersionKind `json:"kind"`
	Namespace string          `json:"namespace"`
	Name      string          `json:"name"`
	Operation string          `json:"operation"`
	DryRun    *bool           `json:"dryRun,omitempty"`
	Object    json.RawMessage `json:"object"`
}

// GroupVersionKind identifies the Kubernetes resource type under review.
type GroupVersionKind struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

// AdmissionResponse represents admission.k8s.io/v1 AdmissionResponse.
type AdmissionResponse struct {
	UID      string          `json:"uid"`
	Allowed  bool            `json:"allowed"`
	Status   *ResponseStatus `json:"status,omitempty"`
	Warnings []string        `json:"warnings,omitempty"`
}

// ResponseStatus carries the human-readable denial reason shown by kubectl.
type ResponseStatus struct {
	Code    int32  `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// Handler implements http.Handler for Kubernetes ValidatingAdmissionWebhook calls.
type Handler struct {
	strict    bool
	auditOnly bool
	exempt    map[string]struct{}
	metrics   *Metrics
	logger    *slog.Logger
}

// NewHandler creates a ValidatingAdmissionWebhook HTTP handler.
func NewHandler(cfg Config) *Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}
	exempt := make(map[string]struct{}, len(cfg.ExemptNamespaces))
	for _, ns := range cfg.ExemptNamespaces {
		trimmed := strings.TrimSpace(ns)
		if trimmed != "" {
			exempt[trimmed] = struct{}{}
		}
	}
	return &Handler{
		strict:    cfg.Strict,
		auditOnly: cfg.AuditOnly,
		exempt:    exempt,
		metrics:   metrics,
		logger:    logger,
	}
}

// ServeHTTP validates admission.k8s.io/v1 AdmissionReview payloads.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdmissionBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	var review AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil {
		http.Error(w, fmt.Sprintf("invalid AdmissionReview JSON: %v", err), http.StatusBadRequest)
		return
	}
	if review.Request == nil || review.Request.UID == "" {
		http.Error(w, "AdmissionReview missing request or request.uid", http.StatusBadRequest)
		return
	}

	resp, decision := h.evaluate(review.Request)
	isDryRun := review.Request.DryRun != nil && *review.Request.DryRun
	if isDryRun {
		decision = "dry_run_" + decision
	}
	elapsed := time.Since(start).Seconds()
	kind := review.Request.Kind.Kind
	if kind == "" {
		kind = "Unknown"
	}
	h.metrics.ObserveRequest(decision, kind, elapsed)
	h.logger.Info("admission evaluated",
		"uid", review.Request.UID,
		"operation", review.Request.Operation,
		"kind", kind,
		"namespace", review.Request.Namespace,
		"name", review.Request.Name,
		"dry_run", isDryRun,
		"decision", decision,
		"warnings", len(resp.Warnings),
		"duration_ms", float64(time.Since(start).Microseconds())/1000.0,
	)

	apiVersion := review.APIVersion
	if apiVersion == "" {
		apiVersion = "admission.k8s.io/v1"
	}
	out := AdmissionReview{
		APIVersion: apiVersion,
		Kind:       "AdmissionReview",
		Response:   resp,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

func (h *Handler) evaluate(req *AdmissionRequest) (*AdmissionResponse, string) {
	// Defense-in-depth: never block exempt control-plane namespaces or delete operations.
	if req.Operation == "DELETE" {
		return &AdmissionResponse{UID: req.UID, Allowed: true}, "allow"
	}
	if _, ok := h.exempt[req.Namespace]; ok {
		return &AdmissionResponse{UID: req.UID, Allowed: true}, "allow_exempt"
	}
	if len(req.Object) == 0 {
		return &AdmissionResponse{UID: req.UID, Allowed: true}, "allow"
	}

	sum, err := checker.ScanBytes("admission", req.Object)
	if err != nil {
		return &AdmissionResponse{
			UID:     req.UID,
			Allowed: false,
			Status: &ResponseStatus{
				Code:    http.StatusBadRequest,
				Message: fmt.Sprintf("k8s-preflight could not inspect object: %v", err),
			},
		}, "deny_parse_error"
	}

	var blocking []string
	var warnings []string
	for _, f := range sum.Findings {
		h.metrics.ObserveViolation(f.RuleID, string(f.Severity))
		entry := fmt.Sprintf("[%s] %s (%s): %s", f.RuleID, f.Workload, f.Container, f.Message)
		if f.Severity == checker.SeverityError || (h.strict && f.Severity == checker.SeverityWarn) {
			blocking = append(blocking, entry)
		} else {
			warnings = append(warnings, entry)
		}
	}

	if len(blocking) == 0 {
		return &AdmissionResponse{
			UID:      req.UID,
			Allowed:  true,
			Warnings: warnings,
		}, "allow"
	}

	if h.auditOnly {
		allWarnings := append(blocking, warnings...)
		return &AdmissionResponse{
			UID:      req.UID,
			Allowed:  true,
			Warnings: allWarnings,
		}, "audit_allow"
	}

	msg := fmt.Sprintf("k8s-preflight denied %s/%s: %s",
		req.Kind.Kind, formatTarget(req.Namespace, req.Name), strings.Join(blocking, "; "))
	return &AdmissionResponse{
		UID:      req.UID,
		Allowed:  false,
		Warnings: warnings,
		Status: &ResponseStatus{
			Code:    http.StatusForbidden,
			Message: msg,
		},
	}, "deny"
}

func formatTarget(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "/" + name
}

// Run starts the webhook server (TLS or insecure HTTP) alongside the plain HTTP ops server
// (/healthz, /readyz, /metrics) and performs graceful shutdown when ctx is canceled.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = NewMetrics()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8443"
	}
	if cfg.OpsAddr == "" {
		cfg.OpsAddr = ":8080"
	}

	webhookMux := http.NewServeMux()
	webhookMux.Handle("/validate", NewHandler(cfg))

	opsMux := http.NewServeMux()
	opsMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	opsMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	opsMux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		cfg.Metrics.WritePrometheus(w)
	})

	webhookSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           webhookMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if !cfg.InsecureHTTP {
		reloader, err := NewCertReloader(cfg.CertFile, cfg.KeyFile, cfg.Metrics, cfg.Logger)
		if err != nil {
			return fmt.Errorf("init tls cert reloader: %w", err)
		}
		go reloader.Watch(ctx, cfg.CertReloadEvery)
		webhookSrv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		}
	}

	opsSrv := &http.Server{
		Addr:              cfg.OpsAddr,
		Handler:           opsMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		cfg.Logger.Info("starting ops server", "addr", cfg.OpsAddr)
		if err := opsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("ops server: %w", err)
		}
	}()

	go func() {
		cfg.Logger.Info("starting validating webhook server",
			"addr", cfg.ListenAddr,
			"tls", !cfg.InsecureHTTP,
			"strict", cfg.Strict,
			"audit_only", cfg.AuditOnly,
		)
		var err error
		if cfg.InsecureHTTP {
			err = webhookSrv.ListenAndServe()
		} else {
			err = webhookSrv.ListenAndServeTLS("", "")
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("webhook server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		cfg.Logger.Info("shutting down servers gracefully")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = webhookSrv.Shutdown(shutdownCtx)
		_ = opsSrv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		return err
	}
}
