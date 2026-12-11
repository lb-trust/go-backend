package soc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func (b *Backend) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", dashboardHandler())
	mux.Handle("GET /events", dashboardHandler())
	mux.Handle("GET /security-agents", dashboardHandler())
	mux.Handle("GET /accounts", dashboardHandler())
	mux.Handle("GET /settings", dashboardHandler())
	mux.Handle("GET /ai-settings", dashboardHandler())
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/setup/status", b.setupStatusHandler)
	mux.HandleFunc("POST /api/setup/admin", b.setupAdminHandler)
	mux.HandleFunc("POST /api/auth/login", b.loginHandler)
	mux.HandleFunc("POST /api/auth/logout", b.logoutHandler)
	mux.Handle("GET /api/auth/me", b.authenticate(http.HandlerFunc(b.currentAccountHandler)))
	mux.Handle("GET /api/admin/accounts", b.authenticateAdminRequest(http.HandlerFunc(b.accountsHandler)))
	mux.Handle("POST /api/admin/accounts", b.authenticateAdminRequest(http.HandlerFunc(b.accountsHandler)))
	mux.Handle("DELETE /api/admin/accounts/{username}", b.authenticateAdminRequest(http.HandlerFunc(b.deleteAccountHandler)))
	mux.Handle("PATCH /api/admin/password", b.authenticateAdminRequest(http.HandlerFunc(b.changePasswordHandler)))
	mux.Handle("GET /api/admin/wazuh", b.authenticateAdminRequest(http.HandlerFunc(b.wazuhConfigurationHandler)))
	mux.Handle("PUT /api/admin/wazuh", b.authenticateAdminRequest(http.HandlerFunc(b.wazuhConfigurationHandler)))
	mux.Handle("DELETE /api/admin/wazuh", b.authenticateAdminRequest(http.HandlerFunc(b.clearWazuhConfigurationHandler)))
	mux.Handle("DELETE /api/admin/alerts", b.authenticateAdminRequest(http.HandlerFunc(b.clearAllAlertsHandler)))
	mux.Handle("GET /api/dashboard", b.authenticate(http.HandlerFunc(b.dashboardHandler)))
	mux.Handle("GET /api/control/ai", b.authenticate(http.HandlerFunc(b.aiControlHandler)))
	mux.Handle("GET /api/wazuh/status", b.authenticate(http.HandlerFunc(b.wazuhStatusHandler)))
	mux.Handle("GET /api/vulnerabilities/agents", b.authenticate(http.HandlerFunc(b.vulnerabilityAgentsHandler)))
	mux.Handle("GET /api/vulnerabilities", b.authenticate(http.HandlerFunc(b.vulnerabilitiesHandler)))
	mux.Handle("PATCH /api/control/ai", b.authenticateAdminRequest(http.HandlerFunc(b.setAIControlHandler)))
	mux.Handle("GET /api/admin/ai-settings", b.authenticateAdminRequest(http.HandlerFunc(b.aiSettingsHandler)))
	mux.Handle("PUT /api/admin/ai-settings", b.authenticateAdminRequest(http.HandlerFunc(b.aiSettingsHandler)))
	mux.Handle("POST /api/incidents/{id}/queue", b.authenticateAdminRequest(http.HandlerFunc(b.queueIncidentHandler)))
	mux.Handle("DELETE /api/incidents/{id}/queue", b.authenticateAdminRequest(http.HandlerFunc(b.removeQueuedIncidentHandler)))
	mux.Handle("GET /api/clients", b.authenticate(http.HandlerFunc(b.listClientsHandler)))
	mux.Handle("GET /api/alerts", b.authenticate(http.HandlerFunc(b.listAlertsHandler)))
	mux.Handle("GET /api/alerts/{id}", b.authenticate(http.HandlerFunc(b.getAlertHandler)))
	mux.Handle("POST /api/alerts", b.authenticate(http.HandlerFunc(b.ingestAlertHandler)))
	mux.Handle("GET /api/incidents", b.authenticate(http.HandlerFunc(b.listIncidentsHandler)))
	mux.Handle("GET /api/incidents/{id}", b.authenticate(http.HandlerFunc(b.getIncidentHandler)))
	mux.Handle("PATCH /api/incidents/{id}", b.authenticateAdminRequest(http.HandlerFunc(b.updateIncidentHandler)))
	mux.Handle("DELETE /api/incidents/{id}", b.authenticateAdminRequest(http.HandlerFunc(b.deleteIncidentHandler)))
	mux.Handle("POST /api/incidents/{id}/analyze", b.authenticateAdminRequest(http.HandlerFunc(b.analyzeIncidentHandler)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("requête HTTP interrompue: %v", recovered)
				writeError(w, http.StatusInternalServerError, "erreur interne")
			}
		}()
		mux.ServeHTTP(w, r)
	})
}

func (b *Backend) aiSettingsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings, err := b.AISettings(r.Context())
		if err != nil {
			writeInternalError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, settings)
		return
	}
	var payload struct {
		Provider        string `json:"provider"`
		BaseURL         string `json:"base_url"`
		Model           string `json:"model"`
		IntervalSeconds int    `json:"interval_seconds"`
		APIKey          string `json:"api_key"`
		ClearAPIKey     bool   `json:"clear_api_key"`
	}
	if err := decodeBody(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	settings := AISettings{
		Provider: payload.Provider, BaseURL: payload.BaseURL, Model: payload.Model,
		IntervalSeconds: payload.IntervalSeconds, apiKey: payload.APIKey,
	}
	if err := b.SetAISettings(r.Context(), settings, payload.ClearAPIKey); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := b.AISettings(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (b *Backend) aiControlHandler(w http.ResponseWriter, r *http.Request) {
	control, err := b.AIControl(r.Context(), tenantFromContext(r.Context()))
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, control)
}

func (b *Backend) setAIControlHandler(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeBody(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.Enabled == nil {
		writeError(w, http.StatusBadRequest, "le champ enabled est obligatoire")
		return
	}
	if err := b.SetAIEnabled(r.Context(), *payload.Enabled); err != nil {
		writeInternalError(w, err)
		return
	}
	control, err := b.AIControl(r.Context(), tenantFromContext(r.Context()))
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, control)
}

func (b *Backend) queueIncidentHandler(w http.ResponseWriter, r *http.Request) {
	tenantID := tenantFromContext(r.Context())
	err := b.QueueIncidentAnalysis(r.Context(), tenantID, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "incident introuvable")
		return
	}
	if errors.Is(err, errAIJobInProgress) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	control, err := b.AIControl(r.Context(), tenantID)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, control)
}

func (b *Backend) removeQueuedIncidentHandler(w http.ResponseWriter, r *http.Request) {
	tenantID := tenantFromContext(r.Context())
	err := b.RemoveQueuedIncidentAnalysis(r.Context(), tenantID, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "traitement introuvable")
		return
	}
	if errors.Is(err, errAIJobInProgress) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, errAIJobNotRemovable) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *Backend) listClientsHandler(w http.ResponseWriter, r *http.Request) {
	groups, err := b.ListAgentGroups(r.Context(), tenantFromContext(r.Context()))
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, groups)
}

func (b *Backend) wazuhStatusHandler(w http.ResponseWriter, r *http.Request) {
	tenantID := tenantFromContext(r.Context())
	statuses := b.WazuhStatus(tenantID)
	storage, err := b.DatabaseStorage()
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": len(statuses) > 0,
		"sources":    statuses,
		"database":   storage,
	})
}

func (b *Backend) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if session, ok := b.sessionForToken(token); ok {
			ctx := context.WithValue(r.Context(), tenantContextKey{}, session.TenantID)
			ctx = setAdminIdentity(ctx, session.Username, session.Role)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		tenantID, ok := b.TenantForToken(token)
		if !ok {
			writeError(w, http.StatusUnauthorized, "jeton API invalide")
			return
		}
		ctx := context.WithValue(r.Context(), tenantContextKey{}, tenantID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type tenantContextKey struct{}

func tenantFromContext(ctx context.Context) string {
	tenantID, _ := ctx.Value(tenantContextKey{}).(string)
	return tenantID
}

func (b *Backend) dashboardHandler(w http.ResponseWriter, r *http.Request) {
	result, err := b.Dashboard(r.Context(), tenantFromContext(r.Context()))
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (b *Backend) listAlertsHandler(w http.ResponseWriter, r *http.Request) {
	limit, err := queryLimit(r, 100, 500)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var since time.Time
	if value := r.URL.Query().Get("since"); value != "" {
		since, err = time.Parse(time.RFC3339, value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since doit être une date RFC3339")
			return
		}
	}
	alerts, err := b.ListAlerts(r.Context(), tenantFromContext(r.Context()), limit, since)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, alerts)
}

func (b *Backend) getAlertHandler(w http.ResponseWriter, r *http.Request) {
	alert, err := b.loadAlert(r.Context(), b.db, tenantFromContext(r.Context()), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "alerte introuvable")
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, alert)
}

func (b *Backend) clearAllAlertsHandler(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := decodeBody(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.CurrentPassword == "" {
		writeError(w, http.StatusBadRequest, "le mot de passe administrateur est obligatoire")
		return
	}
	identity := r.Context().Value(adminIdentityContextKey{}).(adminIdentity)
	valid, err := b.verifyAdminPassword(r.Context(), identity.Username, payload.CurrentPassword)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	if !valid {
		writeError(w, http.StatusForbidden, "mot de passe administrateur incorrect")
		return
	}
	if err := b.ClearAllAlerts(r.Context()); err != nil {
		writeInternalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *Backend) ingestAlertHandler(w http.ResponseWriter, r *http.Request) {
	var raw map[string]any
	if err := decodeBody(w, r, &raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	alert, inserted, err := b.IngestAlert(r.Context(), tenantFromContext(r.Context()), raw)
	if err != nil {
		var validationErr *invalidAlertError
		if errors.As(err, &validationErr) {
			writeError(w, http.StatusBadRequest, validationErr.Error())
		} else {
			writeInternalError(w, err)
		}
		return
	}
	status := http.StatusCreated
	if !inserted {
		status = http.StatusOK
	}
	writeJSON(w, status, alert)
}

func (b *Backend) listIncidentsHandler(w http.ResponseWriter, r *http.Request) {
	limit, err := queryLimit(r, 50, 500)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := queryOffset(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	query := r.URL.Query()
	filters := IncidentListFilters{
		Status:       query.Get("status"),
		Severity:     query.Get("severity"),
		Search:       strings.TrimSpace(query.Get("q")),
		FilterGroups: query.Get("group_filter") == "true",
	}
	if filters.Status != "" && !isIncidentStatus(filters.Status) {
		writeError(w, http.StatusBadRequest, "status invalide")
		return
	}
	if filters.Severity != "" && !isIncidentSeverity(filters.Severity) {
		writeError(w, http.StatusBadRequest, "sévérité invalide")
		return
	}
	if utf8.RuneCountInString(filters.Search) > 128 {
		writeError(w, http.StatusBadRequest, "la recherche ne peut pas dépasser 128 caractères")
		return
	}
	filters.Groups = uniqueNonEmpty(query["group"])
	if len(filters.Groups) > 100 {
		writeError(w, http.StatusBadRequest, "trop de groupes sélectionnés")
		return
	}
	if raw := query.Get("min_level"); raw != "" {
		level, err := strconv.Atoi(raw)
		if err != nil || level < 0 || level > 15 {
			writeError(w, http.StatusBadRequest, "min_level doit être compris entre 0 et 15")
			return
		}
		filters.MinLevel = &level
	}
	filters.From, err = parseIncidentDate(query.Get("from"), "from")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	to, err := parseIncidentDate(query.Get("to"), "to")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if to != nil {
		endExclusive := to.AddDate(0, 0, 1)
		filters.To = &endExclusive
	}
	if filters.From != nil && filters.To != nil && !filters.From.Before(*filters.To) {
		writeError(w, http.StatusBadRequest, "la date de début doit précéder la date de fin")
		return
	}
	page, err := b.ListIncidentsPage(
		r.Context(), tenantFromContext(r.Context()), filters, limit, offset,
	)
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (b *Backend) getIncidentHandler(w http.ResponseWriter, r *http.Request) {
	incident, err := b.GetIncident(r.Context(), tenantFromContext(r.Context()), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "incident introuvable")
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, incident)
}

func (b *Backend) updateIncidentHandler(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Status   string `json:"status"`
		Feedback string `json:"feedback"`
	}
	if err := decodeBody(w, r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.Status == "" && payload.Feedback == "" {
		writeError(w, http.StatusBadRequest, "fournissez status et/ou feedback")
		return
	}
	incident, err := b.UpdateIncident(r.Context(), tenantFromContext(r.Context()),
		r.PathValue("id"), payload.Status, payload.Feedback)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "incident introuvable")
		return
	}
	if errors.Is(err, errInvalidIncidentStatus) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, incident)
}

func (b *Backend) deleteIncidentHandler(w http.ResponseWriter, r *http.Request) {
	err := b.DeleteIncident(r.Context(), tenantFromContext(r.Context()), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "incident introuvable")
		return
	}
	if errors.Is(err, errAIJobInProgress) {
		writeError(w, http.StatusConflict, "impossible de supprimer un incident pendant son analyse IA")
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *Backend) analyzeIncidentHandler(w http.ResponseWriter, r *http.Request) {
	enabled, err := b.AIEnabled(r.Context())
	if err != nil {
		writeInternalError(w, err)
		return
	}
	if !enabled {
		writeError(w, http.StatusConflict, "l'analyse IA est en pause")
		return
	}
	incident, err := b.GetIncident(r.Context(), tenantFromContext(r.Context()), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "incident introuvable")
		return
	}
	if err != nil {
		writeInternalError(w, err)
		return
	}
	analysis, err := b.analyzeIncident(r.Context(), incident)
	if err != nil {
		log.Printf("analyse Ollama échouée pour l'incident %s: %v", incident.ID, err)
		writeError(w, http.StatusBadGateway, "service d'analyse indisponible")
		return
	}
	if err := b.saveAnalysis(r.Context(), incident.TenantID, incident.ID, analysis); err != nil {
		writeInternalError(w, err)
		return
	}
	incident.Analysis = analysis
	writeJSON(w, http.StatusOK, map[string]any{"incident": incident, "analysis": analysis})
}

func (b *Backend) saveAnalysis(ctx context.Context, tenantID, incidentID, analysis string) error {
	result, err := b.db.ExecContext(ctx,
		`UPDATE incidents SET analysis = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
		analysis, formatDatabaseTime(time.Now()), tenantID, incidentID)
	if err != nil {
		return fmt.Errorf("enregistrer l'analyse de l'incident: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("vérifier l'enregistrement de l'analyse: %w", err)
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (b *Backend) analyzeIncident(ctx context.Context, incident Incident) (string, error) {
	settings, err := b.AISettings(ctx)
	if err != nil {
		return "", err
	}
	if settings.Provider == "api" {
		return b.callAIAPI(ctx, incident, settings)
	}
	return b.callOllamaAt(ctx, incident, settings.BaseURL, settings.Model)
}

func queryLimit(r *http.Request, fallback, maximum int) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return fallback, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 || limit > maximum {
		return 0, fmt.Errorf("limit doit être compris entre 1 et %d", maximum)
	}
	return limit, nil
}

func queryOffset(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("offset")
	if raw == "" {
		return 0, nil
	}
	offset, err := strconv.Atoi(raw)
	if err != nil || offset < 0 || offset > 10_000_000 {
		return 0, errors.New("offset doit être compris entre 0 et 10000000")
	}
	return offset, nil
}

func parseIncidentDate(raw, field string) (*time.Time, error) {
	if raw == "" {
		return nil, nil
	}
	value, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return nil, fmt.Errorf("%s doit être au format AAAA-MM-JJ", field)
	}
	return &value, nil
}

func uniqueNonEmpty(values []string) []string {
	unique := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func isIncidentSeverity(severity string) bool {
	return severity == "critical" || severity == "high" ||
		severity == "medium" || severity == "low"
}

func decodeBody(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("le corps JSON est obligatoire")
		}
		return fmt.Errorf("corps JSON invalide: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("le corps doit contenir un seul document JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("encoder la réponse HTTP: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func isIncidentStatus(status string) bool {
	return status == "open" || status == "investigating" ||
		status == "resolved" || status == "false_positive"
}

func writeInternalError(w http.ResponseWriter, err error) {
	log.Printf("erreur API SOC: %v", err)
	writeError(w, http.StatusInternalServerError, "erreur interne")
}
