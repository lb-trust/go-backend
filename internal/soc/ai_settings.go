package soc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	defaultAIIntervalSeconds = 60
	minAIIntervalSeconds     = 5
	maxAIIntervalSeconds     = 3600
	aiAPIKeyCipherAAD        = "ai-api-key:v1"
)

type AISettings struct {
	Provider         string `json:"provider"`
	BaseURL          string `json:"base_url"`
	Model            string `json:"model"`
	IntervalSeconds  int    `json:"interval_seconds"`
	APIKeyConfigured bool   `json:"api_key_configured"`
	apiKey           string
}

type storedAISettings struct {
	Provider        string `json:"provider"`
	BaseURL         string `json:"base_url"`
	Model           string `json:"model"`
	IntervalSeconds int    `json:"interval_seconds"`
	APIKey          string `json:"api_key,omitempty"`
}

func (b *Backend) AISettings(ctx context.Context) (AISettings, error) {
	var raw string
	if err := b.db.QueryRowContext(ctx,
		`SELECT value FROM soc_settings WHERE key = 'ai_config'`).Scan(&raw); err != nil {
		return AISettings{}, fmt.Errorf("lire la configuration IA: %w", err)
	}
	var stored storedAISettings
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return AISettings{}, fmt.Errorf("décoder la configuration IA: %w", err)
	}
	settings := AISettings{
		Provider: stored.Provider, BaseURL: stored.BaseURL, Model: stored.Model,
		IntervalSeconds: stored.IntervalSeconds, APIKeyConfigured: stored.APIKey != "",
	}
	if stored.APIKey != "" {
		apiKey, err := b.decryptCredentialWithAAD(stored.APIKey, aiAPIKeyCipherAAD)
		if err != nil {
			return AISettings{}, fmt.Errorf("déchiffrer la clé API IA: %w", err)
		}
		settings.apiKey = apiKey
	}
	return settings, nil
}

func (b *Backend) SetAISettings(ctx context.Context, settings AISettings, clearAPIKey bool) error {
	settings.Provider = strings.TrimSpace(settings.Provider)
	settings.BaseURL = strings.TrimRight(strings.TrimSpace(settings.BaseURL), "/")
	settings.Model = strings.TrimSpace(settings.Model)
	settings.apiKey = strings.TrimSpace(settings.apiKey)
	if len(settings.apiKey) > 4096 {
		return errors.New("la clé API ne peut pas dépasser 4096 caractères")
	}
	if settings.Provider != "local" && settings.Provider != "api" {
		return errors.New("le fournisseur doit être « local » ou « api »")
	}
	if settings.Model == "" || utf8.RuneCountInString(settings.Model) > 128 {
		return errors.New("le modèle doit contenir entre 1 et 128 caractères")
	}
	if settings.IntervalSeconds < minAIIntervalSeconds || settings.IntervalSeconds > maxAIIntervalSeconds {
		return fmt.Errorf("l’intervalle doit être compris entre %d et %d secondes",
			minAIIntervalSeconds, maxAIIntervalSeconds)
	}
	if err := validateAIBaseURL(settings.BaseURL); err != nil {
		return err
	}

	current, err := b.AISettings(ctx)
	if err != nil {
		return err
	}
	apiKey := current.apiKey
	if clearAPIKey {
		apiKey = ""
	}
	if settings.apiKey != "" {
		if len(b.credentialKey) != 32 {
			return errCredentialKeyRequired
		}
		apiKey, err = b.encryptCredentialWithAAD(settings.apiKey, aiAPIKeyCipherAAD)
		if err != nil {
			return fmt.Errorf("chiffrer la clé API IA: %w", err)
		}
	} else if !clearAPIKey && current.apiKey != "" {
		var stored storedAISettings
		var raw string
		if err := b.db.QueryRowContext(ctx,
			`SELECT value FROM soc_settings WHERE key = 'ai_config'`).Scan(&raw); err != nil {
			return fmt.Errorf("lire la configuration IA existante: %w", err)
		}
		if err := json.Unmarshal([]byte(raw), &stored); err != nil {
			return fmt.Errorf("décoder la configuration IA existante: %w", err)
		}
		apiKey = stored.APIKey
	}
	if settings.Provider == "api" && apiKey == "" {
		return errors.New("une clé API est requise pour le fournisseur API")
	}
	stored := storedAISettings{
		Provider: settings.Provider, BaseURL: settings.BaseURL, Model: settings.Model,
		IntervalSeconds: settings.IntervalSeconds, APIKey: apiKey,
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("encoder la configuration IA: %w", err)
	}
	if _, err := b.db.ExecContext(ctx,
		`UPDATE soc_settings SET value = ? WHERE key = 'ai_config'`, string(raw)); err != nil {
		return fmt.Errorf("enregistrer la configuration IA: %w", err)
	}
	return nil
}

func validateAIBaseURL(raw string) error {
	if len(raw) > 2048 {
		return errors.New("l’URL du fournisseur IA ne peut pas dépasser 2048 caractères")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("l’URL du fournisseur IA est invalide")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return errors.New("l’URL du fournisseur IA doit utiliser HTTP ou HTTPS")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return errors.New("HTTP non chiffré est autorisé uniquement pour une IA locale")
	}
	if strings.ContainsAny(parsed.Path, "\r\n") {
		return errors.New("le chemin de l’URL du fournisseur IA est invalide")
	}
	return nil
}
