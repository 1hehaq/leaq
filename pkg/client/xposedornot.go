package client

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/1hehaq/leaq/pkg/models"
	"github.com/corpix/uarand"
	"golang.org/x/crypto/sha3"
)

const (
	baseURL         = "https://api.xposedornot.com"
	passwordBaseURL = "https://passwords.xposedornot.com"
	timeout         = 10 * time.Second
)

// Client handles XposedOrNot API requests
type Client struct {
	httpClient *http.Client
}

// NewClient creates a new XposedOrNot API client
func NewClient() *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// CheckEmail checks if an email has been involved in breaches
func (c *Client) CheckEmail(email string) (*models.BreachResult, error) {
	url := fmt.Sprintf("%s/v1/check-email/%s", baseURL, email)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	result := &models.BreachResult{
		Query:     email,
		Timestamp: time.Now().Format(time.RFC3339),
		Source:    "xposedornot",
	}

	// Check for "Not found" error
	if resp.StatusCode == 404 || strings.Contains(string(body), "Not found") {
		result.Found = false
		return result, nil
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("API error: %d", resp.StatusCode)
	}

	// Parse response
	var apiResp struct {
		Breaches [][]string `json:"breaches"`
	}
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil, err
	}

	if len(apiResp.Breaches) > 0 && len(apiResp.Breaches[0]) > 0 {
		result.Found = true
		result.Breaches = apiResp.Breaches[0]
	}

	return result, nil
}

// GetAnalytics gets detailed breach analytics for an email
func (c *Client) GetAnalytics(email string) (*models.BreachAnalytics, error) {
	url := fmt.Sprintf("%s/v1/breach-analytics?email=%s", baseURL, email)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// Check for "Not found" error
	if resp.StatusCode == 404 || strings.Contains(string(body), "Not found") {
		return &models.BreachAnalytics{
			Email:         email,
			TotalBreaches: 0,
		}, nil
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("API error: %d", resp.StatusCode)
	}

	// Parse the complex response
	var apiResp struct {
		BreachesSummary struct {
			Site string `json:"site"`
		} `json:"BreachesSummary"`
		ExposedBreaches struct {
			BreachesDetails []struct {
				Breach       string `json:"breach"`
				Domain       string `json:"domain"`
				XposedDate   string `json:"xposed_date"`
				XposedRecords int64 `json:"xposed_records"`
				XposedData   string `json:"xposed_data"`
				Industry     string `json:"industry"`
				PasswordRisk string `json:"password_risk"`
				Verified     string `json:"verified"`
			} `json:"breaches_details"`
		} `json:"ExposedBreaches"`
		BreachMetrics struct {
			Risk []struct {
				RiskScore int    `json:"risk_score"`
				RiskLabel string `json:"risk_label"`
			} `json:"risk"`
			YearwiseDetails []map[string]int `json:"yearwise_details"`
		} `json:"BreachMetrics"`
	}

	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil, err
	}

	analytics := &models.BreachAnalytics{
		Email:         email,
		TotalBreaches: len(apiResp.ExposedBreaches.BreachesDetails),
		YearBreakdown: make(map[string]int),
	}

	// Extract breach details
	exposedDataSet := make(map[string]bool)
	for _, b := range apiResp.ExposedBreaches.BreachesDetails {
		detail := models.BreachDetails{
			Name:         b.Breach,
			Domain:       b.Domain,
			Date:         b.XposedDate,
			Records:      b.XposedRecords,
			ExposedData:  b.XposedData,
			Industry:     b.Industry,
			PasswordRisk: b.PasswordRisk,
			Verified:     b.Verified == "Yes",
		}
		analytics.Breaches = append(analytics.Breaches, detail)

		// Collect exposed data types
		for _, d := range strings.Split(b.XposedData, ";") {
			d = strings.TrimSpace(d)
			if d != "" {
				exposedDataSet[d] = true
			}
		}
	}

	for d := range exposedDataSet {
		analytics.ExposedData = append(analytics.ExposedData, d)
	}

	// Extract year breakdown
	if len(apiResp.BreachMetrics.YearwiseDetails) > 0 {
		for k, v := range apiResp.BreachMetrics.YearwiseDetails[0] {
			if v > 0 {
				year := strings.TrimPrefix(k, "y")
				analytics.YearBreakdown[year] = v
			}
		}
	}

	return analytics, nil
}

// CheckPassword checks if a password has been exposed using anonymized hash
func (c *Client) CheckPassword(password string) (*models.PasswordCheckResult, error) {
	// Calculate Legacy Keccak-512 hash
	hash := sha3.NewLegacyKeccak512()
	hash.Write([]byte(password))
	fullHash := hex.EncodeToString(hash.Sum(nil))

	// Use first 10 characters for anonymous lookup (case-insensitive usually, but doc uses lowercase)
	anonHash := strings.ToLower(fullHash[:10])

	url := fmt.Sprintf("%s/api/v1/pass/anon/%s", passwordBaseURL, anonHash)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	result := &models.PasswordCheckResult{
		Password: strings.Repeat("*", len(password)),
	}

	// Check for "Not found" error
	if resp.StatusCode == 404 || strings.Contains(string(body), "Not found") {
		result.Exposed = false
		return result, nil
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("API error: %d", resp.StatusCode)
	}

	// Parse response
	var apiResp struct {
		SearchPassAnon struct {
			Anon     string `json:"anon"`
			Char     string `json:"char"`
			Count    string `json:"count"`
			Wordlist int    `json:"wordlist"`
		} `json:"SearchPassAnon"`
	}

	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil, err
	}

	result.Exposed = true
	result.Count, _ = strconv.ParseInt(apiResp.SearchPassAnon.Count, 10, 64)
	result.CharInfo = apiResp.SearchPassAnon.Char
	result.Strength = parsePasswordStrength(apiResp.SearchPassAnon.Char)

	return result, nil
}

// ListBreaches returns all known breaches
func (c *Client) ListBreaches() ([]models.BreachInfo, error) {
	url := fmt.Sprintf("%s/v1/breaches", baseURL)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("API error: %d", resp.StatusCode)
	}

	var apiResp struct {
		ExposedBreaches []models.BreachInfo `json:"exposedBreaches"`
	}
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil, err
	}
	return apiResp.ExposedBreaches, nil
}

// parsePasswordStrength parses the character info to determine strength
func parsePasswordStrength(charInfo string) string {
	// Format: "D:6;A:0;S:0;L:6" (Digits, Alphabets, Special, Length)
	parts := strings.Split(charInfo, ";")
	var digits, alpha, special, length int

	for _, p := range parts {
		kv := strings.Split(p, ":")
		if len(kv) != 2 {
			continue
		}
		val, _ := strconv.Atoi(kv[1])
		switch kv[0] {
		case "D":
			digits = val
		case "A":
			alpha = val
		case "S":
			special = val
		case "L":
			length = val
		}
	}

	// Simple strength calculation
	score := 0
	if length >= 12 {
		score += 2
	} else if length >= 8 {
		score += 1
	}
	if digits > 0 {
		score += 1
	}
	if alpha > 0 {
		score += 1
	}
	if special > 0 {
		score += 2
	}

	switch {
	case score >= 5:
		return "strong"
	case score >= 3:
		return "medium"
	default:
		return "weak"
	}
}
