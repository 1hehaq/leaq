package models

import "time"

type BreachResult struct {
	Query     string    `json:"query"`
	Found     bool      `json:"found"`
	Breaches  []string  `json:"breaches,omitempty"`
	RawLeaks  []string  `json:"raw_leaks,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Source    string    `json:"source"`
}

type BreachDetails struct {
	Name         string `json:"name"`
	Domain       string `json:"domain,omitempty"`
	Date         string `json:"date,omitempty"`
	Records      int64  `json:"records,omitempty"`
	ExposedData  string `json:"exposed_data,omitempty"`
	Industry     string `json:"industry,omitempty"`
	PasswordRisk string `json:"password_risk,omitempty"`
	Verified     bool   `json:"verified,omitempty"`
}

type BreachAnalytics struct {
	Email         string          `json:"email"`
	TotalBreaches int             `json:"total_breaches"`
	Breaches      []BreachDetails `json:"breaches,omitempty"`
	ExposedData   []string        `json:"exposed_data,omitempty"`
	YearBreakdown map[string]int  `json:"year_breakdown,omitempty"`
	RawLeaks      []string        `json:"raw_leaks,omitempty"`
}

type PasswordCheckResult struct {
	Password string `json:"-"`
	Exposed  bool   `json:"exposed"`
	Count    int64  `json:"count,omitempty"`
	Strength string `json:"strength,omitempty"`
	CharInfo string `json:"char_info,omitempty"`
}

type BreachInfo struct {
	Name        string   `json:"breachID"`
	Domain      string   `json:"domain,omitempty"`
	Date        string   `json:"breachedDate,omitempty"`
	Records     int64    `json:"exposedRecords,omitempty"`
	ExposedData []string `json:"exposedData,omitempty"`
}
