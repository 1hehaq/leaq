package ui

import (
	"encoding/json"

	"github.com/1hehaq/leaq/pkg/models"
)

func renderBreachResultJSON(result *models.BreachResult) string {
	data, _ := json.Marshal(result)
	return string(data) + "\n"
}

func renderAnalyticsJSON(analytics *models.BreachAnalytics) string {
	data, _ := json.Marshal(analytics)
	return string(data) + "\n"
}

func renderPasswordJSON(result *models.PasswordCheckResult) string {
	data, _ := json.Marshal(result)
	return string(data) + "\n"
}

func renderBreachListJSON(breaches []models.BreachInfo) string {
	data, _ := json.Marshal(breaches)
	return string(data) + "\n"
}
