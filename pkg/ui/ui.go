package ui

import (
	"github.com/1hehaq/leaq/pkg/models"
)

func RenderBreachResult(result *models.BreachResult, jsonOutput bool) string {
	if jsonOutput {
		return renderBreachResultJSON(result)
	}
	return renderBreachResultMinimal(result)
}

func RenderAnalytics(analytics *models.BreachAnalytics, jsonOutput bool) string {
	if jsonOutput {
		return renderAnalyticsJSON(analytics)
	}
	return renderAnalyticsMinimal(analytics)
}

func RenderPasswordCheck(result *models.PasswordCheckResult, jsonOutput bool) string {
	if jsonOutput {
		return renderPasswordJSON(result)
	}
	return renderPasswordMinimal(result)
}

func RenderBreachList(breaches []models.BreachInfo, jsonOutput bool) string {
	if jsonOutput {
		return renderBreachListJSON(breaches)
	}
	return renderBreachListMinimal(breaches)
}
