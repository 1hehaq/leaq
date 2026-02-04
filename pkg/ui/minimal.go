package ui

import (
	"fmt"
	"strings"

	"github.com/1hehaq/leaq/pkg/models"
	"github.com/charmbracelet/lipgloss"
)

var (
	emailStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("14")).Bold(true)
	breachStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	safeStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	labelStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	valueStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("15"))
	warnStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	dimStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	highlightStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
)

func renderBreachResultMinimal(result *models.BreachResult) string {
	var output strings.Builder

	output.WriteString(emailStyle.Render(result.Query))
	output.WriteString("\n")

	if result.Found {
		output.WriteString("  ")
		output.WriteString(breachStyle.Render("<!> exposed"))
		output.WriteString("\n")

		if len(result.Breaches) > 0 {
			output.WriteString("  ")
			output.WriteString(labelStyle.Render("breaches: "))
			output.WriteString(valueStyle.Render(strings.Join(result.Breaches, ", ")))
			output.WriteString("\n")
		}

		if len(result.RawLeaks) > 0 {
			output.WriteString("  ")
			output.WriteString(highlightStyle.Render("<!> raw leaks (blackhat):"))
			output.WriteString("\n")
			maxLeaks := 5
			for i, leak := range result.RawLeaks {
				if i >= maxLeaks {
					output.WriteString(fmt.Sprintf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.RawLeaks)-maxLeaks))))
					break
				}
				output.WriteString(fmt.Sprintf("    %s\n", valueStyle.Render(leak)))
			}
		}
	} else {
		output.WriteString("  ")
		output.WriteString(safeStyle.Render("<✓> no breaches found"))
		output.WriteString("\n")
	}

	output.WriteString("\n")
	return output.String()
}

func renderAnalyticsMinimal(analytics *models.BreachAnalytics) string {
	var output strings.Builder

	output.WriteString(emailStyle.Render(analytics.Email))
	output.WriteString("\n")

	if analytics.TotalBreaches == 0 {
		output.WriteString("  ")
		output.WriteString(safeStyle.Render("<✓> no breaches found"))
		output.WriteString("\n\n")
		return output.String()
	}

	output.WriteString("  ")
	output.WriteString(breachStyle.Render(fmt.Sprintf("<!> %d breaches found", analytics.TotalBreaches)))
	output.WriteString("\n")
	if len(analytics.ExposedData) > 0 {
		output.WriteString("  ")
		output.WriteString(valueStyle.Render(strings.Join(analytics.ExposedData, ", ")))
		output.WriteString("\n")
	}

	if len(analytics.RawLeaks) > 0 {
		output.WriteString("  ")
		output.WriteString(highlightStyle.Render("<!> raw leaks (blackhat):"))
		output.WriteString("\n")
		maxLeaks := 10
		for i, leak := range analytics.RawLeaks {
			if i >= maxLeaks {
				output.WriteString(fmt.Sprintf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(analytics.RawLeaks)-maxLeaks))))
				break
			}
			output.WriteString(fmt.Sprintf("    %s\n", valueStyle.Render(leak)))
		}
		output.WriteString("\n")
	}

	output.WriteString("\n")

	for _, breach := range analytics.Breaches {
		output.WriteString("  ")
		output.WriteString(dimStyle.Render("┌ "))
		output.WriteString(highlightStyle.Render(breach.Name))
		if breach.Date != "" {
			output.WriteString(dimStyle.Render(fmt.Sprintf(" (%s)", breach.Date)))
		}
		output.WriteString("\n")

		if breach.Records > 0 {
			output.WriteString("  ")
			output.WriteString(dimStyle.Render("│ "))
			output.WriteString(labelStyle.Render("records: "))
			output.WriteString(valueStyle.Render(formatNumber(breach.Records)))
			output.WriteString("\n")
		}

		if breach.ExposedData != "" {
			output.WriteString("  ")
			output.WriteString(dimStyle.Render("│ "))
			output.WriteString(labelStyle.Render("exposed: "))
			output.WriteString(valueStyle.Render(breach.ExposedData))
			output.WriteString("\n")
		}

		if breach.PasswordRisk != "" {
			output.WriteString("  ")
			output.WriteString(dimStyle.Render("│ "))
			output.WriteString(labelStyle.Render("password risk: "))
			output.WriteString(valueStyle.Render(breach.PasswordRisk))
			output.WriteString("\n")
		}

		output.WriteString("  ")
		output.WriteString(dimStyle.Render("└"))
		output.WriteString("\n")
	}

	output.WriteString("\n")
	return output.String()
}

func renderPasswordMinimal(result *models.PasswordCheckResult) string {
	var output strings.Builder

	if result.Exposed {
		output.WriteString(breachStyle.Render("<!> password exposed"))
		output.WriteString("\n")

		if result.Count > 0 {
			output.WriteString("  ")
			output.WriteString(labelStyle.Render("found in: "))
			output.WriteString(valueStyle.Render(fmt.Sprintf("%s breaches", formatNumber(result.Count))))
			output.WriteString("\n")
		}

		if result.Strength != "" {
			strengthColor := "10" // green
			if result.Strength == "weak" {
				strengthColor = "9" // red
			} else if result.Strength == "medium" {
				strengthColor = "11" // yellow
			}
			strengthStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(strengthColor))

			output.WriteString("  ")
			output.WriteString(labelStyle.Render("strength: "))
			output.WriteString(strengthStyle.Render(result.Strength))
			if result.CharInfo != "" {
				output.WriteString(dimStyle.Render(fmt.Sprintf(" (%s)", result.CharInfo)))
			}
			output.WriteString("\n")
		}
	} else {
		output.WriteString(safeStyle.Render("<✓> password not found in breaches"))
		output.WriteString("\n")
	}

	output.WriteString("\n")
	return output.String()
}

func renderBreachListMinimal(breaches []models.BreachInfo) string {
	var output strings.Builder

	output.WriteString(highlightStyle.Render(fmt.Sprintf("known breaches: %d", len(breaches))))
	output.WriteString("\n\n")

	for _, b := range breaches {
		output.WriteString("  • ")
		output.WriteString(valueStyle.Render(b.Name))
		if b.Domain != "" {
			output.WriteString(dimStyle.Render(fmt.Sprintf(" (%s)", b.Domain)))
		}
		output.WriteString("\n")
	}

	output.WriteString("\n")
	return output.String()
}

func formatNumber(n int64) string {
	if n >= 1000000000 {
		return fmt.Sprintf("%.1fB", float64(n)/1000000000)
	}
	if n >= 1000000 {
		return fmt.Sprintf("%.1fM", float64(n)/1000000)
	}
	if n >= 1000 {
		return fmt.Sprintf("%.1fK", float64(n)/1000)
	}
	return fmt.Sprintf("%d", n)
}
