package main

import (
	"fmt"

	"github.com/charmbracelet/lipgloss"
)

func displayHelp() {
	cmdStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
	argStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	flagStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("15"))
	requiredStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	successStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("10"))

	fmt.Println()
	fmt.Println(successStyle.Render(" example:"))
	fmt.Printf("    %s -e %s\n", cmdStyle.Render("leaq"), argStyle.Render("user@example.com"))
	fmt.Printf("    echo %s | %s\n", argStyle.Render("user@example.com"), cmdStyle.Render("leaq"))
	fmt.Printf("    %s -e %s -analytics\n", cmdStyle.Render("leaq"), argStyle.Render("user@example.com"))
	fmt.Printf("    %s -p %s\n\n", cmdStyle.Render("leaq"), argStyle.Render("password123"))

	fmt.Println(successStyle.Render(" input:"))
	fmt.Printf("    %s       email address to check %s\n", flagStyle.Render("-e"), requiredStyle.Render("(required)"))
	fmt.Printf("    %s       check if password is exposed\n\n", flagStyle.Render("-p"))

	fmt.Println(successStyle.Render(" output:"))
	fmt.Printf("    %s    output in JSON format\n", flagStyle.Render("-json"))
	fmt.Printf("    %s    show detailed breach analytics\n", flagStyle.Render("-analytics"))
	fmt.Printf("    %s   only output breach names %s\n\n", flagStyle.Render("-quiet"), argStyle.Render("(one per line)"))

	fmt.Println(successStyle.Render(" utility:"))
	fmt.Printf("    %s    list all known data breaches\n", flagStyle.Render("-list"))
	fmt.Printf("    %s       show version\n", flagStyle.Render("-v"))
	fmt.Printf("    %s      update to latest version\n", flagStyle.Render("-up"))
	fmt.Printf("    %s       show this help message\n\n", flagStyle.Render("-h"))
}

func displayVersion() {
	highlightStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
	dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("8"))

	fmt.Println()
	fmt.Printf("%s %s\n", highlightStyle.Render("leaq"), dimStyle.Render("v"+version))
	fmt.Println()
}

func displayError(msg string) {
	errorStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	fmt.Printf("%s %s\n\n", errorStyle.Render("error:"), msg)
}
