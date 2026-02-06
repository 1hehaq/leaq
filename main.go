package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/1hehaq/leaq/pkg/client"
	"github.com/1hehaq/leaq/pkg/ui"
	"github.com/charmbracelet/log"
	"github.com/mattn/go-isatty"
)

func init() {
	log.SetTimeFormat("15:04:05")
	log.SetLevel(log.WarnLevel)
}

func main() {
	// Flags
	email := flag.String("e", "", "email address to check")
	password := flag.String("p", "", "password to check")
	jsonOutput := flag.Bool("json", false, "output in JSON format")
	showAnalytics := flag.Bool("analytics", false, "show detailed breach analytics")
	quietOutput := flag.Bool("quiet", false, "only output breach names")
	listBreaches := flag.Bool("list", false, "list all known data breaches")
	showVersion := flag.Bool("v", false, "show version")
	doUpdate := flag.Bool("up", false, "update to latest version")
	showHelp := flag.Bool("h", false, "show help")
	flag.Parse()

	// Handle utility flags
	if *showHelp {
		displayHelp()
		return
	}

	if *showVersion {
		displayVersion()
		return
	}

	if *doUpdate {
		performUpdate()
		return
	}

	// Create API client
	apiClient := client.NewClient()

	// Handle list breaches
	if *listBreaches {
		breaches, err := apiClient.ListBreaches()
		if err != nil {
			displayError(err.Error())
			os.Exit(1)
		}
		fmt.Print(ui.RenderBreachList(breaches, *jsonOutput))
		return
	}

	// Handle password check
	if *password != "" {
		result, err := apiClient.CheckPassword(*password)
		if err != nil {
			displayError(err.Error())
			os.Exit(1)
		}
		fmt.Print(ui.RenderPasswordCheck(result, *jsonOutput))
		if result.Exposed {
			os.Exit(1)
		}
		return
	}

	// Handle email check
	if *email != "" {
		processEmail(apiClient, *email, *showAnalytics, *jsonOutput, *quietOutput)
		return
	}

	// Check for stdin input
	if !isatty.IsTerminal(os.Stdin.Fd()) {
		processStdin(apiClient, *showAnalytics, *jsonOutput, *quietOutput)
		return
	}

	// No input provided, show help
	displayHelp()
}

func processEmail(apiClient *client.Client, email string, showAnalytics, jsonOutput, quietOutput bool) {
	email = strings.TrimSpace(email)
	if email == "" {
		return
	}

	if showAnalytics {
		analytics, err := apiClient.GetAnalytics(email)
		if err != nil {
			displayError(err.Error())
			return
		}
		fmt.Print(ui.RenderAnalytics(analytics, jsonOutput))
		return
	}

	result, err := apiClient.CheckEmail(email)
	if err != nil {
		displayError(err.Error())
		return
	}

	if quietOutput {
		if result.Found {
			for _, breach := range result.Breaches {
				fmt.Println(breach)
			}
		}
		return
	}

	fmt.Print(ui.RenderBreachResult(result, jsonOutput))
}

func processStdin(apiClient *client.Client, showAnalytics, jsonOutput, quietOutput bool) {
	scanner := bufio.NewScanner(os.Stdin)
	ticker := time.NewTicker(time.Second) // Rate limit: 1 req/sec
	defer ticker.Stop()

	first := true
	for scanner.Scan() {
		email := strings.TrimSpace(scanner.Text())
		if email == "" {
			continue
		}

		// Rate limiting (skip wait for first request)
		if !first {
			<-ticker.C
		}
		first = false

		processEmail(apiClient, email, showAnalytics, jsonOutput, quietOutput)
	}

	if err := scanner.Err(); err != nil {
		log.Error("error reading input", "error", err)
	}
}
