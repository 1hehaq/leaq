package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/1hehaq/leaq/pkg/client"
	"github.com/1hehaq/leaq/pkg/models"
	"github.com/1hehaq/leaq/pkg/ui"
	"github.com/charmbracelet/log"
	"github.com/mattn/go-isatty"
)

func init() {
	log.SetTimeFormat("15:04:05")
	log.SetLevel(log.WarnLevel)
}

func main() {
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

	xonClient := client.NewClient()
	pnClient := client.NewProxyNovaClient()

	if *listBreaches {
		breaches, err := xonClient.ListBreaches()
		if err != nil {
			displayError(err.Error())
			os.Exit(1)
		}
		fmt.Print(ui.RenderBreachList(breaches, *jsonOutput))
		return
	}

	if *password != "" {
		result, err := xonClient.CheckPassword(*password)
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

	if *email != "" {
		processEmail(xonClient, pnClient, *email, *showAnalytics, *jsonOutput, *quietOutput)
		return
	}

	if !isatty.IsTerminal(os.Stdin.Fd()) {
		processStdin(xonClient, pnClient, *showAnalytics, *jsonOutput, *quietOutput)
		return
	}
	displayHelp()
}

func processEmail(xonClient *client.Client, pnClient *client.ProxyNovaClient, email string, showAnalytics, jsonOutput, quietOutput bool) {
	email = strings.TrimSpace(email)
	if email == "" {
		return
	}

	if showAnalytics {
		analytics, err := xonClient.GetAnalytics(email)
		if err != nil {
			displayError(err.Error())
			analytics = &models.BreachAnalytics{Email: email}
		}

		pnResult, err := pnClient.SearchCOMB(email)
		if err == nil && pnResult != nil {
			analytics.RawLeaks = pnResult.Lines
		}

		fmt.Print(ui.RenderAnalytics(analytics, jsonOutput))
		return
	}

	result, err := xonClient.CheckEmail(email)
	if err != nil {
		displayError(err.Error())
		result = &models.BreachResult{Query: email}
	}

	pnResult, err := pnClient.SearchCOMB(email)
	if err == nil && pnResult != nil {
		result.RawLeaks = pnResult.Lines
		if len(pnResult.Lines) > 0 {
			result.Found = true
		}
	}

	if quietOutput {
		if result.Found {
			for _, breach := range result.Breaches {
				fmt.Println(breach)
			}
			for _, leak := range result.RawLeaks {
				fmt.Println(leak)
			}
		}
		return
	}

	fmt.Print(ui.RenderBreachResult(result, jsonOutput))
}

func processStdin(xonClient *client.Client, pnClient *client.ProxyNovaClient, showAnalytics, jsonOutput, quietOutput bool) {
	scanner := bufio.NewScanner(os.Stdin)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	first := true
	for scanner.Scan() {
		email := strings.TrimSpace(scanner.Text())
		if email == "" {
			continue
		}

		if !first {
			<-ticker.C
		}
		first = false

		processEmail(xonClient, pnClient, email, showAnalytics, jsonOutput, quietOutput)
	}
}
