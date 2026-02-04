package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/corpix/uarand"
)

const proxynovaBaseURL = "https://api.proxynova.com"

type ProxyNovaClient struct {
	httpClient *http.Client
}

type ProxyNovaResult struct {
	Count int      `json:"count"`
	Lines []string `json:"lines"`
}

func NewProxyNovaClient() *ProxyNovaClient {
	return &ProxyNovaClient{
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (p *ProxyNovaClient) SearchCOMB(query string) (*ProxyNovaResult, error) {
	url := fmt.Sprintf("%s/comb?query=%s", proxynovaBaseURL, query)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ProxyNova API error: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result ProxyNovaResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return &result, nil
}
