package box

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/50UM3N/sskeys/internal/release"
)

// These bounds describe the Box SSH API independently of the CLI release
// tag. A compatible patch does not require both installations to move.
const (
	minAPI          = "v2.3.2"
	maxAPIExclusive = "v2.4.0"
	apiHeader       = "X-SSKeys-API-Version"
)

var ErrUpgrade = errors.New("Box access blocked")

func legacyAPI() error {
	return fmt.Errorf("%w. Update Box API (need >= %s, < %s)", ErrUpgrade, minAPI, maxAPIExclusive)
}

type catalog struct {
	Version       int `json:"version"`
	Compatibility struct {
		API             string `json:"apiVersion"`
		MinCLI          string `json:"minCliVersion"`
		MaxCLIExclusive string `json:"maxCliVersionExclusive"`
	} `json:"compatibility"`
	Operations map[string]string `json:"operations"`
}

// CheckCompatibility refreshes the contract without sending a bearer token.
// Only the fixed local routes can be used after a successful check.
func (c *Client) CheckCompatibility(ctx context.Context) error {
	return c.request(ctx, "catalog", "", nil, nil)
}

func (c *Client) acceptCatalog(data []byte, headers http.Header) error {
	var catalog catalog
	if json.Unmarshal(data, &catalog) != nil {
		return fmt.Errorf("%w. Check the Box API catalog", ErrUpgrade)
	}
	if catalog.Version > 2 {
		return fmt.Errorf("%w. Update sskeys for Box protocol %d", ErrUpgrade, catalog.Version)
	}
	info := catalog.Compatibility
	api, ok := release.Parse(info.API)
	if catalog.Version != 2 || !ok {
		return legacyAPI()
	}
	minimum, _ := release.Parse(minAPI)
	limit, _ := release.Parse(maxAPIExclusive)
	if api.Compare(minimum) < 0 {
		return fmt.Errorf("%w. Update Box API %s (need >= %s, < %s)", ErrUpgrade, info.API, minAPI, maxAPIExclusive)
	}
	if api.Compare(limit) >= 0 {
		return fmt.Errorf("%w. Update sskeys for Box API %s", ErrUpgrade, info.API)
	}
	minCLI, validMin := release.Parse(info.MinCLI)
	maxCLI, validMax := release.Parse(info.MaxCLIExclusive)
	if !validMin || !validMax || minCLI.Compare(maxCLI) >= 0 || !matchesAPI(headers, info.API) {
		return fmt.Errorf("%w. Check the Box API %s version settings", ErrUpgrade, info.API)
	}
	cli, _ := release.CLI(c.version)
	if cli.Compare(minCLI) < 0 {
		return fmt.Errorf("%w. Update sskeys for Box API %s (need >= %s, < %s)", ErrUpgrade, info.API, info.MinCLI, info.MaxCLIExclusive)
	}
	if cli.Compare(maxCLI) >= 0 {
		return fmt.Errorf("%w. Update Box API %s for sskeys %s", ErrUpgrade, info.API, c.version)
	}
	for name, route := range supported {
		if catalog.Operations[name] != route {
			return fmt.Errorf("%w. Update Box API %s (incompatible %s endpoint)", ErrUpgrade, info.API, name)
		}
	}
	c.APIVersion = info.API
	c.MinCLI, c.MaxCLIExclusive = minCLI, maxCLI
	return nil
}

func matchesAPI(headers http.Header, expected string) bool {
	values := headers.Values(apiHeader)
	return len(values) == 1 && values[0] == expected
}

// Never display arbitrary response headers or error bodies. A deployment
// during an operation must stop the transfer without replaying a write.
func (c *Client) checkResponse(name string, resp *http.Response) error {
	if resp.StatusCode == http.StatusUpgradeRequired {
		switch resp.Header.Get("X-SSKeys-Update") {
		case "cli":
			return fmt.Errorf("%w. Update sskeys %s for this Box", ErrUpgrade, c.version)
		case "box":
			return fmt.Errorf("%w. Update Box for sskeys %s", ErrUpgrade, c.version)
		default:
			return fmt.Errorf("%w. Check CLI and Box versions", ErrUpgrade)
		}
	}
	if name != "catalog" && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized) &&
		!matchesAPI(resp.Header, c.APIVersion) {
		return fmt.Errorf("%w. Box API changed. Reconnect to check versions", ErrUpgrade)
	}
	if resp.StatusCode != http.StatusOK {
		return c.responseError(name, resp.StatusCode)
	}
	return nil
}
