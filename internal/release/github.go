package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const (
	project  = "50UM3N/sskeys"
	page     = "https://github.com/" + project + "/releases/"
	metadata = "https://api.github.com/repos/" + project + "/releases/latest"
)

// Info is read from the fixed repository API. No URL supplied by the response
// chooses an executable. Asset names are derived from the platform and tag.
type Info struct {
	Tag        string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []asset `json:"assets"`
}

type asset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

func (info Info) Page() string { return page + "tag/" + info.Tag }

// Only the binary endpoint can redirect to GitHub's release storage. No
// key, Box client, user-configured CA, cookie or auth header is involved.
func fetch(ctx context.Context, url string) (io.ReadCloser, error) {
	c := http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if url != metadata && len(via) <= 3 && r.URL.Scheme == "https" && r.URL.User == nil &&
			(r.URL.Host == "release-assets.githubusercontent.com" || r.URL.Host == "objects.githubusercontent.com") {
			return nil
		}
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sskeys-update")
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cannot reach GitHub Releases")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// Latest accepts only stable, canonical version tags.
func Latest(ctx context.Context) (Info, error) {
	body, err := fetch(ctx, metadata)
	if err != nil {
		return Info{}, err
	}
	defer body.Close()
	const limit = 1 << 20
	buf, err := io.ReadAll(io.LimitReader(body, limit+1))
	var info Info
	if err != nil || len(buf) > limit || json.Unmarshal(buf, &info) != nil || info.Prerelease || info.Draft {
		return Info{}, errors.New("invalid release metadata")
	}
	if _, ok := Parse(info.Tag); !ok {
		return Info{}, errors.New("invalid release tag")
	}
	return info, nil
}

// WindowsSetup checks the exact asset, byte count and API-reported SHA-256
// before a staged installer can be scheduled. An incomplete release is inert.
func (info Info) WindowsSetup(ctx context.Context, arch string, file io.Writer) (string, error) {
	if _, ok := Parse(info.Tag); !ok || info.Draft || info.Prerelease || arch != "amd64" && arch != "arm64" {
		return "", errors.New("unsupported Windows release")
	}
	name := "sskeys-windows-" + arch + "-setup.exe"
	var found asset
	for _, item := range info.Assets {
		if item.Name != name {
			continue
		}
		if found.Name != "" {
			return "", errors.New("ambiguous installer in release")
		}
		found = item
	}
	if found.State != "uploaded" || found.Size <= 0 || found.Size > 64<<20 || len(found.Digest) != len("sha256:")+64 {
		return "", errors.New("verified installer unavailable for this release")
	}
	body, err := fetch(ctx, page+"download/"+info.Tag+"/"+name)
	if err != nil {
		return "", err
	}
	defer body.Close()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, h), io.LimitReader(body, found.Size+1))
	sum := hex.EncodeToString(h.Sum(nil))
	if err != nil || size != found.Size || "sha256:"+sum != found.Digest {
		return "", errors.New("installer download failed verification")
	}
	return sum, nil
}
