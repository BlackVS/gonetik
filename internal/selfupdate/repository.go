package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Repository describes discovery, independently of the embedded verification key.
// Gitea accepts an ordinary repository URL; directory accepts a release directory
// from any HTTPS host. Neither can add a trusted key.
type Repository struct {
	Kind    string `json:"kind"`
	URL     string `json:"url"`
	Token   string `json:"-"`
	Edition string `json:"edition,omitempty"`
}

func (r Repository) Resolve(ctx context.Context, version string) (Source, error) {
	return r.resolve(ctx, version, updateClient())
}

func (r Repository) resolve(ctx context.Context, version string, client *http.Client) (Source, error) {
	if version != "" {
		if _, err := parseVersion(version); err != nil {
			return Source{}, err
		}
	}
	if r.Edition != "" && r.Edition != "full" && r.Edition != "community" && r.Edition != "home" && r.Edition != "pro" {
		return Source{}, errors.New("unknown target edition")
	}
	u, err := sourceURL(r.URL)
	if err != nil {
		return Source{}, err
	}
	if strings.ContainsAny(r.Token, "\r\n") {
		return Source{}, errors.New("invalid repository credential")
	}
	if r.Kind == "directory" {
		return Source{ReleaseURL: u.String(), Token: r.Token, Edition: r.Edition}, nil
	}
	if r.Kind != "gitea" && r.Kind != "github" {
		return Source{}, errors.New("repository kind must be gitea, github or directory")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || !validAssetName(parts[0]) || !validAssetName(parts[1]) {
		return Source{}, errors.New("Forge repository URL must name an owner and repository")
	}
	if r.Kind == "github" && (u.Host != "github.com" || r.Token != "") {
		return Source{}, errors.New("GitHub discovery requires a public github.com repository without a token")
	}
	if version == "" {
		api := *u
		api.Path = "/api/v1/repos/" + parts[0] + "/" + parts[1] + "/releases/"
		if r.Kind == "github" {
			api.Host = "api.github.com"
			api.Path = "/repos/" + parts[0] + "/" + parts[1] + "/releases/"
		}
		fetch := boundedFetcher{ctx: ctx, source: Source{Token: r.Token}, base: &api, client: client}
		data, err := fetch.read("latest", manifestLimit)
		if err != nil {
			return Source{}, err
		}
		var release struct {
			Tag        string `json:"tag_name"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
		}
		if err = json.Unmarshal(data, &release); err != nil || release.Draft || release.Prerelease {
			return Source{}, errors.New("repository did not return a stable published release")
		}
		if _, err = parseVersion(release.Tag); err != nil {
			return Source{}, errors.New("repository returned an unsupported release tag")
		}
		version = release.Tag
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/releases/download/" + version + "/"
	return Source{ReleaseURL: u.String(), Token: r.Token, Edition: r.Edition, Version: version, EditionAssets: r.Edition != "" && r.Edition != "full", GitHub: r.Kind == "github"}, nil
}
