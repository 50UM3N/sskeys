package main

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// Keep only owner/repo. Credentials, external hosts and extra URL parts never
// reach the registry or a subprocess.
var githubURL = regexp.MustCompile(`^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)?([a-zA-Z0-9][a-zA-Z0-9-]{0,38})/([a-zA-Z0-9_.-]{1,104})/?$`)

func parseRepo(value string) (string, error) {
	parts := githubURL.FindStringSubmatch(strings.TrimSpace(value))
	if parts != nil {
		repo := strings.TrimSuffix(parts[2], ".git")
		if repo != "" && repo != "." && repo != ".." && len(repo) <= 100 && !strings.HasSuffix(parts[1], "-") {
			return parts[1] + "/" + repo, nil
		}
	}
	return "", errors.New("enter https://github.com/OWNER/REPO or git@github.com:OWNER/REPO.git without credentials or extra paths")
}

func (k record) remote() string {
	return "git@" + k.Alias + ":" + k.Repo + ".git"
}

// link changes a single matching local origin. It never fetches, pushes,
// reads credentials or prints the old URL, which may contain a token.
func (a *app) link(k record, dir string) error {
	if k.Purpose != "github" {
		return errors.New("link requires a GitHub deploy key")
	}
	git := func(args ...string) *exec.Cmd {
		return exec.Command("git", append([]string{"-C", dir}, args...)...)
	}
	current, err := git("config", "--local", "--get-all", "remote.origin.url").Output()
	if errors.Is(err, exec.ErrNotFound) {
		return errors.New("install Git to change an existing checkout")
	}
	if err != nil {
		return errors.New("could not read a local origin in that checkout")
	}
	// get-url expands Git's insteadOf and pushInsteadOf rewrite rules.
	matches := func(expected string) bool {
		for _, args := range [][]string{{"remote", "get-url", "--all", "origin"}, {"remote", "get-url", "--push", "--all", "origin"}} {
			out, err := git(args...).Output()
			if err != nil || strings.TrimRight(string(out), "\r\n") != expected {
				return false
			}
		}
		return true
	}
	var exit *exec.ExitError
	err = git("config", "--get-all", "remote.origin.pushurl").Run()
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return errors.New("could not rule out a separate push URL, leaving origin unchanged")
	}
	url := strings.TrimRight(string(current), "\r\n")
	if !matches(url) {
		return errors.New("Git has additional URLs or rewrite rules, leaving origin unchanged")
	}
	if url == k.remote() {
		fmt.Println("Origin already uses", k.Alias)
		return nil
	}
	name, err := parseRepo(url)
	if err != nil || !strings.Contains(url, ":") || !strings.EqualFold(name, k.Repo) {
		return errors.New("origin must be a single standard GitHub URL for " + k.Repo)
	}
	yes, err := a.confirm(fmt.Sprintf("Set origin in %q to %s?", dir, k.remote()))
	if err != nil || !yes {
		return err
	}
	if err := git("remote", "set-url", "origin", k.remote(), "^"+regexp.QuoteMeta(url)+"$").Run(); err != nil {
		return errors.New("Git could not set origin")
	}
	if !matches(k.remote()) {
		return errors.New("origin was updated but Git resolves a different URL. Review Git URL rewrites before using this checkout")
	}
	fmt.Println("Updated origin. Grant the public key access on GitHub before using this checkout.")
	return nil
}
