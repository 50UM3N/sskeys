package discovery

import (
	"bufio"
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/50UM3N/sskeys/internal/sshconfig"
)

// Target holds public connection metadata only. An empty login must be
// supplied by the operator before the destination becomes usable.
type Target struct {
	Alias, Host, User, Jump string
	Port                    int
	Default                 bool
}

func (t Target) Valid() bool {
	return (sshconfig.CheckAlias(t.Alias) == nil || strings.EqualFold(t.Alias, "github.com") || strings.EqualFold(t.Alias, "ssh.github.com")) &&
		sshconfig.CheckHostName(t.Host) == nil && (t.User == "" || sshconfig.CheckUser(t.User) == nil) &&
		sshconfig.CheckPort(t.Port) == nil && sshconfig.CheckJump(t.Alias, t.Jump) == nil
}

type parser struct {
	source   *Source
	seen     map[string]bool
	aliases  map[string]string
	blocks   []block
	warnings []string
	size     int64
	includes int
	patterns int
}
type block struct {
	patterns []string
	options  []option
}
type option struct{ name, value string }

func (p *parser) warn(message string) {
	if !slices.Contains(p.warnings, message) {
		p.warnings = append(p.warnings, message)
	}
}

// fields handles spaces in quoted paths, escaped delimiters and trailing
// comments without evaluating a shell or expanding environment variables.
func fields(line string) ([]string, bool) {
	var out []string
	var value strings.Builder
	var quote byte
	flush := func() {
		if value.Len() > 0 {
			out = append(out, value.String())
			value.Reset()
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line) && strings.ContainsRune(" \t#'\"\\", rune(line[i+1])):
			i++
			value.WriteByte(line[i])
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				value.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			flush()
			return out, true
		case c == ' ' || c == '\t':
			flush()
		default:
			value.WriteByte(c)
		}
	}
	flush()
	return out, quote == 0
}

func (p *parser) include(pattern string, depth int) error {
	const skipped = "Skipped includes outside this SSH folder, conditional includes or unsupported patterns."
	path := p.source.relative(pattern)
	dir, glob := filepath.Dir(path), filepath.Base(path)
	if path == "" || strings.ContainsAny(dir, "*?[") || !strings.HasSuffix(strings.ToLower(glob), ".conf") && filepath.Base(dir) != "config.d" {
		p.warn(skipped)
		return nil
	}
	names, err := p.source.names(dir)
	if err != nil {
		p.warn(skipped)
		return nil
	}
	for _, name := range names {
		match, err := filepath.Match(glob, name)
		if err != nil {
			p.warn(skipped)
			break
		}
		if match && !strings.HasPrefix(name, ".") {
			if err := p.parse(filepath.Join(dir, name), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

var limit = errors.New("SSH configuration exceeds the supported import size or include depth")

// parse accepts the top-level preamble, simple Host patterns and literal
// destination fields. A Match body is inert until a new Host block begins.
func (p *parser) parse(file string, depth int) error {
	if p.seen[file] {
		p.warn("Skipped a repeated SSH include.")
		return nil
	}
	if depth > 8 || len(p.seen) >= 64 {
		return limit
	}
	p.seen[file] = true
	data, err := p.source.read(file, maxConfig-p.size)
	if err != nil {
		return errors.New("cannot read a selected config or include, check links, file type and size")
	}
	defer clear(data)
	p.size += int64(len(data))
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) || bytes.ContainsRune(data, 0) {
		return errors.New("expected an SSH client configuration file")
	}
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	p.blocks = append(p.blocks, block{patterns: []string{"*"}})
	current := &p.blocks[len(p.blocks)-1]
	managed := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "# BEGIN sskeys (managed)" {
			managed = true
			continue
		}
		if line == "# END sskeys (managed)" {
			managed = false
			continue
		}
		if managed || line == "" || line[0] == '#' {
			continue
		}
		pos := strings.IndexAny(line, " \t=")
		if pos < 0 {
			return errors.New("invalid SSH configuration line")
		}
		keyword := strings.ToLower(line[:pos])
		if keyword == "match" {
			current = nil
			p.warn("Skipped Match sections. No external commands are evaluated.")
			continue
		}
		if keyword != "host" && current == nil {
			continue
		}
		args, ok := fields(strings.TrimPrefix(strings.TrimSpace(line[pos:]), "="))
		if !ok || len(args) == 0 {
			return errors.New("invalid or incomplete SSH configuration value")
		}
		switch keyword {
		case "host":
			p.patterns += len(args)
			if len(p.blocks) >= maxItems || len(args) > 64 || p.patterns > maxItems*2 {
				return limit
			}
			p.blocks = append(p.blocks, block{patterns: args})
			current = &p.blocks[len(p.blocks)-1]
			for i, name := range args {
				if len(name) > 255 {
					return limit
				}
				args[i] = strings.ToLower(name)
				if !strings.ContainsAny(name, "*!?") {
					if len(p.aliases) >= maxItems {
						return limit
					}
					p.aliases[args[i]] = name
				}
			}
		case "include":
			if len(current.patterns) != 1 || current.patterns[0] != "*" {
				p.warn("Skipped a conditional Include.")
				continue
			}
			p.includes += len(args)
			if p.includes > 64 {
				return limit
			}
			for _, pattern := range args {
				if err := p.include(pattern, depth); err != nil {
					return err
				}
			}
			// A nested parse may have reallocated the blocks slice.
			p.blocks = append(p.blocks, block{patterns: []string{"*"}})
			current = &p.blocks[len(p.blocks)-1]
		case "user", "hostname", "port", "identityfile", "proxyjump", "proxycommand", "hostkeyalias", "certificatefile":
			if len(current.options) >= 128 || len(args[0]) > 2048 {
				return limit
			}
			if len(args) != 1 && keyword != "proxycommand" {
				return errors.New("expected one value for an SSH destination option")
			}
			current.options = append(current.options, option{keyword, args[0]})
		}
	}
	if scanner.Err() != nil || managed {
		return errors.New("incomplete SSH config or managed block")
	}
	return nil
}

func (b block) matches(alias string) bool {
	matched := false
	for _, pattern := range b.patterns {
		pattern, negated := strings.CutPrefix(pattern, "!")
		hit, err := filepath.Match(pattern, alias)
		if err == nil && hit {
			if negated {
				return false
			}
			matched = true
		}
	}
	return matched
}

// resolve applies the first value for each scalar and accumulates identity
// choices. An unsupported proxy must never silently turn into a direct route.
func (p *parser) resolve(alias string) (Target, []string, bool) {
	t := Target{Alias: alias, Port: 22}
	values := make(map[string]string)
	var identities []string
	lower := strings.ToLower(alias)
	for _, b := range p.blocks {
		if !b.matches(lower) {
			continue
		}
		for _, o := range b.options {
			if o.name == "identityfile" {
				if !slices.Contains(identities, o.value) {
					if len(identities) >= 16 {
						return Target{}, nil, false
					}
					identities = append(identities, o.value)
				}
			} else if values[o.name] == "" {
				values[o.name] = o.value
			}
		}
	}
	t.Host = strings.ReplaceAll(values["hostname"], "%h", alias)
	if t.Host == "" {
		t.Host = alias
	}
	t.User = values["user"]
	if value := values["port"]; value != "" {
		port, err := strconv.Atoi(value)
		if err != nil {
			return Target{}, nil, false
		}
		t.Port = port
	}
	t.Jump = values["proxyjump"]
	if strings.EqualFold(t.Jump, "none") {
		t.Jump = ""
	}
	for _, key := range []string{"proxycommand", "hostkeyalias", "certificatefile"} {
		if values[key] != "" && !strings.EqualFold(values[key], "none") {
			return Target{}, nil, false
		}
	}
	if !t.Valid() {
		return Target{}, nil, false
	}
	var names []string
	login := t.User
	if login == "" {
		login = "%r" // A local default username cannot be inferred from a copied setup.
	}
	expand := strings.NewReplacer("%h", t.Host, "%n", alias, "%p", strconv.Itoa(t.Port), "%r", login)
	for _, path := range identities {
		if strings.EqualFold(path, "none") {
			continue
		}
		path = p.source.relative(expand.Replace(path))
		if path == "" {
			p.warn("A key path outside this folder or using unsupported expansion requires manual selection.")
		}
		if !slices.Contains(names, path) {
			names = append(names, path)
		}
	}
	if len(identities) > 0 && len(names) == 0 {
		return t, []string{""}, true
	}
	return t, names, true
}
