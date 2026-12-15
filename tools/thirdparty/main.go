// Command thirdparty writes the license texts of everything the bond executable contains: Go, the Go modules it uses,
// and the programs tools/fetch gets for embedding. Their licenses ask for that where the executable is distributed.
// build.sh runs this before building; anything without a license is an error, so a new dependency can't go unnoticed.
//
// The file is the same for every platform, so the programs of all platforms have to be fetched: after a fetch with
// --target, this fails.
//
//	go run ./tools/thirdparty LICENSES-third-party.txt
package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	command      = "./cmd/bond"
	manifestPath = "tools/manifest.json"
	licenseDir   = "tools/licenses"
)

// platforms are the operating systems the executable is built for; each can need other modules.
var platforms = []string{"windows", "linux", "darwin"}

const intro = `The bond executable contains the software listed here, under the licenses that follow.
BOND's own license is in the file LICENSE.
`

// lgpl is the license's full text, from https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt. The LGPL asks for a copy
// of itself with every binary, but 7-Zip's License.txt only says where to get one.
//
//go:embed LGPL-2.1.txt
var lgpl []byte

var separator = strings.Repeat("=", 78)

// component is something the executable contains.
type component struct {
	title, url, text string
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: thirdparty FILE")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "thirdparty:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	list, err := goComponents()
	if err != nil {
		return err
	}
	embedded, err := embeddedComponents()
	if err != nil {
		return err
	}
	list = append(list, embedded...)
	var b strings.Builder
	b.WriteString(intro)
	for _, c := range list {
		fmt.Fprintf(&b, "\n%s\n%s\n%s\n%s\n\n%s\n", separator, c.title, c.url, separator, c.text)
	}
	if old, err := os.ReadFile(path); err == nil && normalize(old)+"\n" == b.String() {
		return nil // keeps the file's time
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// goComponents returns Go and the modules whose packages the command imports, directly or not. go.mod would also list
// modules that only tests or other platforms need.
func goComponents() ([]component, error) {
	root, err := goOutput(platforms[0], "env", "GOROOT")
	if err != nil {
		return nil, err
	}
	root = strings.TrimSpace(root)
	// Arch Linux keeps Go's license apart from the rest of Go.
	if _, err := os.Stat(filepath.Join(root, "LICENSE")); errors.Is(err, os.ErrNotExist) {
		root = "/usr/share/licenses/go"
	}
	// Go's version isn't named: the file would then change with every Go release, and its license doesn't.
	text, err := licenseText(root)
	if err != nil {
		return nil, fmt.Errorf("Go: %w", err)
	}
	list := []component{{"Go: runtime and standard library", "https://go.dev", text}}

	var lines []string
	for _, platform := range platforms {
		out, err := goOutput(platform, "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}",
			command)
		if err != nil {
			return nil, err
		}
		lines = append(lines, strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")...)
	}
	slices.Sort(lines)
	for _, line := range slices.Compact(lines) {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[2] == "" {
			return nil, fmt.Errorf("unexpected output of go list: %q", line)
		}
		text, err := licenseText(f[2])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f[0], err)
		}
		list = append(list, component{f[0] + " " + f[1], "https://pkg.go.dev/" + f[0] + "@" + f[1], text})
	}
	return list, nil
}

// manifest is the part of tools/manifest.json that matters here.
type manifest struct {
	Tools map[string]struct {
		Version  string `json:"version"`
		Source   string `json:"source"`
		Binaries []struct {
			Target        string `json:"target"`
			File          string `json:"file"`
			LicenseSHA256 string `json:"licenseSha256"`
		} `json:"binaries"`
	} `json:"tools"`
}

// embeddedComponents returns the programs tools/fetch has put in place. One program can come under different terms on
// different platforms (7-Zip for Windows has no unRAR code), so each text is listed once, with the platforms it is for.
func embeddedComponents() ([]component, error) {
	b, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", manifestPath, err)
	}

	var list []component
	needsLGPL := false
	for _, name := range slices.Sorted(maps.Keys(m.Tools)) {
		tool := m.Tools[name]
		// The LGPL asks for the source of the very version that is distributed. A version bump that forgets this URL
		// would leave a link that works and is wrong.
		if tool.Version == "" || !strings.Contains(tool.Source, tool.Version) {
			return nil, fmt.Errorf("%s: the source %q in %s is not that of version %q", name, tool.Source, manifestPath, tool.Version)
		}
		var texts []string
		targets := map[string][]string{}
		for _, bin := range tool.Binaries {
			path := filepath.Join(licenseDir, bin.File+".txt")
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("%s: %w; run: go run ./tools/fetch", name, err)
			}
			// A file left over from before a version bump has the terms of another version.
			if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != bin.LicenseSHA256 {
				return nil, fmt.Errorf("%s: %s is not the license %s pins; run: go run ./tools/fetch", name, path, manifestPath)
			}
			text := normalize(b)
			if targets[text] == nil {
				texts = append(texts, text)
			}
			targets[text] = append(targets[text], bin.Target)
			needsLGPL = needsLGPL || strings.Contains(text, "GNU LGPL")
		}
		for _, text := range texts {
			title := fmt.Sprintf("%s %s, embedded in bond for %s", name, tool.Version, strings.Join(targets[text], ", "))
			list = append(list, component{title, "Source code: " + tool.Source, text})
		}
	}
	if needsLGPL {
		list = append(list, component{"GNU LGPL: the full text of the license named above", "https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html", normalize(lgpl)})
	}
	return list, nil
}

// goOutput runs the go command for a platform.
func goOutput(platform string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS="+platform, "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w\n%s", args[0], err, stderr.String())
	}
	return string(out), nil
}

// licenseText returns the texts of all license and notice files in dir.
func licenseText(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var texts []string
	licensed := false
	for _, e := range entries {
		name := strings.ToUpper(e.Name())
		license := strings.HasPrefix(name, "LICENSE") || strings.HasPrefix(name, "LICENCE") || strings.HasPrefix(name, "COPYING")
		if e.IsDir() || !license && !strings.HasPrefix(name, "NOTICE") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return "", err
		}
		texts = append(texts, normalize(b))
		licensed = licensed || license
	}
	if !licensed {
		return "", errors.New("no license file in " + dir)
	}
	return strings.Join(texts, "\n\n"), nil
}

// normalize gives a text LF line ends and no empty lines around it.
func normalize(b []byte) string {
	return strings.Trim(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
}
