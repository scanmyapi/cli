package commands

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultReleaseRepository = "scanmyapi/cli"
	maxReleaseMetadata       = 1 << 20
	maxReleaseArchive        = 64 << 20
	maxReleaseBinary         = 64 << 20
)

var releaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$`)
var releaseRepositoryName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

type versionParts struct {
	numbers    [3]uint64
	prerelease bool
}

func parseReleaseTag(tag string) (versionParts, bool) {
	parts := releaseTag.FindStringSubmatch(tag)
	if parts == nil {
		return versionParts{}, false
	}
	version := versionParts{prerelease: parts[4] != ""}
	for i, part := range parts[1:4] {
		number, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return versionParts{}, false
		}
		version.numbers[i] = number
	}
	return version, true
}

func cmdUpdate(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("update")
	check := fs.Bool("check", false, "check for the latest stable release without installing it")
	pos, err := parse(fs, args)
	if err != nil {
		return e.parseFailed("update", fs, err)
	}
	if len(pos) != 0 {
		return e.usage("update takes no arguments")
	}
	return updateCLI(ctx, e, newReleaseHTTPClient(), Version, ReleaseRepository, runtime.GOOS, runtime.GOARCH, *check)
}

func updateCLI(ctx context.Context, e *Env, httpClient *http.Client, current, repository, system, arch string, check bool) int {
	installed, comparable := parseReleaseTag(current)
	releaseBuild := repository != "" && comparable
	if !check && !releaseBuild {
		return e.usage("this is a development build; install a release from https://github.com/%s/releases/latest", defaultReleaseRepository)
	}
	if repository == "" {
		repository = defaultReleaseRepository
	}
	parts := strings.Split(repository, "/")
	if !releaseRepositoryName.MatchString(repository) || slices.Contains(parts, ".") || slices.Contains(parts, "..") {
		return e.usage("this build has an invalid release repository")
	}
	client := releaseClient{http: httpClient, repository: repository}
	tag, latest, err := client.latest(ctx)
	if err != nil {
		return e.exitFor(err)
	}
	if !releaseBuild {
		e.printf("Latest stable release: %s (running development build %s)\n", tag, current)
		return ExitOK
	}
	comparison := slices.Compare(latest.numbers[:], installed.numbers[:])
	if comparison < 0 || (comparison == 0 && !installed.prerelease) {
		e.printf("scanmyapi %s is up to date (latest stable release: %s)\n", current, tag)
		return ExitOK
	}
	if check {
		e.printf("Update available: %s → %s\n", current, tag)
		return ExitOK
	}
	if (system != "darwin" && system != "linux") || (arch != "amd64" && arch != "arm64") {
		return e.usage("in-place updates are available on macOS and Linux (AMD64 and ARM64); download %s from https://github.com/%s/releases/tag/%s", tag, repository, tag)
	}
	path, err := os.Executable()
	if err != nil {
		return e.exitFor(err)
	}
	e.printf("Updating scanmyapi from %s to %s…\n", current, tag)
	if err := client.install(ctx, path, tag, system, arch); err != nil {
		return e.exitFor(err)
	}
	e.printf("Updated %s to %s (checksum verified)\n", path, tag)
	return ExitOK
}

func newReleaseHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 90 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			switch req.URL.Host {
			case "api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
				if req.URL.Scheme == "https" && req.URL.User == nil && len(via) < 10 {
					return nil
				}
			}
			return fmt.Errorf("refused an unexpected release redirect")
		},
	}
}

type releaseClient struct {
	http       *http.Client
	repository string
}

func (c releaseClient) latest(ctx context.Context) (string, versionParts, error) {
	data, err := c.download(ctx, "https://api.github.com/repos/"+c.repository+"/releases/latest", maxReleaseMetadata)
	if err != nil {
		return "", versionParts{}, fmt.Errorf("check for updates: %w", err)
	}
	var release struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(data, &release); err != nil {
		return "", versionParts{}, fmt.Errorf("read latest release: %w", err)
	}
	version, valid := parseReleaseTag(release.Tag)
	if !valid || version.prerelease || release.Draft || release.Prerelease {
		return "", versionParts{}, fmt.Errorf("GitHub did not return a published stable release")
	}
	return release.Tag, version, nil
}

func (c releaseClient) download(ctx context.Context, url string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "scanmyapi-cli/"+Version)
	resp, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", request.URL.Path, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds the download size limit", request.URL.Path)
	}
	return data, nil
}

func (c releaseClient) install(ctx context.Context, path, tag, system, arch string) error {
	installed, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !installed.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular executable; update it through its installer", path)
	}
	base := "https://github.com/" + c.repository + "/releases/download/" + tag + "/"
	archive := fmt.Sprintf("scanmyapi-%s-%s-%s.tar.gz", tag, system, arch)
	sums, err := c.download(ctx, base+"SHA256SUMS", maxReleaseMetadata)
	if err != nil {
		return fmt.Errorf("download checksums: %w", err)
	}
	want, err := archiveChecksum(sums, archive)
	if err != nil {
		return err
	}
	data, err := c.download(ctx, base+archive, maxReleaseArchive)
	if err != nil {
		return fmt.Errorf("download release archive: %w", err)
	}
	if sha256.Sum256(data) != want {
		return fmt.Errorf("checksum mismatch for %s", archive)
	}
	return replaceFromArchive(ctx, path, installed, data)
}

func archiveChecksum(sums []byte, archive string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	var found bool
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != archive {
			continue
		}
		decoded, err := hex.DecodeString(fields[0])
		if err != nil || len(decoded) != sha256.Size || found {
			return digest, fmt.Errorf("invalid checksum entry for %s", archive)
		}
		copy(digest[:], decoded)
		found = true
	}
	if !found {
		return digest, fmt.Errorf("SHA256SUMS lists no checksum for %s", archive)
	}
	return digest, nil
}

func replaceFromArchive(ctx context.Context, path string, installed os.FileInfo, data []byte) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("read release archive: %w", err)
	}
	defer gz.Close()
	tarReader := tar.NewReader(io.LimitReader(gz, maxReleaseBinary+maxReleaseMetadata))
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			return fmt.Errorf("release archive does not contain scanmyapi")
		}
		if err != nil {
			return fmt.Errorf("read release archive: %w", err)
		}
		if header.Name != "scanmyapi" {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size < 1 || header.Size > maxReleaseBinary {
			return fmt.Errorf("release archive contains an invalid scanmyapi binary")
		}
		return replaceExecutable(ctx, path, installed, tarReader)
	}
}

func replaceExecutable(ctx context.Context, path string, installed os.FileInfo, binary io.Reader) error {
	stage, err := os.CreateTemp(filepath.Dir(path), ".scanmyapi-update-*")
	if err != nil {
		return fmt.Errorf("stage update beside %s: %w", path, err)
	}
	defer os.Remove(stage.Name())
	defer stage.Close()
	if _, err := io.Copy(stage, binary); err != nil {
		return fmt.Errorf("write update: %w", err)
	}
	if err := stage.Chmod(installed.Mode().Perm()); err != nil {
		return err
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(installed, current) {
		return fmt.Errorf("%s changed during the update; run scanmyapi update again", path)
	}
	if err := os.Rename(stage.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
