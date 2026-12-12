package commands

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func releaseFixture(t *testing.T, assets map[string][]byte) *http.Client {
	t.Helper()
	return &http.Client{Transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
		data, ok := assets[req.URL.String()]
		if !ok {
			t.Errorf("unexpected update request: %s", req.URL)
			return nil, fmt.Errorf("unexpected update request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
}

func TestUpdateChecksThePublishedReleaseWithoutDownloadingAssets(t *testing.T) {
	for _, tc := range []struct {
		name, current, repository, latest, want string
		check                                   bool
		code                                    int
	}{
		{"stable", "v1.2.9", "acme/cli", "v1.2.10", "Update available: v1.2.9", true, ExitOK},
		{"current", "v1.2.10", "acme/cli", "v1.2.10", "is up to date", false, ExitOK},
		{"no downgrade", "v1.3.0", "acme/cli", "v1.2.10", "is up to date", false, ExitOK},
		{"prerelease", "v1.2.10-rc.1", "acme/cli", "v1.2.10", "Update available", true, ExitOK},
		{"development", "v1.2.9-3-gabc123", "", "v1.2.10", "running development build", true, ExitOK},
		{"development install", "v1.2.9", "", "", "this is a development build", false, ExitUsage},
		{"windows install", "v1.2.9", "acme/cli", "v1.2.10", "https://github.com/acme/cli/releases/tag/v1.2.10", false, ExitUsage},
		{"invalid latest tag", "v1.2.9", "acme/cli", "v1.2.10-rc.1", "did not return a published stable release", true, ExitFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := tc.repository
			if repo == "" {
				repo = defaultReleaseRepository
			}
			fixtures := map[string][]byte{}
			if tc.latest != "" {
				fixtures["https://api.github.com/repos/"+repo+"/releases/latest"] = []byte(fmt.Sprintf(`{"tag_name":%q}`, tc.latest))
			}
			var output bytes.Buffer
			e := Env{Stdout: &output, Stderr: &output}
			got := updateCLI(context.Background(), &e, releaseFixture(t, fixtures), tc.current, tc.repository, "windows", "amd64", tc.check)
			if got != tc.code || !strings.Contains(output.String(), tc.want) {
				t.Fatalf("exit %d, output %q, want exit %d containing %q", got, &output, tc.code, tc.want)
			}
		})
	}
}

func updateArchive(t *testing.T, header *tar.Header, contents string) []byte {
	t.Helper()
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	tw := tar.NewWriter(gz)
	header.Size = int64(len(contents))
	if err := tw.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, contents); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestReleaseUpdateReplacesOnlyAfterVerifyingTheArchive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("in-place replacement is supported on macOS and Linux")
	}
	const base = "https://github.com/acme/cli/releases/download/v1.2.10/"
	const name = "scanmyapi-v1.2.10-darwin-arm64.tar.gz"
	const replacement = "fixture binary"
	good := updateArchive(t, &tar.Header{Name: "scanmyapi", Mode: 0o755, Typeflag: tar.TypeReg}, replacement)
	linked := updateArchive(t, &tar.Header{Name: "scanmyapi", Linkname: "/tmp/other", Typeflag: tar.TypeSymlink}, "")
	for _, tc := range []struct {
		name, checksumFile, wantError string
		archive                       []byte
	}{
		{"valid", name, "", good},
		{"checksum mismatch", name, "checksum mismatch", []byte("corrupt download")},
		{"missing checksum", "another-file", "lists no checksum", nil},
		{"symlink", name, "invalid scanmyapi binary", linked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "scanmyapi")
			if err := os.WriteFile(path, []byte("original"), 0o755); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(good)
			if tc.name == "symlink" {
				sum = sha256.Sum256(linked)
			}
			assets := map[string][]byte{base + "SHA256SUMS": []byte(fmt.Sprintf("%x  %s\n", sum, tc.checksumFile))}
			if tc.archive != nil {
				assets[base+name] = tc.archive
			}
			client := releaseClient{http: releaseFixture(t, assets), repository: "acme/cli"}
			err := client.install(context.Background(), path, "v1.2.10", "darwin", "arm64")
			want := replacement
			if tc.wantError != "" {
				want = "original"
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("install error = %v, want %q", err, tc.wantError)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != want {
				t.Fatalf("installed binary = %q, %v, want %q", data, err, want)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0o755 {
				t.Fatalf("installed binary mode = %v, %v", info, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("unexpected files left in the binary directory: %v, %v", entries, err)
			}
		})
	}
}

func TestUpdaterRejectsOffSiteOrInsecureRedirects(t *testing.T) {
	client := newReleaseHTTPClient()
	for _, url := range []string{"http://github.com/scanmyapi/cli", "https://example.com/archive"} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if client.CheckRedirect(req, nil) == nil {
			t.Errorf("unexpectedly accepted redirect to %s", url)
		}
	}
}
