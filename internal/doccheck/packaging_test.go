package doccheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func readRepoFile(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(append([]string{"..", ".."}, parts...)...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func TestPackagingVerificationUsesPublishedReleaseNotPRs(t *testing.T) {
	data := []byte(readRepoFile(t, ".github", "workflows", "ci-packaging.yml"))
	if hasPullRequestTrigger(data) {
		t.Fatal("ci-packaging.yml must not run on pull requests: it installs published release artifacts through Homebrew and Nix")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Content) == 0 {
		t.Fatal("empty workflow")
	}
	on := yamlMappingValue(doc.Content[0], "on")
	if yamlMappingValue(on, "workflow_run") == nil {
		t.Error("ci-packaging.yml must be release-gated with workflow_run on the release workflow")
	}
	if yamlMappingValue(on, "schedule") == nil && yamlMappingValue(on, "workflow_dispatch") == nil {
		t.Error("ci-packaging.yml must also be scheduled or manually dispatchable")
	}

	text := string(data)
	for _, want := range []string{
		"gh release download",
		"sha256sum -c soroauth-packaging-checksums.txt",
		"shasum -a 256 -c soroauth-packaging-checksums.txt",
		"brew install --formula soroauth/local/soroauth",
		"brew test soroauth/local/soroauth",
		"wrong.rb",
		"negative control",
		"nix flake metadata",
		".locks.nodes.nixpkgs.locked.rev",
		".locks.nodes.nixpkgs.locked.narHash",
		`nix build "${FLAKE_REF}#"`,
		"github:${{ github.repository }}/${{ needs.resolve.outputs.tag }}",
		`want="soroauth ${TAG#v}"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("ci-packaging.yml missing %q", want)
		}
	}
}

func TestReleasePublishesPackagingAssets(t *testing.T) {
	release := readRepoFile(t, ".github", "workflows", "release.yml")
	for _, want := range []string{
		"soroauth-packaging-checksums.txt",
		"name: soroauth-packaging",
		"name: soroauth-packaging\n          path: dist",
		"--checksums dist/soroauth-packaging-checksums.txt",
		"--out dist/soroauth.rb",
		"name: soroauth-packaging\n          path: dist\n",
	} {
		if !strings.Contains(release, want) {
			t.Errorf("release.yml missing %q", want)
		}
	}
	if strings.Contains(release, "name: soroauth-formula") {
		t.Error("release.yml still uploads only the formula under soroauth-formula; the release needs tarballs and packaging checksums too")
	}
	if strings.Contains(release, "--checksums checksums.txt") {
		t.Error("formula packaging must not use checksums.txt: that name belongs to scripts/reproduce.sh's binary checksums")
	}
}

func TestPackagingChecksumNameDoesNotCollideWithReproducibility(t *testing.T) {
	gen := readRepoFile(t, "scripts", "gen-formula.sh")
	if !strings.Contains(gen, "soroauth-packaging-checksums.txt") {
		t.Error("gen-formula.sh must document/use soroauth-packaging-checksums.txt")
	}
	tmpl := readRepoFile(t, "packaging", "homebrew", "soroauth.rb.tmpl")
	if !strings.Contains(tmpl, "soroauth-packaging-checksums.txt") {
		t.Error("formula template still refers to the colliding checksums.txt name")
	}
	verify := readRepoFile(t, "scripts", "verify-release.sh")
	if !strings.Contains(verify, "*.tar.gz") {
		t.Error("verify-release.sh collect_binaries must skip packaging tarballs")
	}
}
