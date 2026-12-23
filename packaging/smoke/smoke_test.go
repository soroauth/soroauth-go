// Package smoke_test keeps the shared binding smoke image honest without
// building it: every binding has a smoke test, every base image is pinned by
// digest, and the pinned runtimes agree with what the repository declares.
package smoke_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func TestEveryBindingHasASmokeTest(t *testing.T) {
	bindings, err := os.ReadDir("../../bindings")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bindings {
		if !b.IsDir() {
			continue
		}
		if _, err := os.Stat(b.Name() + ".sh"); err != nil {
			t.Errorf("bindings/%s has no packaging/smoke/%s.sh", b.Name(), b.Name())
		}
	}
}

func TestBaseImagesArePinnedByDigest(t *testing.T) {
	froms := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(read(t, "Dockerfile"), -1)
	if len(froms) == 0 {
		t.Fatal("no FROM lines")
	}
	pinned := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	for _, from := range froms {
		if !pinned.MatchString(from[1]) {
			t.Errorf("%s is not pinned by digest", from[1])
		}
	}
}

func TestRuntimesMatchTheRepositoryPins(t *testing.T) {
	dockerfile := read(t, "Dockerfile")
	for name, source := range map[string]struct{ file, pattern, image string }{
		"go":   {"../../go.mod", `(?m)^(?:toolchain go|go )(\d+\.\d+\.\d+)`, "golang:%s-"},
		"rust": {"../../bindings/rust/rust-toolchain.toml", `channel = "([^"]+)"`, "rust:%s-"},
		"jdk":  {"../../bindings/jvm/pom.xml", `<maven.compiler.release>(\d+)<`, "eclipse-temurin:%s-jdk"},
		"node": {"../../bindings/node/package.json", `"node": ">=(\d+)`, "node:%s-"},
	} {
		m := regexp.MustCompile(source.pattern).FindStringSubmatch(read(t, source.file))
		if m == nil {
			t.Errorf("%s: no version in %s", name, source.file)
			continue
		}
		if want := strings.Replace(source.image, "%s", m[1], 1); !strings.Contains(dockerfile, want) {
			t.Errorf("%s: the Dockerfile does not use %q, the version %s declares", name, want, source.file)
		}
	}
}
