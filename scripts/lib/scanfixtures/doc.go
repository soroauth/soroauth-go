// Package scanfixtures holds the fixture corpus that proves each of the twelve
// checks in scripts/supply-chain-scan.sh fires on its positive fixture and
// stays quiet on its negative one.
//
// Each directory is one fixture, named NN-pos-what or NN-neg-what, where NN is
// the check number. Its files are laid out as they would be in a repository,
// with a .fixture suffix so that the real scan's filename-based checks (npm
// hooks, dependency files, binaries, workflows) do not see them here. The test
// strips the suffix, commits the files to a scratch repository and scans that
// commit, so the scanner's exclusion of this directory never excludes a
// fixture from being proven.
package scanfixtures
