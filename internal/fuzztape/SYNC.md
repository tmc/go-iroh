# Synced from upstream

Vendored from `github.com/tmc/fuzztape` at
`bffa3161ab88328b685c20f9689cebd281d45895` on 2026-11-26, including tests.

Packages: root (`doc.go`, `exec.go`, `gen.go`, `machine.go`, `t.go`,
`tape.go`, `watchdog.go`), `budget`, `sched`, `repro` (replaces `trace`),
`stats`, `faults`, `model`, `splice` and `internal/fuzzfile`.

Import rewrite: `github.com/tmc/fuzztape` ->
`github.com/tmc/go-iroh/internal/fuzztape`. In `repro/repro_test.go`,
`TestGeneratedFileCompilesAndRuns` points its temporary `go.mod` replace at the
`github.com/tmc/go-iroh` repo root so it can import the vendored internal
package. Nothing else was changed.

Not vendored: `gen_go127*.go` (go1.27-only; go.mod is go 1.26), `tlaplus`,
`history`, `linear`, `corpus`, `cmd`, `plans`.
