package blobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/tmc/go-iroh/internal/fuzztape"
	"github.com/tmc/go-iroh/internal/fuzztape/budget"
	"github.com/tmc/go-iroh/internal/fuzztape/sched"
	"github.com/tmc/go-iroh/internal/fuzztape/stats"
)

const (
	gcMaxSeqBlobs      = 4
	gcMaxTempTags      = 6
	gcMaxConcurrentGCs = 2
)

var gcTagNames = []string{"t0", "t1", "t2", "t3", "t4", "t5"}

var gcRawPayloads = [][]byte{
	[]byte("gc-raw-alpha"),
	[]byte("gc-raw-beta-payload"),
	[]byte("gc-raw-gamma-0123456789"),
	[]byte("gc-raw-delta"),
	bytes.Repeat([]byte("e"), 256),
	bytes.Repeat([]byte("f"), 17*1024), // >16KiB chunk group so bao outboard is non-empty
}

type gcTrackedTempTag struct {
	id  uint64
	tag *TempTag
	val HashAndFormat
}

type gcRunSnapshot struct {
	id        int
	liveTags  map[string]HashAndFormat
	liveTemps map[uint64]HashAndFormat
	presentAt map[Hash]bool
	finished  bool
	checked   bool
	result    GCResult
	err       error
	markSeen  bool
	doneSeen  bool
}

type gcMachine struct {
	mu        sync.Mutex
	store     *FSStore
	scheduler *sched.Scheduler
	ledger    budget.Ledger

	blobs       map[Hash][]byte
	seqChildren map[Hash][]Hash
	present     map[Hash]bool
	allHashes   []Hash
	seqHashes   []Hash

	tags       map[string]HashAndFormat
	tempTags   []*gcTrackedTempTag
	nextTempID uint64
	activeGCs  int
	nextGCID   int
	runs       []*gcRunSnapshot
	violations []string
}

func gcMachineSpec() fuzztape.Machine[*gcMachine] {
	return fuzztape.Machine[*gcMachine]{
		Name:   "FuzzFSStoreGCMachine",
		Bubble: true,
		MaxOps: 24,
		Init: func(t *fuzztape.T) *gcMachine {
			store, err := NewFSStore(t.TempDir())
			if err != nil {
				t.Fatalf("NewFSStore: %v", err)
			}
			m := &gcMachine{
				store:       store,
				blobs:       make(map[Hash][]byte),
				seqChildren: make(map[Hash][]Hash),
				present:     make(map[Hash]bool),
				tags:        make(map[string]HashAndFormat),
			}
			// Cleanups run LIFO:
			// 1. ledger.Check runs last (after all temp tags and GC actors are released).
			// 2. final check + temp tag release + store.Close runs second.
			// 3. scheduler.Settle (registered by sched.New) runs first.
			m.ledger.Check(t)
			t.Cleanup(func() {
				m.checkInvariants(t, true)
				m.mu.Lock()
				remaining := slices.Clone(m.tempTags)
				m.tempTags = nil
				m.mu.Unlock()
				for _, tt := range remaining {
					if err := tt.tag.Close(); err != nil {
						t.Errorf("close temp tag %d: %v", tt.id, err)
					}
					m.ledger.Release("temp_tag")
				}
				if err := m.store.Close(); err != nil {
					t.Errorf("close store: %v", err)
				}
			})
			m.scheduler = sched.New(t)
			return m
		},
		Ops: []fuzztape.Op[*gcMachine]{
			{
				Name: "addRaw",
				Apply: func(t *fuzztape.T, m *gcMachine) {
					data := gcRawPayloads[t.IntN(len(gcRawPayloads))]
					hash, err := m.store.Add(data)
					if err != nil {
						t.Fatalf("Add raw: %v", err)
					}
					m.mu.Lock()
					m.recordBlobLocked(hash, data, nil)
					m.mu.Unlock()
				},
			},
			{
				Name: "addHashSeq",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.allHashes) > 0 && len(m.seqHashes) < gcMaxSeqBlobs
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					pool := slices.Clone(m.allHashes)
					m.mu.Unlock()
					count := 1 + t.IntN(min(3, len(pool)))
					children := make([]Hash, count)
					for i := range children {
						children[i] = pool[t.IntN(len(pool))]
					}
					seqBytes := NewHashSequence(children).Bytes()
					hash, err := m.store.Add(seqBytes)
					if err != nil {
						t.Fatalf("Add hash seq: %v", err)
					}
					m.mu.Lock()
					m.recordBlobLocked(hash, seqBytes, children)
					m.mu.Unlock()
				},
			},
			{
				Name: "setTagRaw",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.allHashes) > 0
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					hash := m.allHashes[t.IntN(len(m.allHashes))]
					m.mu.Unlock()
					name := gcTagNames[t.IntN(len(gcTagNames))]
					val := RawHash(hash)
					if err := m.store.SetTag(name, val); err != nil {
						t.Fatalf("SetTag(%q, Raw): %v", name, err)
					}
					m.mu.Lock()
					m.setTagLocked(name, val)
					m.mu.Unlock()
				},
			},
			{
				Name: "setTagHashSeq",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.seqHashes) > 0
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					hash := m.seqHashes[t.IntN(len(m.seqHashes))]
					m.mu.Unlock()
					name := gcTagNames[t.IntN(len(gcTagNames))]
					val := HashSeqHash(hash)
					if err := m.store.SetTag(name, val); err != nil {
						t.Fatalf("SetTag(%q, HashSeq): %v", name, err)
					}
					m.mu.Lock()
					m.setTagLocked(name, val)
					m.mu.Unlock()
				},
			},
			{
				// Tag the same HashSeq root as both Raw and HashSeq on distinct
				// tag names to exercise upstream iroh-blobs#317.
				Name: "setDualTag",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.seqHashes) > 0
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					hash := m.seqHashes[t.IntN(len(m.seqHashes))]
					m.mu.Unlock()
					rawIdx := t.IntN(len(gcTagNames))
					seqIdx := (rawIdx + 1 + t.IntN(len(gcTagNames)-1)) % len(gcTagNames)
					rawName, seqName := gcTagNames[rawIdx], gcTagNames[seqIdx]
					rawVal, seqVal := RawHash(hash), HashSeqHash(hash)
					if err := m.store.SetTag(rawName, rawVal); err != nil {
						t.Fatalf("SetTag(%q, Raw): %v", rawName, err)
					}
					if err := m.store.SetTag(seqName, seqVal); err != nil {
						t.Fatalf("SetTag(%q, HashSeq): %v", seqName, err)
					}
					m.mu.Lock()
					m.setTagLocked(rawName, rawVal)
					m.setTagLocked(seqName, seqVal)
					m.mu.Unlock()
				},
			},
			{
				Name: "deleteTag",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.tags) > 0
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					names := slices.Sorted(maps.Keys(m.tags))
					m.mu.Unlock()
					name := names[t.IntN(len(names))]
					deleted, err := m.store.DeleteTag(name)
					if err != nil {
						t.Fatalf("DeleteTag(%q): %v", name, err)
					}
					if !deleted {
						t.Fatalf("DeleteTag(%q) reported false for existing tag", name)
					}
					m.mu.Lock()
					delete(m.tags, name)
					for _, run := range m.runs {
						if !run.finished {
							delete(run.liveTags, name)
						}
					}
					m.mu.Unlock()
				},
			},
			{
				Name: "newTempTag",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.allHashes) > 0 && len(m.tempTags) < gcMaxTempTags
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					hash := m.allHashes[t.IntN(len(m.allHashes))]
					_, isSeq := m.seqChildren[hash]
					m.mu.Unlock()
					val := RawHash(hash)
					if isSeq && t.Bool() {
						val = HashSeqHash(hash)
					}
					tt, err := m.store.NewTempTag(val)
					if err != nil {
						t.Fatalf("NewTempTag(%+v): %v", val, err)
					}
					m.ledger.Acquire("temp_tag")
					m.mu.Lock()
					m.nextTempID++
					m.tempTags = append(m.tempTags, &gcTrackedTempTag{
						id:  m.nextTempID,
						tag: tt,
						val: val,
					})
					m.mu.Unlock()
				},
			},
			{
				Name: "closeTempTag",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return len(m.tempTags) > 0
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					i := t.IntN(len(m.tempTags))
					tt := m.tempTags[i]
					m.tempTags = slices.Delete(m.tempTags, i, i+1)
					for _, run := range m.runs {
						if !run.finished {
							delete(run.liveTemps, tt.id)
						}
					}
					m.mu.Unlock()
					if err := tt.tag.Close(); err != nil {
						t.Fatalf("TempTag.Close: %v", err)
					}
					m.ledger.Release("temp_tag")
				},
			},
			{
				Name: "startGC",
				When: func(m *gcMachine) bool {
					m.mu.Lock()
					defer m.mu.Unlock()
					return m.activeGCs < gcMaxConcurrentGCs
				},
				Apply: func(t *fuzztape.T, m *gcMachine) {
					m.mu.Lock()
					m.nextGCID++
					m.activeGCs++
					run := &gcRunSnapshot{
						id:        m.nextGCID,
						liveTags:  maps.Clone(m.tags),
						liveTemps: make(map[uint64]HashAndFormat, len(m.tempTags)),
						presentAt: maps.Clone(m.present),
					}
					for _, tt := range m.tempTags {
						run.liveTemps[tt.id] = tt.val
					}
					m.runs = append(m.runs, run)
					m.mu.Unlock()

					m.ledger.Acquire("gc")
					m.scheduler.Go("gc", func() {
						defer m.ledger.Release("gc")
						res, err := m.store.GCWithEvents(context.Background(), func(ev GCEvent) {
							switch ev.Kind {
							case GCEventMark:
								m.mu.Lock()
								run.markSeen = true
								m.mu.Unlock()
								m.scheduler.Yield()
							case GCEventDelete:
								m.mu.Lock()
								if m.isProtectedLocked(ev.Hash) {
									m.violations = append(m.violations, fmt.Sprintf("gc#%d deleted protected hash %s", run.id, ev.Hash.Short()))
								} else {
									m.present[ev.Hash] = false
								}
								m.mu.Unlock()
								m.scheduler.Yield()
							case GCEventDone:
								m.mu.Lock()
								run.doneSeen = true
								m.mu.Unlock()
							}
						})
						m.mu.Lock()
						run.result = res
						run.err = err
						run.finished = true
						m.activeGCs--
						m.mu.Unlock()
					})
				},
			},
			func() fuzztape.Op[*gcMachine] {
				op := sched.StepOp("step", func(m *gcMachine) *sched.Scheduler { return m.scheduler })
				op.Weight = 2
				return op
			}(),
			sched.SettleOp("settle", func(m *gcMachine) *sched.Scheduler { return m.scheduler }),
		},
		Check: func(t *fuzztape.T, m *gcMachine) {
			m.checkInvariants(t, false)
		},
	}
}

func (m *gcMachine) recordBlobLocked(hash Hash, data []byte, children []Hash) {
	if _, seen := m.blobs[hash]; !seen {
		m.blobs[hash] = slices.Clone(data)
		m.allHashes = append(m.allHashes, hash)
	}
	if children != nil {
		if _, seen := m.seqChildren[hash]; !seen {
			m.seqChildren[hash] = slices.Clone(children)
			m.seqHashes = append(m.seqHashes, hash)
		}
	}
	m.present[hash] = true
}

func (m *gcMachine) setTagLocked(name string, val HashAndFormat) {
	prev, existed := m.tags[name]
	m.tags[name] = val
	if existed && prev != val {
		for _, run := range m.runs {
			if !run.finished {
				delete(run.liveTags, name)
			}
		}
	}
}

func (m *gcMachine) expandTagLocked(val HashAndFormat, present map[Hash]bool, out map[Hash]struct{}) {
	if val.Hash == EmptyHash {
		return
	}
	out[val.Hash] = struct{}{}
	if val.Format.IsRaw() || !present[val.Hash] {
		return
	}
	for _, child := range m.seqChildren[val.Hash] {
		if child != EmptyHash {
			out[child] = struct{}{}
		}
	}
}

func (m *gcMachine) protectedNowLocked() map[Hash]struct{} {
	out := make(map[Hash]struct{})
	for _, val := range m.tags {
		m.expandTagLocked(val, m.present, out)
	}
	for _, tt := range m.tempTags {
		m.expandTagLocked(tt.val, m.present, out)
	}
	return out
}

func (m *gcMachine) isProtectedLocked(target Hash) bool {
	_, ok := m.protectedNowLocked()[target]
	return ok
}

func (m *gcMachine) checkInvariants(t *fuzztape.T, settled bool) {
	t.Helper()
	ctx := context.Background()

	m.mu.Lock()
	violations := slices.Clone(m.violations)
	protectedNow := m.protectedNowLocked()
	present := maps.Clone(m.present)
	blobs := make(map[Hash][]byte, len(m.blobs))
	for h, b := range m.blobs {
		blobs[h] = b
	}
	activeGCs := m.activeGCs
	var runs []gcRunSnapshot
	for _, r := range m.runs {
		if r.checked {
			continue
		}
		runs = append(runs, gcRunSnapshot{
			id:        r.id,
			liveTags:  maps.Clone(r.liveTags),
			liveTemps: maps.Clone(r.liveTemps),
			presentAt: maps.Clone(r.presentAt),
			finished:  r.finished,
			result:    r.result,
			err:       r.err,
			markSeen:  r.markSeen,
			doneSeen:  r.doneSeen,
		})
		if r.finished {
			r.checked = true
		}
	}
	m.mu.Unlock()

	if len(violations) > 0 {
		t.Fatalf("GC invariant violation after schedule [%s]: %v", m.scheduler, violations)
	}
	if settled && activeGCs != 0 {
		t.Fatalf("expected all GC actors settled, %d still active", activeGCs)
	}

	// Check every finished GC run succeeded and emitted mark+done, and that
	// every hash reachable from any tag that stayed live across the GC run
	// was not deleted.
	for _, run := range runs {
		if run.finished {
			if run.err != nil {
				t.Fatalf("gc#%d failed after schedule [%s]: %v", run.id, m.scheduler, run.err)
			}
			if !run.markSeen || !run.doneSeen {
				t.Fatalf("gc#%d missing lifecycle events (mark=%v done=%v)", run.id, run.markSeen, run.doneSeen)
			}
		}
		surviving := make(map[Hash]struct{})
		m.mu.Lock()
		for _, val := range run.liveTags {
			m.expandTagLocked(val, run.presentAt, surviving)
		}
		for _, val := range run.liveTemps {
			m.expandTagLocked(val, run.presentAt, surviving)
		}
		m.mu.Unlock()
		for hash := range surviving {
			if !run.presentAt[hash] {
				continue
			}
			got, err := ReadBlob(ctx, m.store, hash)
			if err != nil {
				t.Fatalf("hash %s protected across gc#%d missing after schedule [%s]: %v", hash.Short(), run.id, m.scheduler, err)
			}
			if !bytes.Equal(got, blobs[hash]) {
				t.Fatalf("hash %s bytes corrupted after gc#%d", hash.Short(), run.id)
			}
		}
	}

	// Every currently present blob that is reachable from a current persistent
	// or temp tag must exist and read back its exact bytes.
	for hash := range protectedNow {
		if !present[hash] {
			continue
		}
		got, err := ReadBlob(ctx, m.store, hash)
		if err != nil {
			t.Fatalf("protected hash %s missing after schedule [%s]: %v", hash.Short(), m.scheduler, err)
		}
		if !bytes.Equal(got, blobs[hash]) {
			t.Fatalf("protected hash %s bytes mismatch (got %d bytes, want %d)", hash.Short(), len(got), len(blobs[hash]))
		}
	}

	// Every blob currently in dataDir must open and read back its exact bytes,
	// with a matching outboard file.
	dataEntries, err := os.ReadDir(m.store.dataDir)
	if err != nil {
		t.Fatalf("ReadDir(dataDir): %v", err)
	}
	onDisk := make(map[Hash]struct{}, len(dataEntries))
	for _, entry := range dataEntries {
		if entry.IsDir() {
			continue
		}
		hash, err := ParseHash(entry.Name())
		if err != nil {
			continue
		}
		onDisk[hash] = struct{}{}
		want, ok := blobs[hash]
		if !ok {
			t.Fatalf("unexpected blob %s in dataDir", hash.Short())
		}
		got, err := ReadBlob(ctx, m.store, hash)
		if err != nil {
			t.Fatalf("ReadBlob(%s) failed for present file: %v", hash.Short(), err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("blob %s corrupted: got %d bytes, want %d", hash.Short(), len(got), len(want))
		}
		blob, err := m.store.Open(ctx, hash)
		if err != nil {
			t.Fatalf("Open(%s): %v", hash.Short(), err)
		}
		ob, err := blob.Outboard(ctx)
		if err != nil {
			t.Fatalf("Outboard(%s) missing for live blob: %v", hash.Short(), err)
		}
		if err := ob.Close(); err != nil {
			t.Fatalf("close outboard %s: %v", hash.Short(), err)
		}
	}

	// Once no GC is running, no orphaned outboard/<hash> may remain.
	if activeGCs == 0 {
		baoEntries, err := os.ReadDir(m.store.baoDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadDir(baoDir): %v", err)
		}
		for _, entry := range baoEntries {
			if entry.IsDir() {
				continue
			}
			hash, err := ParseHash(entry.Name())
			if err != nil {
				continue
			}
			if _, ok := onDisk[hash]; !ok {
				t.Fatalf("orphaned outboard %s remained after GC completed (schedule [%s])", hash.Short(), m.scheduler)
			}
		}
	}
}

func TestFSStoreGCMachine(t *testing.T) {
	m := gcMachineSpec()
	ops, report := stats.Wrap(m.Ops)
	m.Ops = ops
	m.Run(t, 30)
	report.Log(t)
	if missing := report.Missing(); len(missing) != 0 {
		t.Fatalf("operations never applied: %v", missing)
	}
}

func FuzzFSStoreGCMachine(f *testing.F) {
	gcMachineSpec().Fuzz(f)
}
