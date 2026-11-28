package docs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/fuzztape"
	"github.com/tmc/go-iroh/internal/fuzztape/faults"
	"github.com/tmc/go-iroh/internal/fuzztape/stats"
	"github.com/tmc/go-iroh/key"
)

// syncFaultsMachine drives two MemoryStore peers through interleaved mutations,
// tape-armed I/O faults (read errors, write errors, short/torn writes), and
// set-reconciliation sync rounds over io.Pipe streams wrapped in
// faults.ReadWriter.
//
// Invariants:
//   - No mid-sync fault ever admits an invalid/corrupted entry or loses a
//     non-superseded entry from either peer.
//   - After arbitrary interrupted/torn syncs, a single clean sync converges
//     both peers to the exact reference union of all inserted entries.
type syncFaultsMachine struct {
	t         *fuzztape.T
	ns        NamespaceSecret
	authors   []Author
	peerA     key.EndpointID
	peerB     key.EndpointID
	storeA    *MemoryStore
	storeB    *MemoryStore
	rwA       *faults.ReadWriter
	rwB       *faults.ReadWriter
	expected  map[string]SignedEntry
	allSigned map[string]SignedEntry
	nextTS    uint64
}

type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p pipeEnd) Close() {
	_ = p.r.Close()
	_ = p.w.Close()
}

func newSyncFaultsMachine(t *fuzztape.T) *syncFaultsMachine {
	var nsSeed, a1Seed, a2Seed, pASeed, pBSeed [32]byte
	nsSeed[0] = 0x10
	a1Seed[0] = 0x21
	a2Seed[0] = 0x22
	pASeed[0] = 0x31
	pBSeed[0] = 0x32

	m := &syncFaultsMachine{
		t:         t,
		ns:        NewNamespaceSecret(nsSeed),
		authors:   []Author{NewAuthor(a1Seed), NewAuthor(a2Seed)},
		peerA:     key.EndpointID(key.NewSecretKey(pASeed).Public()),
		peerB:     key.EndpointID(key.NewSecretKey(pBSeed).Public()),
		storeA:    NewMemoryStore(),
		storeB:    NewMemoryStore(),
		rwA:       &faults.ReadWriter{},
		rwB:       &faults.ReadWriter{},
		expected:  make(map[string]SignedEntry),
		allSigned: make(map[string]SignedEntry),
		nextTS:    1,
	}

	t.Cleanup(func() {
		// Run one clean sync on unwrapped pipes and verify both peers converge
		// to the exact expected entry set.
		if err := m.runSync(true, false); err != nil {
			t.Fatalf("final clean sync A->B failed: %v", err)
		}
		gotA := snapshotNamespace(m.storeA, m.ns.ID())
		gotB := snapshotNamespace(m.storeB, m.ns.ID())
		if err := compareSnapshots(gotA, m.expected); err != nil {
			t.Fatalf("storeA after clean sync: %v", err)
		}
		if err := compareSnapshots(gotB, m.expected); err != nil {
			t.Fatalf("storeB after clean sync: %v", err)
		}
	})
	return m
}

func (m *syncFaultsMachine) makeEntry(t *fuzztape.T) SignedEntry {
	author := m.authors[t.IntN(len(m.authors))]
	k := storeMachineKeys[t.IntN(len(storeMachineKeys))]
	hash := storeMachineHashes[t.IntN(len(storeMachineHashes))]
	// Mix monotonically increasing timestamps with occasional collisions.
	ts := m.nextTS
	if t.IntN(3) != 0 {
		m.nextTS++
	}
	id := NewRecordIdentifier(m.ns.ID(), author.ID(), k)
	// Content length is uniquely determined by the content hash in real blobs.
	rec := NewRecord(hash, uint64(hash[0])*16, ts)
	entry := Entry{ID: id, Record: rec}
	return SignedEntry{
		Entry:     entry,
		Signature: SignEntry(entry, m.ns, author),
	}
}

func (m *syncFaultsMachine) recordExpected(se SignedEntry) {
	e := se.Entry
	// Track every signed entry ever minted so Check can verify no corrupted
	// entry is ever admitted.
	m.allSigned[entryKey(e)] = se

	for _, existing := range m.expected {
		if isKeyPrefix(existing.Entry.ID, e.ID) && e.Record.Compare(existing.Entry.Record) <= 0 {
			return
		}
	}
	for k, existing := range m.expected {
		if isKeyPrefix(e.ID, existing.Entry.ID) && e.Record.Compare(existing.Entry.Record) >= 0 {
			delete(m.expected, k)
		}
	}
	m.expected[string(e.ID.bytes())] = se
}

func entryKey(e Entry) string {
	var b bytes.Buffer
	b.Write(e.ID.bytes())
	b.Write(e.Record.Hash[:])
	return b.String()
}

func (m *syncFaultsMachine) putOn(t *fuzztape.T, store *MemoryStore) {
	se := m.makeEntry(t)
	store.Put(se)
	m.recordExpected(se)
}

// runSync executes one two-peer reconciliation round. When useFaults is true,
// the pipe endpoints are routed through m.rwA and m.rwB so any tape-armed
// faults fire during Init or Handler.run.
func (m *syncFaultsMachine) runSync(aInitiates bool, useFaults bool) error {
	rAB, wAB := io.Pipe()
	rBA, wBA := io.Pipe()
	endA := pipeEnd{r: rBA, w: wAB}
	endB := pipeEnd{r: rAB, w: wBA}
	defer endA.Close()
	defer endB.Close()

	var rwA, rwB io.ReadWriter = endA, endB
	if useFaults {
		m.rwA.RW = endA
		m.rwB.RW = endB
		rwA = m.rwA
		rwB = m.rwB
	}

	var (
		initStore, accStore *MemoryStore
		initRW, accRW       io.ReadWriter
		initPeer, accPeer   key.EndpointID
	)
	if aInitiates {
		initStore, accStore = m.storeA, m.storeB
		initRW, accRW = rwA, rwB
		initPeer, accPeer = m.peerA, m.peerB
	} else {
		initStore, accStore = m.storeB, m.storeA
		initRW, accRW = rwB, rwA
		initPeer, accPeer = m.peerB, m.peerA
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var accErr error
	accEnd := endB
	initEnd := endA
	if !aInitiates {
		accEnd = endA
		initEnd = endB
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		msg, err := readSyncFrame(accRW)
		if err != nil {
			accErr = err
			accEnd.Close()
			return
		}
		if msg.Kind != syncMessageInit {
			accErr = errors.New("expected init message")
			accEnd.Close()
			return
		}
		h := Handler{Store: accStore}
		_, accErr = h.run(ctx, accRW, initPeer, msg.Namespace, msg.Message, true)
		if accErr != nil {
			accEnd.Close()
			return
		}
		// Half-close write side cleanly so the initiator reads io.EOF.
		_ = accEnd.w.Close()
	}()

	initMsg := initStore.InitialMessageInNamespace(m.ns.ID())
	initErr := writeSyncFrame(initRW, syncWireMessage{
		Kind:      syncMessageInit,
		Namespace: m.ns.ID(),
		Message:   initMsg,
	})
	if initErr == nil {
		h := Handler{Store: initStore}
		_, initErr = h.run(ctx, initRW, accPeer, m.ns.ID(), Message{}, false)
	}
	if initErr != nil {
		initEnd.Close()
	} else {
		_ = initEnd.w.Close()
	}
	wg.Wait()

	if !useFaults {
		if initErr != nil {
			return initErr
		}
		return accErr
	}
	return nil
}

func (m *syncFaultsMachine) checkStore(t *fuzztape.T, name string, store *MemoryStore) {
	got := snapshotNamespace(store, m.ns.ID())
	for id, se := range got {
		if err := se.Verify(); err != nil {
			t.Fatalf("%s: entry %x failed signature verification: %v", name, id, err)
		}
		if err := se.Entry.ValidateEmpty(); err != nil {
			t.Fatalf("%s: entry %x failed empty validation: %v", name, id, err)
		}
		if _, ok := m.allSigned[entryKey(se.Entry)]; !ok {
			t.Fatalf("%s: unknown/corrupted entry %+v admitted", name, se.Entry)
		}
	}
}

func snapshotNamespace(store *MemoryStore, ns NamespaceID) map[string]SignedEntry {
	out := make(map[string]SignedEntry)
	for _, se := range store.Entries() {
		if se.Entry.ID.Namespace() != ns {
			continue
		}
		out[string(se.Entry.ID.bytes())] = se
	}
	return out
}

func compareSnapshots(got, want map[string]SignedEntry) error {
	if len(got) != len(want) {
		return errors.New("entry count mismatch")
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		g, ok := got[k]
		if !ok {
			return errors.New("missing expected entry")
		}
		w := want[k]
		if !bytes.Equal(g.Entry.ID.bytes(), w.Entry.ID.bytes()) || g.Entry.Record != w.Entry.Record || g.Signature != w.Signature {
			return errors.New("entry content mismatch")
		}
	}
	return nil
}

func docsSyncFaultsMachine() fuzztape.Machine[*syncFaultsMachine] {
	readErrs := []error{io.ErrUnexpectedEOF, io.ErrClosedPipe}
	writeErrs := []error{io.ErrClosedPipe, io.ErrShortWrite}
	shortErrs := []error{io.ErrShortWrite, io.ErrClosedPipe}

	return fuzztape.Machine[*syncFaultsMachine]{
		Name:   "FuzzDocsSyncFaultsMachine",
		MaxOps: 40,
		Init:   newSyncFaultsMachine,
		Ops: []fuzztape.Op[*syncFaultsMachine]{
			{Name: "putA", Weight: 3, Apply: func(t *fuzztape.T, m *syncFaultsMachine) { m.putOn(t, m.storeA) }},
			{Name: "putB", Weight: 3, Apply: func(t *fuzztape.T, m *syncFaultsMachine) { m.putOn(t, m.storeB) }},
			faults.FailReadOp("failReadA", func(m *syncFaultsMachine) *faults.ReadWriter { return m.rwA }, readErrs...),
			faults.FailReadOp("failReadB", func(m *syncFaultsMachine) *faults.ReadWriter { return m.rwB }, readErrs...),
			faults.FailWriteOp("failWriteA", func(m *syncFaultsMachine) *faults.ReadWriter { return m.rwA }, writeErrs...),
			faults.FailWriteOp("failWriteB", func(m *syncFaultsMachine) *faults.ReadWriter { return m.rwB }, writeErrs...),
			faults.ShortWriteOp("shortWriteA", func(m *syncFaultsMachine) *faults.ReadWriter { return m.rwA }, 32, shortErrs...),
			faults.ShortWriteOp("shortWriteB", func(m *syncFaultsMachine) *faults.ReadWriter { return m.rwB }, 32, shortErrs...),
			{Name: "syncAB", Weight: 3, Apply: func(_ *fuzztape.T, m *syncFaultsMachine) { _ = m.runSync(true, true) }},
			{Name: "syncBA", Weight: 3, Apply: func(_ *fuzztape.T, m *syncFaultsMachine) { _ = m.runSync(false, true) }},
		},
		Check: func(t *fuzztape.T, m *syncFaultsMachine) {
			m.checkStore(t, "storeA", m.storeA)
			m.checkStore(t, "storeB", m.storeB)
		},
	}
}

func TestDocsSyncFaultsMachine(t *testing.T) {
	m := docsSyncFaultsMachine()
	ops, report := stats.Wrap(m.Ops)
	m.Ops = ops
	m.Run(t, 120)
	report.Log(t)
	if missing := report.Missing(); len(missing) != 0 {
		t.Fatalf("operations never applied: %v", missing)
	}
}

func FuzzDocsSyncFaultsMachine(f *testing.F) {
	docsSyncFaultsMachine().Fuzz(f)
}
