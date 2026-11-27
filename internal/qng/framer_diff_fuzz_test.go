package quic

// Differential fuzzing of the go-iroh framer against a clean reference
// implementation (refFramer) without go-iroh's local performance divergences:
//   - hasSingleFrame single-frame hold-back in AppendStreamFrames
//   - streamMask / retransMask urgency bitmasks
//   - hasMaxDataFrame MAX_DATA coalescing
//   - UpdateSendWindow conn-blocked re-queueing
//
// Both framers are driven with identical mock streams, connection flow
// controllers, and operation tapes. After every operation, HasData, emitted
// frames, lengths, urgency ordering, single-frame invariants, and mask
// soundness are checked for exact equivalence.

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tmc/go-iroh/internal/qng/internal/ackhandler"
	"github.com/tmc/go-iroh/internal/qng/internal/monotime"
	"github.com/tmc/go-iroh/internal/qng/internal/protocol"
	"github.com/tmc/go-iroh/internal/qng/internal/utils"
	"github.com/tmc/go-iroh/internal/qng/internal/utils/minheap"
	"github.com/tmc/go-iroh/internal/qng/internal/utils/ringbuffer"
	"github.com/tmc/go-iroh/internal/qng/internal/wire"
	"github.com/tmc/go-iroh/internal/qng/quicvarint"
)

const diffNumStreams = 8

// ---------------------------------------------------------------------------
// refFramer: clean reference implementation without bitmasks or singleFrame
// hold-back, and with simple slice-based MAX_DATA coalescing.
// ---------------------------------------------------------------------------

type refFramer struct {
	activeStreams         map[protocol.StreamID]queuedStream
	retransmissionStreams map[protocol.StreamID]streamFrameGetter
	connBlockedStreams    map[protocol.StreamID]streamFrameGetter

	incrementalStreams     [8]ringbuffer.RingBuffer[streamQueueEntry]
	nonIncrementalStreams  [8]minheap.Heap[protocol.StreamID, uint32]
	lastSendWasIncremental [8]bool
	retransmissionQueue    [8]ringbuffer.RingBuffer[protocol.StreamID]

	controlFrames      []wire.Frame
	pathResponses      []*wire.PathResponseFrame
	maxDataOffsets     []protocol.ByteCount
	connFlowController *connectionFlowController
}

func newRefFramer(cfc *connectionFlowController) *refFramer {
	return &refFramer{
		activeStreams:         make(map[protocol.StreamID]queuedStream),
		retransmissionStreams: make(map[protocol.StreamID]streamFrameGetter),
		connBlockedStreams:    make(map[protocol.StreamID]streamFrameGetter),
		connFlowController:    cfc,
	}
}

func (f *refFramer) HasData() bool {
	if len(f.maxDataOffsets) > 0 || len(f.controlFrames) > 0 || len(f.pathResponses) > 0 {
		return true
	}
	for urgency := range 8 {
		if !f.incrementalStreams[urgency].Empty() ||
			!f.nonIncrementalStreams[urgency].Empty() ||
			!f.retransmissionQueue[urgency].Empty() {
			return true
		}
	}
	return false
}

func (f *refFramer) QueueControlFrame(frame wire.Frame) {
	if pr, ok := frame.(*wire.PathResponseFrame); ok {
		if len(f.pathResponses) >= maxPathResponses {
			return
		}
		f.pathResponses = append(f.pathResponses, pr)
		return
	}
	if len(f.controlFrames) >= maxControlFrames {
		return
	}
	f.controlFrames = append(f.controlFrames, frame)
}

func (f *refFramer) QueueMaxDataFrame(offset protocol.ByteCount) {
	f.maxDataOffsets = append(f.maxDataOffsets, offset)
}

func (f *refFramer) maxPendingMaxData() (protocol.ByteCount, bool) {
	if len(f.maxDataOffsets) == 0 {
		return 0, false
	}
	m := f.maxDataOffsets[0]
	for _, off := range f.maxDataOffsets[1:] {
		if off > m {
			m = off
		}
	}
	return m, true
}

func (f *refFramer) AddActiveStream(id protocol.StreamID, str streamFrameGetter) {
	urgency, incremental, generation := str.priority()
	if activeStr, ok := f.activeStreams[id]; ok && activeStr.generation == generation {
		return
	}
	delete(f.connBlockedStreams, id)
	f.queueStream(id, str, urgency, incremental, generation)
}

func (f *refFramer) queueStream(id protocol.StreamID, str streamFrameGetter, urgency int8, incremental bool, generation uint32) {
	if incremental {
		f.incrementalStreams[urgency].PushBack(streamQueueEntry{id: id, generation: generation})
	} else {
		f.nonIncrementalStreams[urgency].Push(id, generation)
	}
	f.activeStreams[id] = queuedStream{streamFrameGetter: str, generation: generation}
}

func (f *refFramer) AddStreamWithRetransmission(id protocol.StreamID, str streamFrameGetter) {
	urgency, _, _ := str.priority()
	if _, ok := f.retransmissionStreams[id]; ok {
		return
	}
	f.retransmissionQueue[urgency].PushBack(id)
	f.retransmissionStreams[id] = str
}

func (f *refFramer) RemoveActiveStream(id protocol.StreamID) {
	delete(f.activeStreams, id)
	delete(f.retransmissionStreams, id)
	delete(f.connBlockedStreams, id)
}

func (f *refFramer) UpdateStreamPriority(id protocol.StreamID) {
	str, ok := f.activeStreams[id]
	if !ok {
		return
	}
	urgency, incremental, generation := str.priority()
	if str.generation != generation {
		if incremental {
			f.incrementalStreams[urgency].PushBack(streamQueueEntry{id: id, generation: generation})
		} else {
			f.nonIncrementalStreams[urgency].Push(id, generation)
		}
		str.generation = generation
		f.activeStreams[id] = str
	}
}

func (f *refFramer) UpdateSendWindow(offset protocol.ByteCount) bool {
	if !f.connFlowController.UpdateSendWindow(offset) {
		return false
	}
	// Deterministic ID order; the harness avoids simultaneously conn-blocking
	// two incremental streams at the same urgency so map order never diverges.
	ids := make([]protocol.StreamID, 0, len(f.connBlockedStreams))
	for id := range f.connBlockedStreams {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		str := f.connBlockedStreams[id]
		urgency, incremental, generation := str.priority()
		f.queueStream(id, str, urgency, incremental, generation)
	}
	clear(f.connBlockedStreams)
	return true
}

func (f *refFramer) AppendControlFrames(
	frames []ackhandler.Frame,
	maxLen protocol.ByteCount,
	v protocol.Version,
) ([]ackhandler.Frame, protocol.ByteCount) {
	var length protocol.ByteCount
	if len(f.pathResponses) > 0 {
		frame := f.pathResponses[0]
		frameLen := frame.Length(v)
		if frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame})
			length += frameLen
			f.pathResponses = f.pathResponses[1:]
		}
	}
	if maxOff, ok := f.maxPendingMaxData(); ok {
		md := &wire.MaxDataFrame{MaximumData: maxOff}
		frameLen := md.Length(v)
		if length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: md})
			length += frameLen
			f.maxDataOffsets = nil
		}
	}
	for len(f.controlFrames) > 0 {
		frame := f.controlFrames[len(f.controlFrames)-1]
		frameLen := frame.Length(v)
		if length+frameLen > maxLen {
			break
		}
		frames = append(frames, ackhandler.Frame{Frame: frame})
		length += frameLen
		f.controlFrames = f.controlFrames[:len(f.controlFrames)-1]
	}
	return frames, length
}

func (f *refFramer) AppendStreamFrames(
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxLen protocol.ByteCount,
	v protocol.Version,
) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
	var lastFrame ackhandler.StreamFrame
	var controlFrameLen, streamFrameLen protocol.ByteCount
	var hasData bool

retransmissions:
	for urgency := range 8 {
		bucket := &f.retransmissionQueue[urgency]
		for !bucket.Empty() && protocol.MinStreamFrameSize <= maxLen {
			id := bucket.PeekFront()
			str, ok := f.retransmissionStreams[id]
			if !ok {
				bucket.PopFront()
				continue
			}
			currentUrgency, _, _ := str.priority()
			if currentUrgency != int8(urgency) {
				bucket.PopFront()
				f.retransmissionQueue[currentUrgency].PushBack(id)
				continue
			}
			frameMaxLen := maxLen + protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
			sf, hasMore := str.popRetransmissionFrame(frameMaxLen, v)
			if !hasMore {
				bucket.PopFront()
				delete(f.retransmissionStreams, id)
			}
			if sf.Frame == nil {
				if hasMore {
					break retransmissions
				}
				continue
			}
			streamFrames = append(streamFrames, sf)
			maxLen -= sf.Frame.Length(v)
			lastFrame = sf
			streamFrameLen += sf.Frame.Length(v)
		}
	}

	for urgency := range 8 {
		numActive := f.incrementalStreams[urgency].Len() + f.nonIncrementalStreams[urgency].Len()
		for range numActive {
			if protocol.MinStreamFrameSize > maxLen {
				break
			}
			sf, blocked := f.getNextStreamFrame(maxLen, int8(urgency), v)
			if sf.Frame != nil {
				streamFrames = append(streamFrames, sf)
				maxLen -= sf.Frame.Length(v)
				lastFrame = sf
				streamFrameLen += sf.Frame.Length(v)
				if sf.Frame.DataLen() > 0 {
					hasData = true
				}
			}
			if blocked != nil {
				hasData = true
				l := blocked.Length(v)
				if maxLen < l {
					f.controlFrames = append(f.controlFrames, blocked)
					break
				}
				frames = append(frames, ackhandler.Frame{Frame: blocked})
				maxLen -= l
				controlFrameLen += l
			}
		}
	}

	if hasData || len(f.connBlockedStreams) > 0 {
		if isBlocked, offset := f.connFlowController.IsNewlyBlocked(); isBlocked {
			blocked := &wire.DataBlockedFrame{MaximumData: offset}
			l := blocked.Length(v)
			if maxLen >= l {
				frames = append(frames, ackhandler.Frame{Frame: blocked})
				controlFrameLen += l
			} else {
				f.controlFrames = append(f.controlFrames, blocked)
			}
		}
	}

	if lastFrame.Frame != nil {
		streamFrameLen -= lastFrame.Frame.Length(v)
		lastFrame.Frame.DataLenPresent = false
		streamFrameLen += lastFrame.Frame.Length(v)
	}
	return frames, streamFrames, controlFrameLen + streamFrameLen
}

func (f *refFramer) getNextStreamFrame(maxLen protocol.ByteCount, urgency int8, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame) {
	if f.nonIncrementalStreams[urgency].Empty() || (!f.lastSendWasIncremental[urgency] && !f.incrementalStreams[urgency].Empty()) {
		return f.getNextIncrementalStreamFrame(maxLen, urgency, v)
	}
	return f.getNextNonIncrementalStreamFrame(maxLen, urgency, v)
}

func (f *refFramer) getNextIncrementalStreamFrame(maxLen protocol.ByteCount, urgency int8, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame) {
	queue := &f.incrementalStreams[urgency]
	if queue.Empty() {
		return ackhandler.StreamFrame{}, nil
	}
	entry := queue.PopFront()
	str, ok := f.activeStreams[entry.id]
	if !ok {
		return ackhandler.StreamFrame{}, nil
	}
	_, _, generation := str.priority()
	if generation != entry.generation {
		return ackhandler.StreamFrame{}, nil
	}
	frame, blocked, hasMore := f.popStreamFrame(entry.id, str, maxLen, v)
	if hasMore {
		queue.PushBack(entry)
	}
	f.lastSendWasIncremental[urgency] = true
	return frame, blocked
}

func (f *refFramer) getNextNonIncrementalStreamFrame(maxLen protocol.ByteCount, urgency int8, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame) {
	queue := &f.nonIncrementalStreams[urgency]
	if queue.Empty() {
		return ackhandler.StreamFrame{}, nil
	}
	id, queuedGen := queue.Peek()
	str, ok := f.activeStreams[id]
	if !ok {
		queue.Pop()
		return ackhandler.StreamFrame{}, nil
	}
	_, _, generation := str.priority()
	if generation != queuedGen {
		queue.Pop()
		return ackhandler.StreamFrame{}, nil
	}
	frame, blocked, hasMore := f.popStreamFrame(id, str, maxLen, v)
	if !hasMore {
		queue.Pop()
	}
	f.lastSendWasIncremental[urgency] = false
	return frame, blocked
}

func (f *refFramer) popStreamFrame(id protocol.StreamID, str queuedStream, maxLen protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, bool) {
	maxLen += protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
	frame, blocked, state := str.popStreamFrame(maxLen, v)
	switch state {
	case sendStateIdle:
		delete(f.activeStreams, id)
	case sendStateReady:
	case sendStateConnBlocked:
		delete(f.activeStreams, id)
		f.connBlockedStreams[id] = str.streamFrameGetter
	}
	return frame, blocked, state == sendStateReady
}

// ---------------------------------------------------------------------------
// diffStream: deterministic mock streamFrameGetter shared by both framers
// (each framer gets its own identical copy).
// ---------------------------------------------------------------------------

type diffStream struct {
	id          protocol.StreamID
	urgency     int8
	incremental bool
	generation  uint32

	offset      protocol.ByteCount
	remaining   protocol.ByteCount
	retransmits int
	retransSeq  protocol.ByteCount
	cfc         *connectionFlowController

	// hasIncBlockedAt returns true if another incremental stream at the same
	// urgency is already conn-blocked, preventing non-deterministic map
	// iteration order inside framer.UpdateSendWindow.
	hasIncBlockedAt func(urgency int8, exclude protocol.StreamID) bool
}

func (s *diffStream) priority() (int8, bool, uint32) {
	return s.urgency, s.incremental, s.generation
}

func diffPayload(id protocol.StreamID, off protocol.ByteCount, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(int(id)*31 + int(off) + i)
	}
	return b
}

func (s *diffStream) popStreamFrame(maxBytes protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, *wire.StreamDataBlockedFrame, sendState) {
	if s.remaining == 0 {
		return ackhandler.StreamFrame{}, nil, sendStateIdle
	}
	f := &wire.StreamFrame{
		StreamID:       s.id,
		Offset:         s.offset,
		DataLenPresent: true,
	}
	maxData := f.MaxDataLen(maxBytes, v)
	if maxData <= 0 {
		return ackhandler.StreamFrame{}, nil, sendStateReady
	}
	window := s.cfc.SendWindowSize()
	if window == 0 {
		if s.incremental && s.hasIncBlockedAt != nil && s.hasIncBlockedAt(s.urgency, s.id) {
			return ackhandler.StreamFrame{}, nil, sendStateIdle
		}
		return ackhandler.StreamFrame{}, nil, sendStateConnBlocked
	}
	n := min(s.remaining, maxData, window, 48)
	if !s.cfc.TryAddBytesSent(n) {
		return ackhandler.StreamFrame{}, nil, sendStateConnBlocked
	}
	f.Data = diffPayload(s.id, s.offset, int(n))
	s.offset += n
	s.remaining -= n
	state := sendStateIdle
	if s.remaining > 0 {
		if s.cfc.SendWindowSize() == 0 {
			if s.incremental && s.hasIncBlockedAt != nil && s.hasIncBlockedAt(s.urgency, s.id) {
				state = sendStateIdle
			} else {
				state = sendStateConnBlocked
			}
		} else {
			state = sendStateReady
		}
	}
	return ackhandler.StreamFrame{Frame: f}, nil, state
}

func (s *diffStream) popRetransmissionFrame(maxBytes protocol.ByteCount, v protocol.Version) (ackhandler.StreamFrame, bool) {
	if s.retransmits == 0 {
		return ackhandler.StreamFrame{}, false
	}
	f := &wire.StreamFrame{
		StreamID:       s.id,
		Offset:         s.retransSeq,
		DataLenPresent: true,
	}
	maxData := f.MaxDataLen(maxBytes, v)
	const chunk = 8
	if maxData < chunk {
		return ackhandler.StreamFrame{}, true
	}
	f.Data = diffPayload(s.id, s.retransSeq, chunk)
	s.retransSeq += chunk
	s.retransmits--
	return ackhandler.StreamFrame{Frame: f}, s.retransmits > 0
}

// ---------------------------------------------------------------------------
// Operation tape
// ---------------------------------------------------------------------------

type framerOpKind uint8

const (
	opAddActiveStream framerOpKind = iota
	opUpdatePriority
	opQueueControlFrame
	opAppendControlFrames
	opAppendStreamFrames
	opUpdateSendWindow
	opRequeueStream
	opCount
)

type framerOp struct {
	kind        framerOpKind
	streamIdx   int
	urgency     int8
	incremental bool
	amount      protocol.ByteCount
	subKind     uint8
}

func (o framerOp) String() string {
	switch o.kind {
	case opAddActiveStream:
		return fmt.Sprintf("addActiveStream(s=%d,urg=%d,inc=%v,bytes=%d)", o.streamIdx, o.urgency, o.incremental, o.amount)
	case opUpdatePriority:
		return fmt.Sprintf("updatePriority(s=%d,urg=%d,inc=%v)", o.streamIdx, o.urgency, o.incremental)
	case opQueueControlFrame:
		return fmt.Sprintf("queueControlFrame(sub=%d,val=%d)", o.subKind, o.amount)
	case opAppendControlFrames:
		return fmt.Sprintf("appendControlFrames(maxLen=%d)", o.amount)
	case opAppendStreamFrames:
		return fmt.Sprintf("appendStreamFrames(maxLen=%d)", o.amount)
	case opUpdateSendWindow:
		return fmt.Sprintf("updateSendWindow(off=%d)", o.amount)
	case opRequeueStream:
		return fmt.Sprintf("requeueStream(s=%d,sub=%d,bytes=%d)", o.streamIdx, o.subKind, o.amount)
	default:
		return fmt.Sprintf("unknown(%d)", o.kind)
	}
}

func framerTapeString(ops []framerOp) string {
	parts := make([]string, len(ops))
	for i, o := range ops {
		parts[i] = fmt.Sprintf("%2d: %s", i, o)
	}
	return strings.Join(parts, "\n")
}

func decodeFramerTape(in []byte) []framerOp {
	const maxOps = 64
	maxLenChoices := [...]protocol.ByteCount{0, 1, 8, 16, 24, 32, 64, 128, 256, 1200}
	ops := make([]framerOp, 0, maxOps)
	for i := 0; i+2 < len(in) && len(ops) < maxOps; i += 3 {
		a, b, c := in[i], in[i+1], in[i+2]
		kind := framerOpKind(a % uint8(opCount))
		streamIdx := int(b & 0x07)
		urgency := int8((b >> 3) & 0x07)
		incremental := (b & 0x40) != 0
		var amount protocol.ByteCount
		switch kind {
		case opAddActiveStream:
			amount = protocol.ByteCount(1 + int(c%96))
		case opQueueControlFrame:
			amount = protocol.ByteCount(uint64(c) * 16)
		case opAppendControlFrames, opAppendStreamFrames:
			amount = maxLenChoices[int(c)%len(maxLenChoices)]
		case opUpdateSendWindow:
			amount = protocol.ByteCount(uint64(c) * 16)
		case opRequeueStream:
			amount = protocol.ByteCount(1 + int(c%64))
		}
		ops = append(ops, framerOp{
			kind:        kind,
			streamIdx:   streamIdx,
			urgency:     urgency,
			incremental: incremental,
			amount:      amount,
			subKind:     (a >> 4) & 0x03,
		})
	}
	return ops
}

func newDiffConnFC(initialWindow protocol.ByteCount) *connectionFlowController {
	cfc := newConnectionFlowController(1<<20, 1<<20, nil, utils.NewRTTStats(), utils.DefaultLogger)
	if initialWindow > 0 {
		cfc.UpdateSendWindow(initialWindow)
	}
	return cfc
}

func runFramerDifferential(t *testing.T, ops []framerOp) {
	t.Helper()
	const initialWindow = 128
	gotCFC := newDiffConnFC(initialWindow)
	wantCFC := newDiffConnFC(initialWindow)
	got := newFramer(gotCFC)
	want := newRefFramer(wantCFC)

	var gotStreams [diffNumStreams]*diffStream
	var wantStreams [diffNumStreams]*diffStream

	hasIncBlocked := func(blocked map[protocol.StreamID]streamFrameGetter) func(int8, protocol.StreamID) bool {
		return func(u int8, exclude protocol.StreamID) bool {
			for id, s := range blocked {
				if id == exclude {
					continue
				}
				su, inc, _ := s.priority()
				if inc && su == u {
					return true
				}
			}
			return false
		}
	}

	for i := range diffNumStreams {
		id := protocol.StreamID(4 * i)
		gotStreams[i] = &diffStream{
			id:              id,
			urgency:         int8(i),
			incremental:     i%2 == 0,
			cfc:             gotCFC,
			hasIncBlockedAt: hasIncBlocked(got.connBlockedStreams),
		}
		wantStreams[i] = &diffStream{
			id:              id,
			urgency:         int8(i),
			incremental:     i%2 == 0,
			cfc:             wantCFC,
			hasIncBlockedAt: hasIncBlocked(want.connBlockedStreams),
		}
	}

	type frameKey struct {
		id  protocol.StreamID
		off protocol.ByteCount
	}
	emittedNew := make(map[frameKey]bool)

	fail := func(step int, format string, args ...any) {
		t.Fatalf("divergence at op %d (%s): %s\ntape:\n%s",
			step, ops[step], fmt.Sprintf(format, args...), framerTapeString(ops[:step+1]))
	}

	now := monotime.Now()
	const v = protocol.Version1

	for i, op := range ops {
		switch op.kind {
		case opAddActiveStream:
			gs, ws := gotStreams[op.streamIdx], wantStreams[op.streamIdx]
			if gs.urgency != op.urgency || gs.incremental != op.incremental {
				gs.urgency, gs.incremental = op.urgency, op.incremental
				gs.generation++
				ws.urgency, ws.incremental = op.urgency, op.incremental
				ws.generation++
			}
			gs.remaining += op.amount
			ws.remaining += op.amount
			got.AddActiveStream(gs.id, gs)
			want.AddActiveStream(ws.id, ws)

		case opUpdatePriority:
			gs, ws := gotStreams[op.streamIdx], wantStreams[op.streamIdx]
			if gs.urgency != op.urgency || gs.incremental != op.incremental {
				gs.urgency, gs.incremental = op.urgency, op.incremental
				gs.generation++
				ws.urgency, ws.incremental = op.urgency, op.incremental
				ws.generation++
			}
			got.UpdateStreamPriority(gs.id)
			want.UpdateStreamPriority(ws.id)

		case opQueueControlFrame:
			switch op.subKind {
			case 0, 1:
				// MAX_DATA coalescing path.
				got.QueueMaxDataFrame(op.amount)
				want.QueueMaxDataFrame(op.amount)
			case 2:
				var data [8]byte
				data[0] = byte(op.amount)
				got.QueueControlFrame(&wire.PathResponseFrame{Data: data})
				want.QueueControlFrame(&wire.PathResponseFrame{Data: data})
			case 3:
				got.QueueControlFrame(&wire.PingFrame{})
				want.QueueControlFrame(&wire.PingFrame{})
			}

		case opAppendControlFrames:
			gFrames, gLen := got.AppendControlFrames(nil, op.amount, now, v)
			wFrames, wLen := want.AppendControlFrames(nil, op.amount, v)
			if gLen != wLen {
				fail(i, "AppendControlFrames len %d != %d", gLen, wLen)
			}
			if len(gFrames) != len(wFrames) {
				fail(i, "AppendControlFrames count %d != %d", len(gFrames), len(wFrames))
			}
			var maxDataCount int
			for j := range gFrames {
				gf, wf := gFrames[j].Frame, wFrames[j].Frame
				if fmt.Sprintf("%T", gf) != fmt.Sprintf("%T", wf) {
					fail(i, "control frame[%d] type %T != %T", j, gf, wf)
				}
				switch g := gf.(type) {
				case *wire.MaxDataFrame:
					maxDataCount++
					w := wf.(*wire.MaxDataFrame)
					if g.MaximumData != w.MaximumData {
						fail(i, "MAX_DATA[%d] = %d != %d", j, g.MaximumData, w.MaximumData)
					}
				case *wire.PathResponseFrame:
					w := wf.(*wire.PathResponseFrame)
					if g.Data != w.Data {
						fail(i, "PATH_RESPONSE[%d] = %x != %x", j, g.Data, w.Data)
					}
				case *wire.DataBlockedFrame:
					w := wf.(*wire.DataBlockedFrame)
					if g.MaximumData != w.MaximumData {
						fail(i, "DATA_BLOCKED[%d] = %d != %d", j, g.MaximumData, w.MaximumData)
					}
				}
			}
			if maxDataCount > 1 {
				fail(i, "emitted %d MAX_DATA frames in one packet, want <= 1", maxDataCount)
			}

		case opAppendStreamFrames:
			// Snapshot which streams currently have pending retransmissions so
			// we can distinguish retransmission vs new frames for duplicate checks.
			retransIDs := make(map[protocol.StreamID]int, len(got.retransmissionStreams))
			for id := range got.retransmissionStreams {
				retransIDs[id] = gotStreams[int(id/4)].retransmits
			}

			gCtrl, gSingle, gHasSingle, gStreamFrames, gLen := got.AppendStreamFrames(nil, nil, op.amount, v)
			wCtrl, wStreamFrames, wLen := want.AppendStreamFrames(nil, nil, op.amount, v)

			// Single-frame hold-back invariants.
			if gHasSingle {
				if len(gStreamFrames) != 0 {
					fail(i, "hasSingleFrame=true but len(streamFrames)=%d", len(gStreamFrames))
				}
				if gSingle.Frame == nil {
					fail(i, "hasSingleFrame=true but singleFrame.Frame is nil")
				}
			} else if gSingle.Frame != nil {
				fail(i, "hasSingleFrame=false but singleFrame.Frame is non-nil")
			}

			var allGot []ackhandler.StreamFrame
			if gHasSingle {
				allGot = []ackhandler.StreamFrame{gSingle}
			} else {
				allGot = gStreamFrames
			}

			if gLen != wLen {
				fail(i, "AppendStreamFrames len %d != %d (got %d frames, want %d)", gLen, wLen, len(allGot), len(wStreamFrames))
			}
			if len(gCtrl) != len(wCtrl) {
				fail(i, "AppendStreamFrames ctrl count %d != %d", len(gCtrl), len(wCtrl))
			}
			for j := range gCtrl {
				gb, gok := gCtrl[j].Frame.(*wire.DataBlockedFrame)
				wb, wok := wCtrl[j].Frame.(*wire.DataBlockedFrame)
				if gok != wok || (gok && gb.MaximumData != wb.MaximumData) {
					fail(i, "AppendStreamFrames ctrl[%d] %#v != %#v", j, gCtrl[j].Frame, wCtrl[j].Frame)
				}
			}
			if len(allGot) != len(wStreamFrames) {
				fail(i, "AppendStreamFrames stream frame count %d != %d", len(allGot), len(wStreamFrames))
			}

			// Verify exact frame-by-frame equivalence, urgency ordering, and no duplicate new frames.
			inNewPhase := false
			prevUrg := int8(-1)
			for j := range allGot {
				gf, wf := allGot[j].Frame, wStreamFrames[j].Frame
				if gf.StreamID != wf.StreamID ||
					gf.Offset != wf.Offset ||
					gf.Fin != wf.Fin ||
					gf.DataLenPresent != wf.DataLenPresent ||
					!bytes.Equal(gf.Data, wf.Data) {
					fail(i, "stream frame[%d] mismatch:\n got: id=%d off=%d len=%d dlp=%v\nwant: id=%d off=%d len=%d dlp=%v",
						j, gf.StreamID, gf.Offset, len(gf.Data), gf.DataLenPresent,
						wf.StreamID, wf.Offset, len(wf.Data), wf.DataLenPresent)
				}
				isRetrans := retransIDs[gf.StreamID] > 0
				if isRetrans {
					retransIDs[gf.StreamID]--
					if inNewPhase {
						fail(i, "retransmission frame for stream %d emitted after new data frame", gf.StreamID)
					}
				} else {
					if !inNewPhase {
						inNewPhase = true
						prevUrg = -1
					}
					key := frameKey{id: gf.StreamID, off: gf.Offset}
					if emittedNew[key] {
						fail(i, "duplicate new stream frame emitted for stream %d offset %d", gf.StreamID, gf.Offset)
					}
					emittedNew[key] = true
				}
				curUrg := gotStreams[int(gf.StreamID/4)].urgency
				if inNewPhase && curUrg < prevUrg {
					fail(i, "new stream frames out of urgency order: %d after %d", curUrg, prevUrg)
				}
				if inNewPhase {
					prevUrg = curUrg
				}
			}

		case opUpdateSendWindow:
			hadBlocked := len(got.connBlockedStreams) > 0
			gUpdated := got.UpdateSendWindow(op.amount)
			wUpdated := want.UpdateSendWindow(op.amount)
			if gUpdated != wUpdated {
				fail(i, "UpdateSendWindow(%d) = %v != %v", op.amount, gUpdated, wUpdated)
			}
			if gUpdated && hadBlocked && !got.HasData() {
				fail(i, "UpdateSendWindow(%d) unblocked streams but HasData() is false", op.amount)
			}
			if gUpdated && len(got.connBlockedStreams) != 0 {
				fail(i, "UpdateSendWindow(%d) left %d conn-blocked streams", op.amount, len(got.connBlockedStreams))
			}

		case opRequeueStream:
			gs, ws := gotStreams[op.streamIdx], wantStreams[op.streamIdx]
			switch op.subKind {
			case 0:
				// Re-queue active stream with additional data.
				gs.remaining += op.amount
				ws.remaining += op.amount
				got.AddActiveStream(gs.id, gs)
				want.AddActiveStream(ws.id, ws)
			case 1:
				// Duplicate AddActiveStream with unchanged generation (must be a no-op if active).
				got.AddActiveStream(gs.id, gs)
				want.AddActiveStream(ws.id, ws)
			case 2:
				// Queue a retransmission on this stream.
				gs.retransmits++
				ws.retransmits++
				got.AddStreamWithRetransmission(gs.id, gs)
				want.AddStreamWithRetransmission(ws.id, ws)
			case 3:
				// Remove active stream.
				got.RemoveActiveStream(gs.id)
				want.RemoveActiveStream(ws.id)
			}
		}

		// Invariants checked after every operation.
		if got.HasData() != want.HasData() {
			fail(i, "HasData() = %v != %v", got.HasData(), want.HasData())
		}
		if len(got.connBlockedStreams) != len(want.connBlockedStreams) {
			fail(i, "connBlockedStreams len %d != %d", len(got.connBlockedStreams), len(want.connBlockedStreams))
		}
		checkFramerMaskInvariants(t, got, ops[:i+1])
	}
}

// checkFramerMaskInvariants verifies that streamMask and retransMask never
// have a clear bit for a non-empty queue.
func checkFramerMaskInvariants(t *testing.T, f *framer, ops []framerOp) {
	t.Helper()
	f.mutex.Lock()
	defer f.mutex.Unlock()
	for u := range 8 {
		bit := uint8(1 << uint(u))
		if (!f.incrementalStreams[u].Empty() || !f.nonIncrementalStreams[u].Empty()) && f.streamMask&bit == 0 {
			t.Fatalf("urgency %d has queued stream(s) but streamMask=%08b bit is clear\ntape:\n%s",
				u, f.streamMask, framerTapeString(ops))
		}
		if !f.retransmissionQueue[u].Empty() && f.retransMask&bit == 0 {
			t.Fatalf("urgency %d has queued retransmission(s) but retransMask=%08b bit is clear\ntape:\n%s",
				u, f.retransMask, framerTapeString(ops))
		}
	}
}

func TestFramerDifferential(t *testing.T) {
	t.Run("max_data_coalescing", func(t *testing.T) {
		ops := []framerOp{
			{kind: opQueueControlFrame, subKind: 0, amount: 256},
			{kind: opQueueControlFrame, subKind: 0, amount: 1024},
			{kind: opQueueControlFrame, subKind: 0, amount: 512},
			{kind: opQueueControlFrame, subKind: 3}, // PING
			{kind: opAppendControlFrames, amount: 1200},
			{kind: opAppendControlFrames, amount: 1200},
		}
		runFramerDifferential(t, ops)
	})

	t.Run("single_vs_multi_stream_frame", func(t *testing.T) {
		ops := []framerOp{
			{kind: opAddActiveStream, streamIdx: 0, urgency: 2, incremental: true, amount: 20},
			{kind: opAppendStreamFrames, amount: 1200}, // single frame hold-back
			{kind: opAddActiveStream, streamIdx: 1, urgency: 1, incremental: false, amount: 20},
			{kind: opAddActiveStream, streamIdx: 2, urgency: 3, incremental: true, amount: 20},
			{kind: opAppendStreamFrames, amount: 1200}, // multi-frame flush
		}
		runFramerDifferential(t, ops)
	})

	t.Run("conn_blocked_requeue_and_update_window", func(t *testing.T) {
		ops := []framerOp{
			{kind: opAddActiveStream, streamIdx: 0, urgency: 0, incremental: false, amount: 96},
			{kind: opAddActiveStream, streamIdx: 1, urgency: 4, incremental: true, amount: 96},
			{kind: opAppendStreamFrames, amount: 1200}, // exhausts initial 128-byte window -> conn-blocked
			{kind: opUpdateSendWindow, amount: 64},     // smaller than current window -> false
			{kind: opUpdateSendWindow, amount: 512},    // releases conn-blocked streams -> true
			{kind: opAppendStreamFrames, amount: 1200},
		}
		runFramerDifferential(t, ops)
	})

	t.Run("priority_update_and_retransmission_mask", func(t *testing.T) {
		ops := []framerOp{
			{kind: opAddActiveStream, streamIdx: 0, urgency: 7, incremental: true, amount: 40},
			{kind: opRequeueStream, streamIdx: 0, subKind: 2}, // retransmission at urgency 7
			{kind: opUpdatePriority, streamIdx: 0, urgency: 0, incremental: false},
			{kind: opAppendStreamFrames, amount: 1200},
			{kind: opAppendStreamFrames, amount: 1200},
		}
		runFramerDifferential(t, ops)
	})
}

func FuzzFramerDifferential(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x20, 0x04, 0x00, 0x09, 0x05, 0x00, 0x40, 0x04, 0x00, 0x09})
	f.Add([]byte{0x02, 0x00, 0x10, 0x02, 0x00, 0x80, 0x02, 0x00, 0x20, 0x03, 0x00, 0x09})
	f.Add([]byte{0x00, 0x47, 0x30, 0x06, 0x20, 0x01, 0x01, 0x00, 0x00, 0x04, 0x00, 0x06, 0x04, 0x00, 0x09})
	f.Add([]byte{0x00, 0x00, 0x50, 0x00, 0x41, 0x50, 0x04, 0x00, 0x09, 0x05, 0x00, 0x04, 0x05, 0x00, 0x40, 0x04, 0x00, 0x09})

	f.Fuzz(func(t *testing.T, in []byte) {
		ops := decodeFramerTape(in)
		if len(ops) == 0 {
			return
		}
		runFramerDifferential(t, ops)
	})
}
