package gossipproto

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/tmc/go-iroh/internal/fuzztape"
)

const (
	meshNodeCount = 5
	meshMaxQueue  = 512
	meshMaxTimers = 512
)

var meshTopic = TopicID(seq32(0x77))

type meshNetEventKind uint8

const (
	meshNetMessage meshNetEventKind = iota
	meshNetClose
)

type meshNetEvent struct {
	kind meshNetEventKind
	from int
	to   int
	gen  uint64
	msg  Message
}

type meshTimer struct {
	node  int
	at    time.Time
	timer Timer
	seq   uint64
}

type meshNode struct {
	id        PeerID
	state     *State
	joined    bool
	delivered [][]byte
}

type gossipMesh struct {
	cfg              Config
	now              time.Time
	nodes            [meshNodeCount]*meshNode
	peerIndex        map[PeerID]int
	connOpen         [meshNodeCount][meshNodeCount]bool
	connGen          [meshNodeCount][meshNodeCount]uint64
	queue            []meshNetEvent
	timers           []meshTimer
	nextTimerSeq     uint64
	nextBroadcastSeq uint64
}

func linkPair(a, b int) (int, int) {
	if a < b {
		return a, b
	}
	return b, a
}

func newGossipMesh(t *fuzztape.T) *gossipMesh {
	cfg := DefaultConfig()
	cfg.Topic.Membership.ActiveViewCapacity = 3
	cfg.Topic.Membership.PassiveViewCapacity = 3
	cfg.Topic.Membership.ActiveRandomWalkLength = 3
	cfg.Topic.Membership.PassiveRandomWalkLength = 2
	cfg.Topic.Membership.ShuffleRandomWalkLength = 3
	cfg.Topic.Membership.ShuffleActiveViewCount = 2
	cfg.Topic.Membership.ShufflePassiveViewCount = 2
	cfg.Topic.Membership.ShuffleInterval = time.Second
	cfg.Topic.Membership.NeighborRequestTimeout = 200 * time.Millisecond

	m := &gossipMesh{
		cfg:       cfg,
		now:       time.Unix(1000, 0),
		peerIndex: make(map[PeerID]int, meshNodeCount),
	}
	for i := range meshNodeCount {
		id := PeerID(seq32(byte(0x10 + i)))
		data := PeerData{byte(i + 1)}
		m.nodes[i] = &meshNode{
			id:    id,
			state: NewStateWithRand(id, data, cfg, rand.New(rand.NewSource(int64(i+1)))),
		}
		m.peerIndex[id] = i
	}
	t.Cleanup(func() {
		m.healAndQuiesce(t)
	})
	return m
}

func (m *gossipMesh) handle(nodeIdx int, ev InEvent) {
	out := m.nodes[nodeIdx].state.Handle(ev)
	m.applyOut(nodeIdx, out)
}

func (m *gossipMesh) applyOut(from int, events []OutEvent) {
	for _, ev := range events {
		switch ev.Kind {
		case SendMessage:
			to, ok := m.peerIndex[ev.To]
			if !ok {
				continue
			}
			lo, hi := linkPair(from, to)
			m.connOpen[lo][hi] = true
			if len(m.queue) < meshMaxQueue {
				m.queue = append(m.queue, meshNetEvent{
					kind: meshNetMessage,
					from: from,
					to:   to,
					msg:  cloneMeshMessage(ev.Message),
				})
			}
		case ScheduleTimer:
			if len(m.timers) < meshMaxTimers {
				m.timers = append(m.timers, meshTimer{
					node:  from,
					at:    m.now.Add(ev.After),
					timer: ev.Timer,
					seq:   m.nextTimerSeq,
				})
				m.nextTimerSeq++
			}
		case DisconnectPeer:
			to, ok := m.peerIndex[ev.To]
			if !ok {
				continue
			}
			lo, hi := linkPair(from, to)
			if m.connOpen[lo][hi] && len(m.queue) < meshMaxQueue {
				m.queue = append(m.queue, meshNetEvent{
					kind: meshNetClose,
					from: from,
					to:   to,
					gen:  m.connGen[lo][hi],
				})
			}
		case EmitEvent:
			if ev.Event.Kind == TopicReceived {
				m.nodes[from].delivered = append(m.nodes[from].delivered, cloneBytes(ev.Event.Content))
			}
		}
	}
}

func (m *gossipMesh) deliverEvent(ev meshNetEvent) {
	switch ev.kind {
	case meshNetMessage:
		lo, hi := linkPair(ev.from, ev.to)
		m.connOpen[lo][hi] = true
		m.handle(ev.to, InEvent{
			Kind:    RecvMessage,
			From:    m.nodes[ev.from].id,
			Message: cloneMeshMessage(ev.msg),
			Now:     m.now,
		})
		// A peer that has not joined the topic closes the unwanted topic
		// stream (matching gossip.Gossip.finishUnwantedStreams).
		if !m.nodes[ev.to].joined && m.nodes[ev.from].state.TopicWantsConnection(meshTopic, m.nodes[ev.to].id) {
			if m.connOpen[lo][hi] && len(m.queue) < meshMaxQueue {
				m.queue = append(m.queue, meshNetEvent{
					kind: meshNetClose,
					from: ev.to,
					to:   ev.from,
					gen:  m.connGen[lo][hi],
				})
			}
		}
	case meshNetClose:
		lo, hi := linkPair(ev.from, ev.to)
		if !m.connOpen[lo][hi] || ev.gen != m.connGen[lo][hi] {
			return
		}
		m.connOpen[lo][hi] = false
		m.connGen[lo][hi]++
		m.handle(ev.from, InEvent{
			Kind: PeerDisconnected,
			Peer: m.nodes[ev.to].id,
			Now:  m.now,
		})
		m.handle(ev.to, InEvent{
			Kind: PeerDisconnected,
			Peer: m.nodes[ev.from].id,
			Now:  m.now,
		})
	}
}

func (m *gossipMesh) dropNodeTimers(nodeIdx int) {
	n := 0
	for _, tm := range m.timers {
		if tm.node != nodeIdx {
			m.timers[n] = tm
			n++
		}
	}
	m.timers = m.timers[:n]
}

func (m *gossipMesh) fireDueTimers(limit int) {
	for fired := 0; fired < limit; fired++ {
		best := -1
		for i, tm := range m.timers {
			if tm.at.After(m.now) {
				continue
			}
			if best == -1 ||
				tm.at.Before(m.timers[best].at) ||
				(tm.at.Equal(m.timers[best].at) && tm.seq < m.timers[best].seq) {
				best = i
			}
		}
		if best == -1 {
			return
		}
		tm := m.timers[best]
		m.timers = append(m.timers[:best], m.timers[best+1:]...)
		if !m.nodes[tm.node].joined {
			continue
		}
		m.handle(tm.node, InEvent{
			Kind:  TimerExpired,
			Timer: tm.timer,
			Now:   m.now,
		})
	}
}

func (m *gossipMesh) joinedIndices() []int {
	var out []int
	for i, n := range m.nodes {
		if n.joined {
			out = append(out, i)
		}
	}
	return out
}

func (m *gossipMesh) checkInvariants(t *fuzztape.T) {
	t.Helper()
	maxActive := m.cfg.Topic.Membership.ActiveViewCapacity
	maxPassive := m.cfg.Topic.Membership.PassiveViewCapacity

	for i, node := range m.nodes {
		st := node.state.topics[meshTopic]
		if !node.joined {
			if st != nil {
				t.Fatalf("node %d: unjoined node still has topic state", i)
			}
			continue
		}
		if st == nil {
			t.Fatalf("node %d: joined node missing topic state", i)
		}

		active := st.swarm.ActivePeers()
		passive := st.swarm.PassivePeers()

		if len(active) > maxActive {
			t.Fatalf("node %d: len(active)=%d > capacity %d", i, len(active), maxActive)
		}
		if len(passive) > maxPassive {
			t.Fatalf("node %d: len(passive)=%d > capacity %d", i, len(passive), maxPassive)
		}

		activeSet := make(map[PeerID]struct{}, len(active))
		for _, p := range active {
			if p == node.id {
				t.Fatalf("node %d: self present in active view", i)
			}
			if _, dup := activeSet[p]; dup {
				t.Fatalf("node %d: duplicate peer %x in active view", i, p[:4])
			}
			activeSet[p] = struct{}{}
		}

		passiveSet := make(map[PeerID]struct{}, len(passive))
		for _, p := range passive {
			if p == node.id {
				t.Fatalf("node %d: self present in passive view", i)
			}
			if _, dup := passiveSet[p]; dup {
				t.Fatalf("node %d: duplicate peer %x in passive view", i, p[:4])
			}
			if _, inActive := activeSet[p]; inActive {
				t.Fatalf("node %d: peer %x in both active and passive views", i, p[:4])
			}
			passiveSet[p] = struct{}{}
		}

		// Plumtree eager and lazy peer sets must be disjoint and match active view.
		eager := st.gossip.eager
		lazy := st.gossip.lazy
		for p := range eager {
			if _, inLazy := lazy[p]; inLazy {
				t.Fatalf("node %d: peer %x in both eager and lazy sets", i, p[:4])
			}
			if _, inActive := activeSet[p]; !inActive {
				t.Fatalf("node %d: eager peer %x not in active view", i, p[:4])
			}
		}
		for p := range lazy {
			if _, inActive := activeSet[p]; !inActive {
				t.Fatalf("node %d: lazy peer %x not in active view", i, p[:4])
			}
		}
		if len(eager)+len(lazy) != len(activeSet) {
			t.Fatalf("node %d: len(eager)=%d + len(lazy)=%d != len(active)=%d",
				i, len(eager), len(lazy), len(activeSet))
		}
	}
}

func (m *gossipMesh) drainMessages(limit int) {
	for i := 0; i < limit && len(m.queue) > 0; i++ {
		ev := m.queue[0]
		m.queue = m.queue[1:]
		m.deliverEvent(ev)
	}
}

func (m *gossipMesh) messageIndices() []int {
	var out []int
	for i, ev := range m.queue {
		if ev.kind == meshNetMessage {
			out = append(out, i)
		}
	}
	return out
}

func (m *gossipMesh) healAndQuiesce(t *fuzztape.T) {
	t.Helper()
	// Drain in-flight messages and advance through maintenance/shuffle rounds
	// so pending neighbor requests, refills, and disconnects settle.
	for range 24 {
		m.drainMessages(200)
		m.now = m.now.Add(time.Second)
		m.fireDueTimers(64)
		m.drainMessages(200)
	}
	m.checkInvariants(t)

	joined := m.joinedIndices()
	if len(joined) < 2 {
		return
	}

	// Active views must be symmetric among joined nodes (and contain no unjoined peers).
	for _, a := range joined {
		stA := m.nodes[a].state.topics[meshTopic]
		for _, peerB := range stA.swarm.ActivePeers() {
			b, ok := m.peerIndex[peerB]
			if !ok {
				t.Fatalf("quiesce: node %d has unknown active peer %x", a, peerB[:4])
			}
			if !m.nodes[b].joined {
				t.Fatalf("quiesce: node %d has unjoined node %d in active view", a, b)
			}
			stB := m.nodes[b].state.topics[meshTopic]
			if !stB.swarm.active.contains(m.nodes[a].id) {
				t.Fatalf("quiesce: asymmetric active view: node %d has %d, but %d does not have %d (queue=%d timers=%d)",
					a, b, b, a, len(m.queue), len(m.timers))
			}
		}
	}

	// No joined node with a non-empty passive view stays isolated.
	for _, i := range joined {
		st := m.nodes[i].state.topics[meshTopic]
		if len(st.swarm.ActivePeers()) == 0 && len(st.swarm.PassivePeers()) > 0 {
			t.Fatalf("quiesce: joined node %d is isolated with %d passive peers", i, len(st.swarm.PassivePeers()))
		}
	}
}

var advanceDurations = []time.Duration{
	5 * time.Millisecond,
	40 * time.Millisecond,
	80 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
	5 * time.Second,
}

func gossipMeshMachine() fuzztape.Machine[*gossipMesh] {
	return fuzztape.Machine[*gossipMesh]{
		Name:   "FuzzGossipMeshMachine",
		MaxOps: 64,
		Init:   newGossipMesh,
		Check: func(t *fuzztape.T, m *gossipMesh) {
			m.checkInvariants(t)
		},
		Ops: []fuzztape.Op[*gossipMesh]{
			{
				Name:   "join",
				Weight: 3,
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					nodeIdx := t.IntN(meshNodeCount)
					nBoot := t.IntN(3)
					var peers []PeerID
					for range nBoot {
						cand := t.IntN(meshNodeCount)
						if cand == nodeIdx {
							continue
						}
						peers = append(peers, m.nodes[cand].id)
					}
					m.nodes[nodeIdx].joined = true
					m.handle(nodeIdx, InEvent{
						Kind:  CommandEvent,
						Topic: meshTopic,
						Command: TopicCommand{
							Kind:  TopicCommandJoin,
							Peers: peers,
						},
						Now: m.now,
					})
				},
			},
			{
				Name:   "quit",
				Weight: 1,
				When: func(m *gossipMesh) bool {
					return len(m.joinedIndices()) > 0
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					nodeIdx := fuzztape.Pick(t.Tape, m.joinedIndices())
					m.handle(nodeIdx, InEvent{
						Kind:  CommandEvent,
						Topic: meshTopic,
						Command: TopicCommand{
							Kind: TopicCommandQuit,
						},
						Now: m.now,
					})
					m.nodes[nodeIdx].joined = false
					m.dropNodeTimers(nodeIdx)
				},
			},
			{
				Name:   "broadcast",
				Weight: 2,
				When: func(m *gossipMesh) bool {
					return len(m.joinedIndices()) > 0
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					nodeIdx := fuzztape.Pick(t.Tape, m.joinedIndices())
					scope := ScopeSwarm
					if t.Bool() {
						scope = ScopeNeighbors
					}
					m.nextBroadcastSeq++
					content := fmt.Appendf(nil, "m-%d-%d", nodeIdx, m.nextBroadcastSeq)
					m.handle(nodeIdx, InEvent{
						Kind:  CommandEvent,
						Topic: meshTopic,
						Command: TopicCommand{
							Kind:    TopicCommandBroadcast,
							Content: content,
							Scope:   scope,
						},
						Now: m.now,
					})
				},
			},
			{
				Name:   "deliver",
				Weight: 6,
				When: func(m *gossipMesh) bool {
					return len(m.queue) > 0
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					ev := m.queue[0]
					m.queue = m.queue[1:]
					m.deliverEvent(ev)
				},
			},
			{
				Name:   "drop",
				Weight: 1,
				When: func(m *gossipMesh) bool {
					return len(m.messageIndices()) > 0
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					idx := fuzztape.Pick(t.Tape, m.messageIndices())
					m.queue = append(m.queue[:idx], m.queue[idx+1:]...)
				},
			},
			{
				Name:   "dup",
				Weight: 1,
				When: func(m *gossipMesh) bool {
					return len(m.messageIndices()) > 0 && len(m.queue) < meshMaxQueue
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					idx := fuzztape.Pick(t.Tape, m.messageIndices())
					ev := m.queue[idx]
					ev.msg = cloneMeshMessage(ev.msg)
					m.queue = append(m.queue, ev)
				},
			},
			{
				Name:   "reorder",
				Weight: 2,
				When: func(m *gossipMesh) bool {
					return len(m.queue) >= 2
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					idx := 1 + t.IntN(len(m.queue)-1)
					ev := m.queue[idx]
					m.queue = append(m.queue[:idx], m.queue[idx+1:]...)
					m.deliverEvent(ev)
				},
			},
			{
				Name:   "advanceClock",
				Weight: 3,
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					dt := fuzztape.Pick(t.Tape, advanceDurations)
					m.now = m.now.Add(dt)
					m.fireDueTimers(64)
				},
			},
			{
				Name:   "disconnect",
				Weight: 1,
				When: func(m *gossipMesh) bool {
					return len(m.joinedIndices()) > 0
				},
				Apply: func(t *fuzztape.T, m *gossipMesh) {
					a := fuzztape.Pick(t.Tape, m.joinedIndices())
					b := t.IntN(meshNodeCount - 1)
					if b >= a {
						b++
					}
					lo, hi := linkPair(a, b)
					both := t.Bool()
					if both {
						m.connOpen[lo][hi] = false
						m.connGen[lo][hi]++
					}
					m.handle(a, InEvent{
						Kind: PeerDisconnected,
						Peer: m.nodes[b].id,
						Now:  m.now,
					})
					if both {
						m.handle(b, InEvent{
							Kind: PeerDisconnected,
							Peer: m.nodes[a].id,
							Now:  m.now,
						})
					} else if len(m.queue) < meshMaxQueue {
						// Half-open during the run; the remote close is queued
						// so the peer observes connection teardown once drained.
						m.connOpen[lo][hi] = true
						m.queue = append(m.queue, meshNetEvent{
							kind: meshNetClose,
							from: a,
							to:   b,
							gen:  m.connGen[lo][hi],
						})
					}
				},
			},
		},
	}
}

func cloneMeshMessage(msg Message) Message {
	out := msg
	switch msg.Message.Kind {
	case TopicMessageSwarm:
		sw := msg.Message.Swarm
		switch sw.Kind {
		case HyparviewJoin:
			sw.Join = clonePeerDataPtr(sw.Join)
		case HyparviewForwardJoin:
			sw.ForwardJoin.Peer.Data = clonePeerDataPtr(sw.ForwardJoin.Peer.Data)
		case HyparviewShuffle:
			if sw.Shuffle.Nodes != nil {
				nodes := make([]PeerInfo, len(sw.Shuffle.Nodes))
				for i, n := range sw.Shuffle.Nodes {
					nodes[i] = PeerInfo{ID: n.ID, Data: clonePeerDataPtr(n.Data)}
				}
				sw.Shuffle.Nodes = nodes
			}
		case HyparviewShuffleReply:
			if sw.ShuffleReply.Nodes != nil {
				nodes := make([]PeerInfo, len(sw.ShuffleReply.Nodes))
				for i, n := range sw.ShuffleReply.Nodes {
					nodes[i] = PeerInfo{ID: n.ID, Data: clonePeerDataPtr(n.Data)}
				}
				sw.ShuffleReply.Nodes = nodes
			}
		case HyparviewNeighbor:
			sw.Neighbor.Data = clonePeerDataPtr(sw.Neighbor.Data)
		}
		out.Message.Swarm = sw
	case TopicMessageGossip:
		gp := msg.Message.Gossip
		switch gp.Kind {
		case PlumtreeGossip:
			gp.Gossip.Content = cloneBytes(gp.Gossip.Content)
		case PlumtreeGraft:
			if gp.Graft.ID != nil {
				id := *gp.Graft.ID
				gp.Graft.ID = &id
			}
		case PlumtreeIHave:
			if gp.IHave != nil {
				gp.IHave = append([]IHave(nil), gp.IHave...)
			}
		}
		out.Message.Gossip = gp
	}
	return out
}

func TestGossipMeshMachine(t *testing.T) {
	gossipMeshMachine().Run(t, 200)
}

func FuzzGossipMeshMachine(f *testing.F) {
	gossipMeshMachine().Fuzz(f)
}
