package relay

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	"agentd/internal/session"
	"agentd/internal/stream"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// AckTimeout is ACK_TIMEOUT.
const AckTimeout = 15 * time.Second

// forward handles a data stream opened by a local agentd node:
//   - HTTP services -> tunnel to trusted agentedge with verified member identity
//   - local target  -> direct splice on target node's session
//   - remote target -> 1-hop SESSION_RELAY_PEER forward to route.TargetRelay
func (h *Hub) forward(ns *nodeSession, st *session.Stream) {
	trace := randomBytes(16)
	st.SetReadDeadline(time.Now().Add(AckTimeout))
	var so pb.StreamOpen
	if err := wire.ReadMsg(st, &so, wire.OpenMax); err != nil {
		stream.Fail(st, pb.Status_BAD_REQUEST, "unreadable StreamOpen", trace)
		return
	}
	st.SetReadDeadline(time.Time{})
	if len(so.Certs) > wire.OpenMaxCerts {
		stream.Fail(st, pb.Status_BAD_REQUEST, "too many membership certificates", trace)
		return
	}
	var body pb.OpenBody
	if so.Open == nil || proto.Unmarshal(so.Open.Body, &body) != nil {
		stream.Fail(st, pb.Status_BAD_REQUEST, "undecodable open", trace)
		return
	}
	if status, msg := h.checkOpenPre(ns, &body); status != pb.Status_OK {
		stream.Fail(st, status, msg, trace)
		return
	}
	if !wire.Verify(body.From, wire.CtxOpen, so.Open.Body, so.Open.Sig) {
		stream.Fail(st, pb.Status_BAD_SIGNATURE, "open signature does not verify", trace)
		return
	}
	if !wire.WithinWindow(body.IssuedAt, time.Now()) {
		stream.Fail(st, pb.Status_TIMESTAMP_OUT_OF_WINDOW, "issued_at outside the time window", trace)
		return
	}
	if !h.nonces.Check(body.From, body.Nonce, time.Now()) {
		stream.Fail(st, pb.Status_REPLAY, "nonce already seen", trace)
		return
	}

	q := &pb.StreamLookup{Workspace: body.Workspace, From: body.From, Kind: body.Kind}
	if t := body.Tcp; t != nil {
		q.Proto, q.Domain, q.Port = t.Proto, t.Domain, t.Port
	}
	if t := body.Task; t != nil {
		q.Executor = t.Executor
	}
	lookup := func(mode lookupMode) (*pb.RelayAnswer, error) {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout+time.Second)
		defer cancel()
		return h.backend.Lookup(ctx, &pb.RelayLookup{Query: &pb.RelayLookup_Stream{Stream: q}}, mode)
	}
	a, err := lookup(cached)
	if err != nil {
		stream.Fail(st, pb.Status_CONTROL_NOT_READY, "control plane unreachable", trace)
		return
	}
	route := a.GetRoute()
	if a.Status != pb.Status_OK || route == nil {
		status := a.Status
		if status == pb.Status_OK {
			status = pb.Status_BAD_REQUEST
		}
		stream.Reject(st, &pb.Ack{Status: status, Message: a.Message, RulesVersion: route.GetRulesVersion(), TraceId: trace})
		return
	}

	// Member HTTP service: forward to independent agentedge with authenticated member identity.
	if route.TargetKind == pb.StreamRoute_EDGE {
		if h.pickEdge() == nil {
			stream.Fail(st, pb.Status_SERVICE_NOT_READY, "no edge available", trace)
			return
		}
		if err := wire.WriteMsg(st, &pb.Ack{Status: pb.Status_OK, RulesVersion: route.RulesVersion, TraceId: trace}); err != nil {
			st.Reset()
			return
		}
		if err := h.tunnelMemberHTTP(st, ns, body.Tcp.GetDomain()); err != nil {
			h.log.Warn("member http edge tunnel ended", "node", ns.name, "domain", body.Tcp.GetDomain(), "err", err)
			st.Reset()
			return
		}
		st.Close()
		return
	}

	// 1. Local delivery if target is connected to this relay.
	if target := h.session(route.Target); target != nil {
		so.Relay = &pb.RelayInfo{FromName: ns.name, RulesVersion: route.RulesVersion, TraceId: trace, RelayedAt: uint64(time.Now().UnixMilli()), Target: route.Target}
		h.spliceToLocal(st, target, &so, trace, route.TargetName)
		return
	}

	// 2. Cross-relay delivery (direct 1-hop or bounded source-routed multi-hop
	// via SESSION_RELAY_PEER) when target is on another relay.
	if route.TargetRelay != "" && route.TargetRelay != h.name {
		relayPath := route.RelayPath
		if len(relayPath) == 0 {
			relayPath = []string{route.TargetRelay}
		}
		so.Relay = &pb.RelayInfo{
			FromName:     ns.name,
			RulesVersion: route.RulesVersion,
			TraceId:      trace,
			RelayedAt:    uint64(time.Now().UnixMilli()),
			Target:       route.Target,
			RelayPath:    relayPath,
			HopIndex:     0,
		}
		retry := h.forwardViaPeer(st, route, &so, trace, true)
		if !retry {
			return
		}
		// Stale target_relay or broken transit path: refresh from control plane once.
		h.backend.ForgetWorkspace(body.Workspace)
		a2, err2 := lookup(fresh)
		if err2 != nil || a2.Status != pb.Status_OK || a2.GetRoute() == nil {
			stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: route.TargetName + " is offline", RulesVersion: route.RulesVersion, TraceId: trace})
			return
		}
		r2 := a2.GetRoute()
		if target := h.session(r2.Target); target != nil {
			so.Relay.RelayPath = nil
			so.Relay.HopIndex = 0
			h.spliceToLocal(st, target, &so, trace, r2.TargetName)
			return
		}
		if r2.TargetRelay != "" && r2.TargetRelay != h.name {
			p2 := r2.RelayPath
			if len(p2) == 0 {
				p2 = []string{r2.TargetRelay}
			}
			so.Relay.RelayPath = p2
			so.Relay.HopIndex = 0
			_ = h.forwardViaPeer(st, r2, &so, trace, false)
			return
		}
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: r2.TargetName + " is offline", RulesVersion: r2.RulesVersion, TraceId: trace})
		return
	}

	stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: route.TargetName + " is not connected to any relay", RulesVersion: route.RulesVersion, TraceId: trace})
}

func (h *Hub) forwardViaPeer(st *session.Stream, route *pb.StreamRoute, so *pb.StreamOpen, trace []byte, allowRetry bool) (shouldRetry bool) {
	nextHop := route.TargetRelay
	fallbackURL := route.TargetRelayUrl
	fallbackKey := route.TargetRelayKey
	if path := so.GetRelay().GetRelayPath(); len(path) > 0 {
		nextHop = path[0]
		if nextHop != route.TargetRelay {
			fallbackURL = ""
			fallbackKey = nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), AckTimeout)
	pmux, err := h.getPeerMux(ctx, nextHop, fallbackURL, fallbackKey)
	cancel()
	if err != nil {
		if allowRetry {
			return true
		}
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: "peer relay " + nextHop + " unreachable: " + err.Error(), RulesVersion: route.RulesVersion, TraceId: trace})
		return false
	}
	octx, ocancel := context.WithTimeout(context.Background(), AckTimeout)
	out, err := pmux.OpenStream(octx)
	ocancel()
	if err != nil {
		if allowRetry {
			return true
		}
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: "cannot open stream on peer relay " + nextHop, RulesVersion: route.RulesVersion, TraceId: trace})
		return false
	}
	if err := wire.WriteMsg(out, so); err != nil {
		out.Reset()
		if allowRetry {
			return true
		}
		stream.Fail(st, pb.Status_TARGET_OFFLINE, "peer relay write failed", trace)
		return false
	}
	// Forward early data (e.g. TLS ClientHello required by egress nodes before
	// Ack) concurrently while waiting for Ack from the peer relay.
	up := make(chan struct{})
	go func() {
		defer close(up)
		if _, err := copyHalf(out, st); err != nil {
			out.Reset()
			st.Reset()
		}
	}()
	ack, err := stream.ReadAck(out, AckTimeout)
	if err != nil {
		out.Reset()
		stream.Fail(st, pb.Status_TIMEOUT, "no Ack from peer relay "+nextHop, trace)
		return false
	}
	if len(ack.TraceId) == 0 {
		ack.TraceId = trace
	}
	if ack.Status != pb.Status_OK {
		out.Reset()
		if ack.Status == pb.Status_TARGET_OFFLINE {
			// Target may have migrated relays or transit path changed; drop stale cache immediately.
			h.backend.Forget(route.Target)
		}
		stream.Reject(st, ack)
		return false
	}
	if err := wire.WriteMsg(st, ack); err != nil {
		out.Reset()
		st.Reset()
		return false
	}
	if _, err := copyHalf(st, out); err != nil {
		out.Reset()
		st.Reset()
	}
	<-up
	st.Close()
	out.Close()
	return false
}

// forwardTransitHop relays an intermediate source-routed stream to nextHop
// over SESSION_RELAY_PEER without consulting agentserver.
func (h *Hub) forwardTransitHop(st *session.Stream, nextHop string, so *pb.StreamOpen, trace []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), AckTimeout)
	pmux, err := h.getPeerMux(ctx, nextHop, "", nil)
	cancel()
	if err != nil {
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: "transit next hop " + nextHop + " unreachable: " + err.Error(), TraceId: trace})
		return
	}
	octx, ocancel := context.WithTimeout(context.Background(), AckTimeout)
	out, err := pmux.OpenStream(octx)
	ocancel()
	if err != nil {
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: "cannot open transit stream to " + nextHop, TraceId: trace})
		return
	}
	if err := wire.WriteMsg(out, so); err != nil {
		out.Reset()
		stream.Fail(st, pb.Status_TARGET_OFFLINE, "transit write failed", trace)
		return
	}
	up := make(chan struct{})
	go func() {
		defer close(up)
		if _, err := copyHalf(out, st); err != nil {
			out.Reset()
			st.Reset()
		}
	}()
	ack, err := stream.ReadAck(out, AckTimeout)
	if err != nil {
		out.Reset()
		stream.Fail(st, pb.Status_TIMEOUT, "no Ack from transit hop "+nextHop, trace)
		return
	}
	if len(ack.TraceId) == 0 {
		ack.TraceId = trace
	}
	if ack.Status != pb.Status_OK {
		out.Reset()
		stream.Reject(st, ack)
		return
	}
	if err := wire.WriteMsg(st, ack); err != nil {
		out.Reset()
		st.Reset()
		return
	}
	if _, err := copyHalf(st, out); err != nil {
		out.Reset()
		st.Reset()
	}
	<-up
	st.Close()
	out.Close()
}

func (h *Hub) spliceToLocal(st *session.Stream, target *nodeSession, so *pb.StreamOpen, trace []byte, targetName string) {
	octx, ocancel := context.WithTimeout(context.Background(), AckTimeout)
	out, err := target.mux.OpenStream(octx)
	ocancel()
	if err != nil {
		stream.Fail(st, pb.Status_TARGET_OFFLINE, "cannot open a stream to "+targetName, trace)
		return
	}
	if err := wire.WriteMsg(out, so); err != nil {
		out.Reset()
		stream.Fail(st, pb.Status_TARGET_OFFLINE, "target stream failed", trace)
		return
	}
	up := make(chan struct{})
	go func() {
		defer close(up)
		if _, err := copyHalf(out, st); err != nil {
			out.Reset()
			st.Reset()
		}
	}()
	ack, err := stream.ReadAck(out, AckTimeout)
	if err != nil {
		out.Reset()
		stream.Fail(st, pb.Status_TIMEOUT, "no Ack from "+targetName, trace)
		return
	}
	if len(ack.TraceId) == 0 {
		ack.TraceId = trace
	}
	if ack.Status != pb.Status_OK {
		out.Reset()
		stream.Reject(st, ack)
		return
	}
	if err := wire.WriteMsg(st, ack); err != nil {
		out.Reset()
		st.Reset()
		return
	}
	if _, err := copyHalf(st, out); err != nil {
		out.Reset()
		st.Reset()
	}
	<-up
	st.Close()
	out.Close()
}

func copyHalf(dst, src *session.Stream) (int64, error) {
	n, err := stream.Copy(dst, src)
	if err == nil {
		dst.CloseWrite()
	}
	return n, err
}

func (h *Hub) checkOpenPre(ns *nodeSession, body *pb.OpenBody) (pb.Status, string) {
	switch {
	case body.Kind == pb.Kind_KIND_CONTROL:
		return pb.Status_BAD_REQUEST, "only stream 1 may be a control stream"
	case body.Kind != pb.Kind_KIND_TCP && body.Kind != pb.Kind_KIND_TASK:
		return pb.Status_BAD_REQUEST, "unknown stream kind"
	case body.Kind == pb.Kind_KIND_TCP && body.Tcp == nil, body.Kind == pb.Kind_KIND_TASK && body.Task == nil:
		return pb.Status_BAD_REQUEST, "stream parameters missing"
	case body.Workspace != ns.ws:
		return pb.Status_WORKSPACE_MISMATCH, "workspace does not match the session"
	case string(body.From) != string(ns.id):
		return pb.Status_FROM_MISMATCH, "from does not match the session identity"
	case string(body.To) != string(h.pub):
		return pb.Status_BAD_REQUEST, "to is not this relay"
	}
	return pb.Status_OK, ""
}
