package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// An agent is a small box (an ESP32) on a remote LAN that dials out to this server over a WebSocket, so the
// server can run anywhere: a VPS, behind a reverse proxy. It does only the LAN work: magic packets, TCP probes,
// an ARP scan and relaying one TCP stream for SSH. SSH itself, with its key and host-key pinning, stays here.
//
// Protocol: JSON text frames {id, op, ...} answered by {id, err?, ...}; binary frames are relay data, the
// first byte naming the stream. Either side ends a stream with {"op":"close","sid":n}.

type agentConn struct {
	c  *websocket.Conn
	mu sync.Mutex
	n  int
	wt map[int]chan agentMsg // requests waiting for their reply
	ss map[byte]net.Conn     // open relay streams: our end of a net.Pipe
}

type agentMsg struct {
	ID    int     `json:"id,omitempty"`
	Op    string  `json:"op,omitempty"`
	Err   string  `json:"err,omitempty"`
	MAC   string  `json:"mac,omitempty"`
	Bcast string  `json:"bcast,omitempty"`
	Host  string  `json:"host,omitempty"`
	Port  int     `json:"port,omitempty"`
	Ports []int   `json:"ports,omitempty"`
	MS    int     `json:"ms,omitempty"`
	SID   byte    `json:"sid,omitempty"`
	Open  []int   `json:"open,omitempty"`    // probe: ports that accepted
	Shut  []int   `json:"refused,omitempty"` // probe: ports that refused (the host is up)
	Hosts []found `json:"hosts,omitempty"`   // scan
	Net   string  `json:"net,omitempty"`     // hello: the agent's network, like 192.168.1.0/24
	Ver   string  `json:"ver,omitempty"`     // hello: firmware version
}

var errAgentOffline = errors.New("its WakeUpLan agent is offline")

// call sends a request and waits for its reply.
func (a *agentConn) call(ctx context.Context, m agentMsg) (agentMsg, error) {
	ch := make(chan agentMsg, 1)
	a.mu.Lock()
	a.n++
	m.ID = a.n
	a.wt[m.ID] = ch
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.wt, m.ID); a.mu.Unlock() }()
	b, _ := json.Marshal(m)
	if err := a.c.Write(ctx, websocket.MessageText, b); err != nil {
		return agentMsg{}, errAgentOffline
	}
	select {
	case r, ok := <-ch:
		if !ok {
			return agentMsg{}, errAgentOffline
		}
		if r.Err != "" {
			return r, errors.New(r.Err)
		}
		return r, nil
	case <-ctx.Done():
		return agentMsg{}, errors.New("the WakeUpLan agent didn't answer in time")
	}
}

func (a *agentConn) wake(d Device) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := a.call(ctx, agentMsg{Op: "wake", MAC: d.MAC, Bcast: d.Broadcast})
	return err
}

// probe touches ports on host; up is true if any of upPorts accepted or refused.
func (a *agentConn) probe(ctx context.Context, host string, upPorts, ports []int) (up bool, open []int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second) // the agent probes a few ports at a time
	defer cancel()
	all := slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(upPorts), ports...))))
	r, err := a.call(ctx, agentMsg{Op: "probe", Host: host, Ports: all, MS: 800})
	if err != nil {
		return false, nil, err
	}
	for _, p := range upPorts {
		up = up || slices.Contains(r.Open, p) || slices.Contains(r.Shut, p)
	}
	for _, p := range ports {
		if slices.Contains(r.Open, p) {
			open = append(open, p)
		}
	}
	return up, open, nil
}

func (a *agentConn) scan(ctx context.Context) ([]found, error) {
	r, err := a.call(ctx, agentMsg{Op: "scan"})
	return r.Hosts, err
}

// dial opens a TCP stream to addr through the agent.
func (a *agentConn) dial(addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	pn, _ := strconv.Atoi(port)
	a.mu.Lock()
	sid := byte(0)
	for i := byte(1); i < 255; i++ {
		if a.ss[i] == nil {
			sid = i
			break
		}
	}
	if sid == 0 {
		a.mu.Unlock()
		return nil, errors.New("the WakeUpLan agent has too many open connections")
	}
	ours, theirs := net.Pipe()
	a.ss[sid] = ours
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := a.call(ctx, agentMsg{Op: "dial", Host: host, Port: pn, SID: sid}); err != nil {
		a.drop(sid, ours, false)
		return nil, err
	}
	go func() { // what the caller writes goes to the agent
		buf := make([]byte, 1+1024) // the agent's frames stay small
		buf[0] = sid
		for {
			n, err := ours.Read(buf[1:])
			if n > 0 && a.c.Write(context.Background(), websocket.MessageBinary, buf[:1+n]) != nil {
				err = io.EOF
			}
			if err != nil {
				a.drop(sid, ours, true)
				return
			}
		}
	}()
	return theirs, nil
}

// drop forgets stream sid if it is still c (nil: whatever it is), and tells the agent unless it told us.
func (a *agentConn) drop(sid byte, c net.Conn, tell bool) {
	a.mu.Lock()
	if c == nil {
		c = a.ss[sid]
	}
	if c == nil || a.ss[sid] != c { // already gone, or the id was reused by a newer stream
		a.mu.Unlock()
		return
	}
	delete(a.ss, sid)
	a.mu.Unlock()
	c.Close()
	if tell {
		b, _ := json.Marshal(agentMsg{Op: "close", SID: sid})
		a.c.Write(context.Background(), websocket.MessageText, b)
	}
}

// readLoop hands replies to their callers and relay data to its stream, until the connection ends.
func (a *agentConn) readLoop(ctx context.Context) {
	for {
		typ, b, err := a.c.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageBinary {
			if len(b) < 2 {
				continue
			}
			a.mu.Lock()
			c := a.ss[b[0]]
			a.mu.Unlock()
			if c != nil {
				c.SetWriteDeadline(time.Now().Add(10 * time.Second)) // a stuck reader must not stall every other reply
				if _, err := c.Write(b[1:]); err != nil {
					a.drop(b[0], c, true)
				}
			}
			continue
		}
		var m agentMsg
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if m.Op == "close" {
			a.drop(m.SID, nil, false)
			continue
		}
		a.mu.Lock()
		if ch := a.wt[m.ID]; ch != nil {
			ch <- m
		}
		a.mu.Unlock()
	}
	a.mu.Lock()
	for id, ch := range a.wt {
		close(ch)
		delete(a.wt, id)
	}
	sids := make([]byte, 0, len(a.ss))
	for sid := range a.ss {
		sids = append(sids, sid)
	}
	a.mu.Unlock()
	for _, sid := range sids {
		a.drop(sid, nil, false)
	}
}

// agentOnline is what the settings page shows for a connected agent.
type agentOnline struct {
	Since    time.Time
	Net, Ver string
	conn     *agentConn
}

// agent is the connection of the agent with this ID, or nil while it is offline.
func (s *store) agent(id string) *agentConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.online[id]; ok {
		return o.conn
	}
	return nil
}

// lan runs the LAN side of an action for device d: here, or through its agent.
func (s *store) lan(d Device) (*agentConn, error) {
	if d.Agent == "" {
		return nil, nil
	}
	if a := s.agent(d.Agent); a != nil {
		return a, nil
	}
	return nil, errAgentOffline
}

// agentWS is GET /agent: an agent connects with "Authorization: Bearer <token>".
func (s *server) agentWS(w http.ResponseWriter, r *http.Request) {
	key := "agent:" + s.clientIP(r)
	if s.lim.blocked(key) {
		http.Error(w, "too many bad tokens", http.StatusTooManyRequests)
		return
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	h := hashToken(strings.TrimSpace(tok))
	s.st.mu.Lock()
	i := slices.IndexFunc(s.st.Agents, func(a Agent) bool { return a.TokenHash == h })
	var ag Agent
	if i >= 0 {
		ag = s.st.Agents[i]
	}
	s.st.mu.Unlock()
	if i < 0 || tok == "" {
		s.lim.fail(key)
		http.Error(w, "unknown agent token", http.StatusUnauthorized)
		return
	}
	rc := http.NewResponseController(w) // the server's timeouts are for pages, not this long-lived connection
	rc.SetReadDeadline(time.Time{})
	rc.SetWriteDeadline(time.Time{})
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	a := &agentConn{c: c, wt: map[int]chan agentMsg{}, ss: map[byte]net.Conn{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The agent says hello first: its network and version, for the settings page.
	hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
	_, b, err := c.Read(hctx)
	hcancel()
	var hello agentMsg
	if err != nil || json.Unmarshal(b, &hello) != nil || hello.Op != "hello" {
		c.Close(websocket.StatusPolicyViolation, "say hello first")
		return
	}
	s.st.mu.Lock()
	if old, ok := s.st.online[ag.ID]; ok {
		old.conn.c.Close(websocket.StatusGoingAway, "replaced by a new connection")
	}
	s.st.online[ag.ID] = agentOnline{Since: time.Now(), Net: trim(hello.Net, 40), Ver: trim(hello.Ver, 20), conn: a}
	s.st.mu.Unlock()
	go func() { // a ping every 30 s keeps proxies from closing an idle connection, and notices a dead one
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
			pctx, pcancel := context.WithTimeout(ctx, 15*time.Second)
			err := c.Ping(pctx)
			pcancel()
			if err != nil {
				c.Close(websocket.StatusGoingAway, "no pong")
				return
			}
		}
	}()
	a.readLoop(ctx)
	s.st.mu.Lock()
	if s.st.online[ag.ID].conn == a {
		delete(s.st.online, ag.ID)
	}
	s.st.mu.Unlock()
}

// kickAgent closes a deleted agent's connection.
func (s *store) kickAgent(id string) {
	if a := s.agent(id); a != nil {
		a.c.Close(websocket.StatusPolicyViolation, "agent deleted")
	}
}
