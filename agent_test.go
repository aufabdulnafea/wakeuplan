package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// fakeAgent does what the ESP32 firmware does, on loopback.
func fakeAgent(t *testing.T, wsURL, token string, woke chan<- string) {
	c, _, err := websocket.Dial(t.Context(), wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	send := func(m agentMsg) { b, _ := json.Marshal(m); c.Write(context.Background(), websocket.MessageText, b) }
	send(agentMsg{Op: "hello", Net: "127.0.0.0/8", Ver: "test"})
	var mu sync.Mutex
	streams := map[byte]net.Conn{}
	go func() {
		for {
			typ, b, err := c.Read(context.Background())
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				mu.Lock()
				s := streams[b[0]]
				mu.Unlock()
				if s != nil {
					s.Write(b[1:])
				}
				continue
			}
			var m agentMsg
			json.Unmarshal(b, &m)
			r := agentMsg{ID: m.ID}
			switch m.Op {
			case "wake":
				woke <- m.MAC
			case "probe":
				for _, p := range m.Ports {
					if x, err := net.DialTimeout("tcp", net.JoinHostPort(m.Host, strconv.Itoa(p)), time.Second); err == nil {
						x.Close()
						r.Open = append(r.Open, p)
					}
				}
			case "scan":
				r.Hosts = []found{{IP: "127.0.0.9", MAC: "aa:bb:cc:dd:ee:09"}}
			case "dial":
				s, err := net.DialTimeout("tcp", net.JoinHostPort(m.Host, strconv.Itoa(m.Port)), time.Second)
				if err != nil {
					r.Err = err.Error()
					break
				}
				mu.Lock()
				streams[m.SID] = s
				mu.Unlock()
				go func() {
					buf := make([]byte, 1025)
					buf[0] = m.SID
					for {
						n, err := s.Read(buf[1:])
						if n > 0 {
							c.Write(context.Background(), websocket.MessageBinary, buf[:1+n])
						}
						if err != nil {
							send(agentMsg{Op: "close", SID: m.SID})
							return
						}
					}
				}()
			case "close":
				mu.Lock()
				if s := streams[m.SID]; s != nil {
					s.Close()
				}
				mu.Unlock()
				continue
			}
			send(r)
		}
	}()
}

// sshServer accepts the app's key and records the command it runs.
func sshServer(t *testing.T, client ssh.PublicKey) (port int, ran <-chan string) {
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(client.Marshal()) {
			return nil, io.EOF
		}
		return nil, nil
	}}
	cfg.AddHostKey(hs)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	out := make(chan string, 1)
	go func() {
		for { // probes connect too, and get no handshake
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go serveSSH(nc, cfg, out)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, out
}

func serveSSH(nc net.Conn, cfg *ssh.ServerConfig, out chan<- string) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, chReqs, _ := nch.Accept()
		for req := range chReqs {
			if req.Type == "exec" {
				req.Reply(true, nil)
				out <- string(req.Payload[4:])
				ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, 0))
				ch.Close()
			}
		}
	}
}

func TestAgent(t *testing.T) {
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(st, false, "setup123"))
	defer srv.Close()
	c := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	want := func(res *http.Response, code int) string {
		t.Helper()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != code {
			t.Fatalf("%s %s: got %d, want %d: %s", res.Request.Method, res.Request.URL.Path, res.StatusCode, code, b)
		}
		return string(b)
	}
	want(c.do("POST", "/setup", url.Values{"code": {"setup123"}, "username": {"admin"}, "email": {"admin@example.com"}, "password": {"correct horse"}, "password2": {"correct horse"}}), 303)

	// Adding an agent shows its link once; only its hash is kept.
	link := regexp.MustCompile(`http://[^"<]+/agent#[0-9a-f]{48}`).FindString(want(c.do("POST", "/settings", url.Values{"action": {"agent-add"}, "aname": {"Office"}}), 200))
	if link == "" || len(st.Agents) != 1 || strings.Contains(st.Agents[0].TokenHash, link[len(link)-48:]) {
		t.Fatal("no agent link shown", link)
	}
	token, ag := link[len(link)-48:], st.Agents[0].ID
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/agent"

	if _, _, err := websocket.Dial(t.Context(), wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer nope"}}}); err == nil {
		t.Fatal("a wrong token connected")
	}
	woke := make(chan string, 1)
	fakeAgent(t, wsURL, token, woke)
	for i := 0; st.agent(ag) == nil; i++ {
		if i > 100 {
			t.Fatal("agent never came online")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(want(c.do("GET", "/settings", nil), 200), "On 127.0.0.0/8") {
		t.Fatal("settings don't show the agent online")
	}

	// A device on the agent's network: saved with the agent, which must exist.
	sshPort, ran := sshServer(t, st.signer.PublicKey())
	dev := url.Values{"name": {"Remote"}, "ip": {"127.0.0.1"}, "mac": {"aa:bb:cc:dd:ee:07"}, "agent": {"nope"}, "ssh_user": {"me"}, "ssh_port": {strconv.Itoa(sshPort)}, "ports": {strconv.Itoa(sshPort)}}
	want(c.do("POST", "/devices", dev, "HX-Request", "true"), 422)
	dev.Set("agent", ag)
	want(c.do("POST", "/devices", dev, "HX-Request", "true"), 204)
	id := st.Devices[0].ID

	want(c.do("POST", "/devices/"+id+"/wake", nil, "HX-Request", "true"), 204)
	if mac := <-woke; mac != "aa:bb:cc:dd:ee:07" {
		t.Fatal(mac)
	}
	st.setPending(id, "", 0)

	// Status goes through the agent: the SSH port answers.
	a := st.agent(ag)
	if up, open, err := a.probe(t.Context(), "127.0.0.1", []int{sshPort}, []int{sshPort}); err != nil || !up || len(open) != 1 {
		t.Fatal(up, open, err)
	}

	// Shutdown: SSH runs here, its TCP stream relayed by the agent; the host key gets pinned.
	res := c.do("POST", "/devices/"+id+"/shutdown", nil, "HX-Request", "true")
	if want(res, 204); !strings.Contains(res.Header.Get("HX-Trigger"), "shutting down") {
		t.Fatal(res.Header.Get("HX-Trigger"), st.Log)
	}
	if cmd := <-ran; cmd != defaultShutdown {
		t.Fatal(cmd)
	}
	if d, _ := st.device(id); d.HostKey == "" {
		t.Fatal("host key not pinned")
	}

	// Scan through the agent; the add button carries the agent along.
	if g := want(c.do("POST", "/scan", url.Values{"agent": {ag}}), 200); !strings.Contains(g, "127.0.0.9") || !strings.Contains(g, "agent="+ag) {
		t.Fatal("agent scan result missing", g)
	}
	if g := want(c.do("GET", "/scan", nil), 200); !strings.Contains(g, `value="`+ag+`" selected`) {
		t.Fatal("scan page doesn't offer the agent", g)
	}
	if g := want(c.do("GET", "/devices/new?agent="+ag, nil), 200); !strings.Contains(g, `value="`+ag+`" selected`) {
		t.Fatal("device form doesn't preselect the agent", g)
	}

	// An agent in use can't be deleted; once free it can, and its connection ends.
	want(c.do("POST", "/settings", url.Values{"action": {"agent-delete"}, "id": {ag}}), 200)
	if len(st.Agents) != 1 {
		t.Fatal("deleted an agent in use")
	}
	want(c.do("POST", "/devices/"+id, url.Values{"action": {"delete"}}, "HX-Request", "true"), 204)
	want(c.do("POST", "/settings", url.Values{"action": {"agent-delete"}, "id": {ag}}), 200)
	for i := 0; st.agent(ag) != nil; i++ {
		if i > 100 {
			t.Fatal("deleted agent still connected")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A device whose agent is offline says so instead of trying here.
	st.edit(func() error {
		st.Devices = []Device{{ID: "x", Name: "X", IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:08", Agent: "gone"}}
		return nil
	})
	if err := st.doWake(st.Devices[0], "test"); err != errAgentOffline {
		t.Fatal(err)
	}
}
