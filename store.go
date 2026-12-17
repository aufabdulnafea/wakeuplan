package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type User struct {
	Name         string
	PasswordHash string
	Email        string    `json:",omitempty"` // for password resets and notifications
	Admin        bool      `json:",omitempty"`
	TOTP         string    `json:",omitempty"` // base32 authenticator secret; empty = two-factor off
	TOTPStep     int64     `json:",omitempty"` // last code's time step, so each code works only once
	Recovery     []string  `json:",omitempty"` // sha256 of unused 2FA recovery codes
	Gen          int       `json:",omitempty"` // bumped on a 2FA reset by an admin: ends every session
	Sessions     []Session `json:",omitempty"` // logged-in browsers; a cookie works only while its session is listed
	Links        []Link    `json:",omitempty"` // sign-in provider accounts that log in as this user
	Limited      bool      `json:",omitempty"` // a non-admin who may use only Devices (not every device)
	Devices      []string  `json:",omitempty"` // device IDs, when Limited
	Tokens       []Token   `json:",omitempty"` // API tokens
	Cur          string    `json:"-"`          // the request's own session ID, set by server.user
}

type Session struct {
	ID        string // sha256 of the secret in the cookie
	Created   time.Time
	Seen      time.Time
	IP, Agent string
}

// Token lets scripts use the API as its user, until revoked.
type Token struct {
	ID      string // short, to revoke it by
	Hash    string // sha256 of the secret
	Name    string
	Created time.Time
	Used    time.Time `json:",omitempty"`
}

// Can says whether u may see and use the device.
func (u User) Can(id string) bool { return u.Admin || !u.Limited || slices.Contains(u.Devices, id) }

type Link struct {
	Provider string // Provider.ID
	Subject  string // the provider's stable account ID
	Label    string // an email or username, only to show
}

type Device struct {
	ID           string
	Name         string
	MAC          string
	IP           string
	Broadcast    string `json:",omitempty"` // empty = every local broadcast address
	SSHUser      string `json:",omitempty"` // empty = no shutdown
	SSHPort      int    `json:",omitempty"`
	ShutdownCmd  string `json:",omitempty"`
	RebootCmd    string `json:",omitempty"` // empty = no restart button
	SleepCmd     string `json:",omitempty"` // empty = no sleep button
	HostKey      string `json:",omitempty"` // pinned on the first shutdown (trust on first use)
	WakeCron     string `json:",omitempty"`
	ShutdownCron string `json:",omitempty"`
	Ports        []int  `json:",omitempty"` // service ports shown open or closed on the card
	URL          string `json:",omitempty"` // the device's web page, linked from its name
	Agent        string `json:",omitempty"` // Agent.ID that reaches the device's network; empty = this server does
}

// Agent is a box on a remote network that reaches its devices for this server: see agent.go.
type Agent struct {
	ID, Name  string
	TokenHash string // sha256 of its secret token
	Created   time.Time
}

type Event struct {
	Time time.Time
	Who  string
	Msg  string
	Fail bool `json:",omitempty"`
}

type Data struct {
	Secret    string // signs sessions
	SSHKey    string // PEM ed25519 private key used for shutdowns
	Users     []User
	Devices   []Device
	Log       []Event
	Mail      Mail
	Providers []Provider `json:",omitempty"`
	Agents    []Agent    `json:",omitempty"`
}

// status is what the poller saw; it lives only in memory.
type status struct {
	Known, Up bool
	Seen      time.Time
	Pending   string // "wake", "shutdown", "reboot" or "sleep" while we wait for the device to follow
	Until     time.Time
	WentDown  bool  // seen down since Pending was set: a restart is done once it is back up
	Misses    int   // failed probes in a row; it takes two to call a device down, so one lost packet doesn't flap it
	Open      []int // which of the device's Ports answered
}

type store struct {
	mu     sync.Mutex
	path   string
	signer ssh.Signer
	Data
	status map[string]status
	online map[string]agentOnline // connected agents by ID
}

func openStore(path string) (*store, error) {
	s := &store{path: path, status: map[string]status{}, online: map[string]agentOnline{}}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &s.Data); err != nil {
			return nil, err
		}
	}
	if s.Secret == "" {
		s.Secret = newToken()
	}
	if s.SSHKey == "" {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		b, err := ssh.MarshalPrivateKey(priv, "wakeuplan")
		if err != nil {
			return nil, err
		}
		s.SSHKey = string(pem.EncodeToMemory(b))
	}
	if s.signer, err = ssh.ParsePrivateKey([]byte(s.SSHKey)); err != nil {
		return nil, err
	}
	return s, s.save()
}

// save writes the data atomically, readable only by this user: it holds the session secret and SSH key.
func (s *store) save() error {
	b, err := json.MarshalIndent(s.Data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// edit changes the data under the lock and saves it.
func (s *store) edit(f func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := f(); err != nil {
		return err
	}
	return s.save()
}

func (s *store) editUser(name string, f func(*User) error) error {
	return s.edit(func() error {
		i := slices.IndexFunc(s.Users, func(u User) bool { return u.Name == name })
		if i < 0 {
			return errors.New("user not found")
		}
		return f(&s.Users[i])
	})
}

// useCode accepts an authenticator code for the user, once: a code seen before is refused. A recovery code works too, once.
func (s *store) useCode(name, code string) error {
	return s.editUser(name, func(u *User) error {
		if h := hashToken(strings.ToLower(strings.TrimSpace(code))); u.TOTP != "" && slices.Contains(u.Recovery, h) {
			u.Recovery = slices.DeleteFunc(u.Recovery, func(x string) bool { return x == h })
			return nil
		}
		step := totpMatch(u.TOTP, code)
		if u.TOTP == "" || step == 0 || step <= u.TOTPStep {
			return errors.New("That code didn't work. Enter the newest 6-digit code from your authenticator app.")
		}
		u.TOTPStep = step
		return nil
	})
}

func (s *store) device(id string) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.Devices, func(d Device) bool { return d.ID == id })
	if i < 0 {
		return Device{}, false
	}
	return s.Devices[i], true
}

// logEvent keeps the last 200 actions, for the activity list.
func (s *store) logEvent(who, msg string, fail bool) {
	s.edit(func() error {
		s.Log = append(s.Log, Event{time.Now(), who, msg, fail})
		if len(s.Log) > 200 {
			s.Log = s.Log[len(s.Log)-200:]
		}
		return nil
	})
	go s.notifyAdmins(who, msg, fail)
}

// setEmail stores a user's email address; two users can't share one, so a reset by email finds one account.
func (s *store) setEmail(name, addr string) error {
	addr, err := checkEmail(addr)
	if err != nil {
		return err
	}
	return s.editUser(name, func(u *User) error {
		if addr != "" && slices.ContainsFunc(s.Users, func(x User) bool { return x.Name != name && strings.EqualFold(x.Email, addr) }) {
			return errors.New("Another user already has that email address.")
		}
		u.Email = addr
		return nil
	})
}

func (s *store) setPending(id, what string, d time.Duration) {
	s.mu.Lock()
	st := s.status[id]
	st.Pending, st.Until, st.WentDown = what, time.Now().Add(d), false
	s.status[id] = st
	s.mu.Unlock()
}

// claim marks device id as busy with what, unless it already is: one power action at a time.
// The SSH call can take 25 seconds, so the claim outlives it; setPending then sets the real wait.
func (s *store) claim(id, what string) (busy string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status[id]
	if st.Pending != "" && time.Now().Before(st.Until) {
		return st.Pending, false
	}
	st.Pending, st.Until, st.WentDown = what, time.Now().Add(30*time.Second), false
	s.status[id] = st
	return "", true
}

// tokenUser finds the user an API token belongs to, and the token's name.
func (s *store) tokenUser(secret string) (*User, string) {
	if secret == "" {
		return nil, ""
	}
	h := hashToken(secret)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Users {
		for j, t := range s.Users[i].Tokens {
			if t.Hash != h {
				continue
			}
			if time.Since(t.Used) > time.Minute { // saved at most once a minute, not on every call
				s.Users[i].Tokens[j].Used = time.Now()
				s.save()
			}
			u := s.Users[i]
			return &u, t.Name
		}
	}
	return nil, ""
}

func newToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(t string) string { s := sha256.Sum256([]byte(t)); return hex.EncodeToString(s[:]) }
