package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// api lets in requests with a valid "Authorization: Bearer <token>" header. Tokens work only on /api routes.
func (s *server) api(h func(http.ResponseWriter, *http.Request, *User, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := "api:" + s.clientIP(r)
		if s.lim.blocked(key) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many bad tokens. Try again in a few minutes."})
			return
		}
		tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		u, name := s.st.tokenUser(strings.TrimSpace(tok))
		if u == nil {
			s.lim.fail(key)
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Send a valid API token: Authorization: Bearer <token>."})
			return
		}
		h(w, r, u, name)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

type apiDevice struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	IP       string    `json:"ip"`
	MAC      string    `json:"mac"`
	State    string    `json:"state"` // up, down, unknown, waking or stopping
	Up       bool      `json:"up"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Ports    []int     `json:"ports,omitempty"`
	Open     []int     `json:"open_ports,omitempty"`
	Actions  []string  `json:"actions"`
}

func (s *server) apiDevices(w http.ResponseWriter, r *http.Request, u *User, _ string) {
	out := []apiDevice{}
	for _, c := range s.cards(u) {
		d := apiDevice{ID: c.ID, Name: c.Name, IP: c.IP, MAC: c.MAC, State: c.State(), Up: c.Up, LastSeen: c.Seen, Ports: c.Ports, Open: c.Open, Actions: []string{"wake"}}
		for _, v := range []string{"shutdown", "reboot", "sleep"} {
			if powerCmd(c.Device, v) != "" {
				d.Actions = append(d.Actions, v)
			}
		}
		out = append(out, d)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) apiAction(w http.ResponseWriter, r *http.Request, u *User, token string) {
	msg, err := s.power(u, r.PathValue("id"), r.PathValue("verb"), u.Name+" (token "+token+")")
	switch {
	case err == errGone:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"message": msg})
	}
}
