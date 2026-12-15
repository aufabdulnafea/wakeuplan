package main

// Outgoing email over SMTP, with the standard library only. One HTML layout (mail.html) renders every message;
// each also goes out as plain text, so it reads well in any client.

import (
	"bytes"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

//go:embed mail.html
var mailHTML string

var mailTmpl = template.Must(template.New("").Parse(mailHTML))

// Mail is the SMTP account WakeUpLan sends from. Email is off while Host is empty.
type Mail struct {
	Host   string `json:",omitempty"`
	Port   int    `json:",omitempty"`
	User   string `json:",omitempty"`
	Pass   string `json:",omitempty"`
	From   string `json:",omitempty"`
	URL    string `json:",omitempty"` // the address people open WakeUpLan at, for links; never taken from a request
	Notify string `json:",omitempty"` // "fail" or "all": which activity is emailed to admins
}

func (m Mail) On() bool { return m.Host != "" && m.From != "" }

// email is one message; the layout in mail.html turns it into HTML, text() into plain text.
type email struct {
	Subject, Preheader string
	Tone               string // "ok", "fail" or "": the colour of the badge above the heading
	Badge, Heading     string
	Body               []string
	Facts              [][2]string
	Button, Link       string
	Note               string
	AppURL             string
}

func (e email) text() string {
	var b strings.Builder
	b.WriteString(e.Heading + "\n\n")
	for _, p := range e.Body {
		b.WriteString(p + "\n\n")
	}
	for _, f := range e.Facts {
		fmt.Fprintf(&b, "%s: %s\n", f[0], f[1])
	}
	if len(e.Facts) > 0 {
		b.WriteString("\n")
	}
	if e.Link != "" {
		fmt.Fprintf(&b, "%s:\n%s\n\n", e.Button, e.Link)
	}
	if e.Note != "" {
		b.WriteString(e.Note + "\n\n")
	}
	b.WriteString("-- \nWakeUpLan " + e.AppURL + "\n")
	return b.String()
}

// checkMail validates SMTP settings from the form and fills in defaults.
func checkMail(m *Mail) error {
	m.URL = strings.TrimRight(m.URL, "/")
	if m.Host == "" {
		return nil
	}
	if len(m.Host) > 253 || strings.ContainsAny(m.Host, " /:\r\n") {
		return errors.New("Enter the SMTP server's host name, like smtp.example.com.")
	}
	if m.Port == 0 {
		m.Port = 587
	}
	if m.Port < 1 || m.Port > 65535 {
		return errors.New("The SMTP port must be a number from 1 to 65535.")
	}
	if strings.ContainsAny(m.User+m.Pass, "\r\n") {
		return errors.New("The SMTP user name and password must be one line.")
	}
	a, err := mail.ParseAddress(m.From)
	if err != nil {
		return errors.New("Enter the sender address, like wakeuplan@example.com or WakeUpLan <wakeuplan@example.com>.")
	}
	m.From = a.String()
	u, err := url.Parse(m.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("Enter the address you open WakeUpLan at, like https://wake.example.com. Links in emails point there.")
	}
	if m.Notify != "" && m.Notify != "fail" && m.Notify != "all" {
		m.Notify = ""
	}
	return nil
}

// checkEmail validates a user's email address; empty is allowed.
func checkEmail(addr string) (string, error) {
	if addr == "" {
		return "", nil
	}
	a, err := mail.ParseAddress(addr)
	if err != nil || a.Address != addr || len(addr) > 254 {
		return "", errors.New("Enter a valid email address, like jane@example.com.")
	}
	return addr, nil
}

// send renders e and delivers it to one address.
func (m Mail) send(to string, e email) error {
	if !m.On() {
		return errors.New("email isn't set up")
	}
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return err
	}
	if from.Name == "" {
		from.Name = "WakeUpLan"
	}
	rcpt, err := mail.ParseAddress(to)
	if err != nil {
		return err
	}
	e.AppURL = m.URL
	var html bytes.Buffer
	if err := mailTmpl.Execute(&html, e); err != nil {
		return err
	}
	var msg, body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, part := range []struct{ typ, s string }{{"text/plain", e.text()}, {"text/html", html.String()}} {
		w, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {part.typ + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		qp := quotedprintable.NewWriter(w)
		qp.Write([]byte(part.s))
		qp.Close()
	}
	mw.Close()
	_, domain, _ := strings.Cut(from.Address, "@")
	for _, h := range [][2]string{
		{"From", from.String()}, {"To", rcpt.String()}, {"Subject", mime.QEncoding.Encode("utf-8", e.Subject)},
		{"Date", time.Now().Format(time.RFC1123Z)}, {"Message-ID", "<" + newToken()[:24] + "@" + domain + ">"},
		{"MIME-Version", "1.0"}, {"Auto-Submitted", "auto-generated"},
		{"Content-Type", "multipart/alternative; boundary=" + mw.Boundary()},
	} {
		msg.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	msg.WriteString("\r\n")
	msg.Write(body.Bytes())
	return m.deliver(from.Address, rcpt.Address, msg.Bytes())
}

// deliver speaks SMTP: implicit TLS on port 465, otherwise STARTTLS when offered.
// net/smtp refuses to send the password over a connection without TLS (except to localhost).
func (m Mail) deliver(from, to string, msg []byte) error {
	addr := net.JoinHostPort(m.Host, strconv.Itoa(cmp(m.Port, 587)))
	d := &net.Dialer{Timeout: 10 * time.Second}
	cfg := &tls.Config{ServerName: m.Host}
	var conn net.Conn
	var err error
	if m.Port == 465 {
		conn, err = tls.DialWithDialer(d, "tcp", addr, cfg)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second)) // with the dial, inside the 40 s write timeout of a test send
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok && m.Port != 465 {
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	}
	if m.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.User, m.Pass, m.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (s *store) mail() Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Mail
}

// notifyAdmins emails an activity event to every admin with an email address, if notifications are on.
func (s *store) notifyAdmins(who, msg string, fail bool) {
	s.mu.Lock()
	m := s.Mail
	var to []string
	for _, u := range s.Users {
		if u.Admin && u.Email != "" {
			to = append(to, u.Email)
		}
	}
	s.mu.Unlock()
	if !m.On() || m.Notify == "" || (m.Notify == "fail" && !fail) || len(to) == 0 {
		return
	}
	e := email{Subject: msg, Preheader: msg + " · by " + who, Tone: "ok", Badge: "Activity", Heading: msg,
		Facts:  [][2]string{{"By", who}, {"When", time.Now().Format("Mon, Jan 2 2006 at 15:04 MST")}},
		Button: "Open WakeUpLan", Link: m.URL,
		Note: "You get this because email notifications are on in WakeUpLan. An admin can turn them off under Settings → Email."}
	if fail {
		e.Tone, e.Badge = "fail", "Action failed"
		e.Body = []string{"WakeUpLan couldn't finish this. Check that the device is on the network and that its settings are right."}
	}
	for _, t := range to {
		if err := m.send(t, e); err != nil {
			log.Printf("email to %s: %v", t, err)
		}
	}
}

// mailUser sends e to one user's address in the background, if they have one and email is on.
func (s *store) mailUser(name string, e email) {
	s.mu.Lock()
	m, to := s.Mail, ""
	for _, u := range s.Users {
		if u.Name == name {
			to = u.Email
		}
	}
	s.mu.Unlock()
	if to == "" || !m.On() {
		return
	}
	go func() {
		if err := m.send(to, e); err != nil {
			log.Printf("email to %s: %v", to, err)
		}
	}()
}

func passwordChangedEmail(name, ip string) email {
	return email{Subject: "Your WakeUpLan password was changed", Preheader: "If this wasn't you, contact your admin now.",
		Tone: "ok", Badge: "Security", Heading: "Your password was changed",
		Body:  []string{"The password for your WakeUpLan account was just changed, and every other session was logged out."},
		Facts: [][2]string{{"Account", name}, {"When", time.Now().Format("Mon, Jan 2 2006 at 15:04 MST")}, {"From", ip}},
		Note:  "If this wasn't you, contact your WakeUpLan admin right away."}
}
