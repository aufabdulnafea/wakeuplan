package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// magicPacket is 6 x 0xFF then the MAC 16 times.
func magicPacket(mac net.HardwareAddr) []byte {
	p := make([]byte, 0, 102)
	p = append(p, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	for range 16 {
		p = append(p, mac...)
	}
	return p
}

// wake sends the magic packet to the device's broadcast address, or to every local one, on UDP ports 9 and 7.
func wake(d Device) error {
	mac, err := net.ParseMAC(d.MAC)
	if err != nil {
		return err
	}
	targets := []string{d.Broadcast}
	if d.Broadcast == "" {
		targets = append(localBroadcasts(), "255.255.255.255")
	}
	pkt, sent := magicPacket(mac), 0
	var last error
	for _, t := range targets {
		for _, port := range []string{"9", "7"} {
			c, err := net.Dial("udp4", net.JoinHostPort(t, port)) // Go sets SO_BROADCAST on UDP sockets
			if err == nil {
				_, err = c.Write(pkt)
				c.Close()
			}
			if err != nil {
				last = err
				continue
			}
			sent++
		}
	}
	if sent == 0 {
		return last
	}
	return nil
}

// localNets are this machine's private IPv4 networks.
func localNets() []netip.Prefix {
	var out []netip.Prefix
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || !physical(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// physical says whether a network interface sits on real hardware (eth0, wlan0), directly or through a
// bridge, bond or VLAN on top of one. Docker's and libvirt's bridges and veth pairs are virtual.
// On systems without /sys/class/net every interface counts.
func physical(name string) bool {
	dir := "/sys/class/net/" + name
	if _, err := os.Stat("/sys/class/net"); err != nil {
		return true
	}
	if _, err := os.Stat(dir + "/device"); err == nil {
		return true
	}
	lower, _ := filepath.Glob(dir + "/lower_*") // a bridge's ports, a bond's or VLAN's parent
	for _, l := range lower {
		if physical(strings.TrimPrefix(filepath.Base(l), "lower_")) {
			return true
		}
	}
	return false
}

func localBroadcasts() []string {
	var out []string
	for _, p := range localNets() {
		if p.Bits() < 31 {
			out = append(out, lastAddr(p).String())
		}
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | (1<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// probePorts are commonly open (or at least answered) on PCs, servers and NAS boxes.
var probePorts = []int{22, 80, 443, 445, 139, 3389, 5900, 8080, 9}

// alive says whether host answers on any probe port. A refused connection counts: only a running
// machine sends the reset. Needs no root, unlike ping.
func alive(ctx context.Context, host string, ports []int, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	found := make(chan bool, len(ports))
	for _, p := range ports {
		go func() {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p)))
			if err == nil {
				c.Close()
			}
			found <- err == nil || errors.Is(err, syscall.ECONNREFUSED)
		}()
	}
	for range ports {
		if <-found {
			return true
		}
	}
	return false
}

// openPorts returns the ports of host that accept a connection.
func openPorts(ctx context.Context, host string, ports []int, timeout time.Duration) []int {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ok := make([]bool, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p))); err == nil {
				c.Close()
				ok[i] = true
			}
		}()
	}
	wg.Wait()
	var out []int
	for i, p := range ports {
		if ok[i] {
			out = append(out, p)
		}
	}
	return out
}

// runSSH runs cmd on the device over SSH with this app's key. The host key is
// pinned on first use; a changed key is refused until an admin clears it.
// dial opens the TCP connection: directly, or through the device's agent.
func runSSH(d Device, cmd string, signer ssh.Signer, pin func(key string), dial func(addr string) (net.Conn, error)) error {
	cfg := &ssh.ClientConfig{
		User:    d.SSHUser,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: 8 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got := base64.StdEncoding.EncodeToString(k.Marshal())
			if d.HostKey == "" {
				pin(got)
				return nil
			}
			if got != d.HostKey {
				return errors.New("the device's SSH host key changed; if that's expected, clear it in the device settings")
			}
			return nil
		},
	}
	addr := net.JoinHostPort(d.IP, strconv.Itoa(cmp(d.SSHPort, 22)))
	nc, err := dial(addr)
	if err != nil {
		return err
	}
	nc.SetDeadline(time.Now().Add(cfg.Timeout)) // the handshake's; cleared below
	cc, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		nc.Close()
		return err
	}
	nc.SetDeadline(time.Time{})
	c := ssh.NewClient(cc, chans, reqs)
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case err = <-done:
	case <-time.After(15 * time.Second):
		return nil // still running: shutdowns often never return
	}
	var missing *ssh.ExitMissingError
	if err == nil || errors.As(err, &missing) || errors.Is(err, io.EOF) {
		return nil // the machine went down before answering
	}
	if msg := strings.TrimSpace(stderr.String()); msg != "" {
		return errors.New(trim(msg, 200))
	}
	return err
}

const (
	defaultShutdown = "sudo shutdown -h now"
	suggestReboot   = "sudo shutdown -r now"
	suggestSleep    = "sudo systemctl suspend"
)

// powerCmd is the command for a power action over SSH; empty when the device can't do it.
func powerCmd(d Device, verb string) string {
	if d.SSHUser == "" {
		return ""
	}
	return map[string]string{"shutdown": cmp(d.ShutdownCmd, defaultShutdown), "reboot": d.RebootCmd, "sleep": d.SleepCmd}[verb]
}

// keyLine is the authorized_keys line for this app's key. Its forced command runs only the commands
// WakeUpLan suggests, so even a leaked key can do no more than power the machine off, restart or suspend it.
func keyLine(pub ssh.PublicKey) string {
	allowed := strings.ReplaceAll(strings.Join([]string{defaultShutdown, suggestReboot, suggestSleep}, "|"), " ", `\ `)
	return `restrict,command="case $SSH_ORIGINAL_COMMAND in ` + allowed + `) $SSH_ORIGINAL_COMMAND;; *) echo the authorized_keys line does not allow this command >&2; exit 1;; esac" ` +
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " wakeuplan"
}

type found struct {
	IP, MAC, Name string
	Known         string // name of the device already saved with this MAC or IP
}

// scan finds machines on this host's private networks (each capped at a /22): one quick TCP touch per
// address makes the kernel resolve its MAC, so even firewalled machines show up in the ARP table.
func scan(ctx context.Context) []found {
	nets := localNets()
	self := map[netip.Addr]bool{}
	for _, p := range nets {
		self[p.Addr()] = true
	}
	var hosts []netip.Addr
	seen := map[netip.Addr]bool{} // several addresses on one network would list each host once per address
	for _, p := range nets {
		if p.Bits() < 22 {
			p = netip.PrefixFrom(p.Addr(), 22)
		}
		if p.Bits() >= 31 {
			continue
		}
		last := lastAddr(p)
		for a := p.Masked().Addr().Next(); a.Less(last); a = a.Next() {
			if !self[a] && !seen[a] {
				seen[a] = true
				hosts = append(hosts, a)
			}
		}
	}
	var mu sync.Mutex
	up := map[string]bool{}
	sem := make(chan struct{}, 256)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			if alive(ctx, h.String(), []int{80, 22, 445}, 700*time.Millisecond) {
				mu.Lock()
				up[h.String()] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	arp := readARP()
	var out []found
	for _, h := range hosts {
		ip := h.String()
		if mac, ok := arp[ip]; ok || up[ip] {
			out = append(out, found{IP: ip, MAC: mac})
		}
	}
	for i := range out { // names, in parallel, a second at most
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if n, err := net.DefaultResolver.LookupAddr(c, out[i].IP); err == nil && len(n) > 0 {
				out[i].Name = strings.TrimSuffix(n[0], ".")
			}
		}()
	}
	wg.Wait()
	return out
}

// readARP reads complete entries of the Linux neighbour table: IP -> MAC.
// shortcut: Linux only; on other systems the scan finds machines but not their MACs.
func readARP() map[string]string {
	out := map[string]string{}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		x := strings.Fields(sc.Text())
		if len(x) >= 4 && x[2] != "0x0" && x[3] != "00:00:00:00:00:00" {
			out[x[0]] = x[3]
		}
	}
	return out
}

// pollStatus probes every device every 2 seconds until ctx ends.
func (s *store) pollStatus(ctx context.Context) {
	for {
		s.mu.Lock()
		devs := slices.Clone(s.Devices)
		s.mu.Unlock()
		var wg sync.WaitGroup
		for _, d := range devs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var ok bool
				var open []int
				a, err := s.lan(d)
				if a != nil {
					ok, open, err = a.probe(ctx, d.IP, probePorts, d.Ports)
				} else if err == nil {
					ok = alive(ctx, d.IP, probePorts, 1500*time.Millisecond)
					if ok && len(d.Ports) > 0 {
						open = openPorts(ctx, d.IP, d.Ports, 1500*time.Millisecond)
					}
				}
				now := time.Now()
				s.mu.Lock()
				defer s.mu.Unlock()
				st := s.status[d.ID]
				if err != nil { // the agent is offline: we can't tell, so say so instead of "down"
					st.Known, st.Up, st.Open, st.Misses = false, false, nil, 0
					s.status[d.ID] = st
					return
				}
				if ok {
					st.Up, st.Misses, st.Seen, st.Open = true, 0, now, open
				} else if st.Misses++; st.Misses >= 2 || !st.Known {
					st.Up, st.Open = false, nil
				}
				st.Known = true
				if !st.Up {
					st.WentDown = true
				}
				if st.Pending == "wake" && st.Up || st.Pending == "reboot" && st.WentDown && st.Up ||
					(st.Pending == "shutdown" || st.Pending == "sleep") && !st.Up || now.After(st.Until) {
					st.Pending = ""
				}
				s.status[d.ID] = st
			}()
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// runSchedules fires the devices' wake and shutdown schedules at the start of each minute.
func (s *store) runSchedules(ctx context.Context) {
	for {
		now := time.Now()
		minute := now.Truncate(time.Minute).Add(time.Minute)
		select {
		case <-ctx.Done():
			return
		case <-time.After(minute.Sub(now)):
		}
		s.mu.Lock()
		devs := slices.Clone(s.Devices)
		s.mu.Unlock()
		for _, d := range devs {
			if c, err := parseCron(d.WakeCron); err == nil && c.match(minute) {
				go s.doWake(d, "schedule")
			}
			if c, err := parseCron(d.ShutdownCron); err == nil && c.match(minute) && d.SSHUser != "" {
				go s.doPower(d, "schedule", "shutdown")
			}
		}
	}
}

// errBusy refuses an action while the device is still following the last one.
type errBusy string

func (e errBusy) Error() string {
	return map[string]string{"wake": "waking up", "shutdown": "shutting down", "reboot": "restarting", "sleep": "going to sleep"}[string(e)]
}

func (s *store) doWake(d Device, who string) error {
	if busy, ok := s.claim(d.ID, "wake"); !ok {
		return errBusy(busy)
	}
	a, err := s.lan(d)
	if a != nil {
		err = a.wake(d)
	} else if err == nil {
		err = wake(d)
	}
	if err != nil {
		s.setPending(d.ID, "", 0)
		s.logEvent(who, fmt.Sprintf("Couldn't wake %s: %v", d.Name, err), true)
		return err
	}
	s.setPending(d.ID, "wake", 3*time.Minute)
	s.logEvent(who, "Woke "+d.Name, false)
	return nil
}

// powerWords are each SSH action's past tense and its failure, for the log.
var powerWords = map[string][2]string{"shutdown": {"Shut down", "shut down"}, "reboot": {"Restarted", "restart"}, "sleep": {"Put to sleep", "put to sleep"}}

// doPower runs a shutdown, reboot or sleep over SSH; the caller has checked that powerCmd isn't empty.
func (s *store) doPower(d Device, who, verb string) error {
	if busy, ok := s.claim(d.ID, verb); !ok {
		return errBusy(busy)
	}
	dial := func(addr string) (net.Conn, error) { return net.DialTimeout("tcp", addr, 8*time.Second) }
	a, err := s.lan(d)
	if a != nil {
		dial = a.dial
	}
	if err == nil {
		err = runSSH(d, powerCmd(d, verb), s.signer, func(key string) {
			s.edit(func() error {
				for i := range s.Devices {
					if s.Devices[i].ID == d.ID && s.Devices[i].HostKey == "" {
						s.Devices[i].HostKey = key
					}
				}
				return nil
			})
		}, dial)
	}
	words := powerWords[verb]
	if err != nil {
		s.setPending(d.ID, "", 0)
		s.logEvent(who, fmt.Sprintf("Couldn't %s %s: %v", words[1], d.Name, err), true)
		return err
	}
	wait := 3 * time.Minute
	if verb == "reboot" {
		wait = 2 * time.Minute
	}
	s.setPending(d.ID, verb, wait)
	s.logEvent(who, words[0]+" "+d.Name, false)
	return nil
}

func cmp[T comparable](v, def T) T {
	var zero T
	if v == zero {
		return def
	}
	return v
}
