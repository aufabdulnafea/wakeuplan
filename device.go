package main

import (
	"bufio"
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

// shutdown runs the device's shutdown command over SSH with this app's key. The host key is
// pinned on first use; a changed key is refused until an admin clears it.
func shutdown(d Device, signer ssh.Signer, pin func(key string)) error {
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
	c, err := ssh.Dial("tcp", net.JoinHostPort(d.IP, strconv.Itoa(cmp(d.SSHPort, 22))), cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmp(d.ShutdownCmd, defaultShutdown)) }()
	select {
	case err = <-done:
	case <-time.After(15 * time.Second):
		return nil // still running: shutdowns often never return
	}
	var missing *ssh.ExitMissingError
	if err == nil || errors.As(err, &missing) || errors.Is(err, io.EOF) {
		return nil // the machine went down before answering
	}
	return err
}

const defaultShutdown = "sudo shutdown -h now"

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

// pollStatus probes every device every 10 seconds until ctx ends.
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
				up := alive(ctx, d.IP, probePorts, 1500*time.Millisecond)
				now := time.Now()
				s.mu.Lock()
				st := s.status[d.ID]
				st.Known, st.Up = true, up
				if up {
					st.Seen = now
				}
				if st.Pending == "wake" && up || st.Pending == "shutdown" && !up || now.After(st.Until) {
					st.Pending = ""
				}
				s.status[d.ID] = st
				s.mu.Unlock()
			}()
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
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
				go s.doShutdown(d, "schedule")
			}
		}
	}
}

func (s *store) doWake(d Device, who string) error {
	err := wake(d)
	if err != nil {
		s.logEvent(who, fmt.Sprintf("Couldn't wake %s: %v", d.Name, err), true)
		return err
	}
	s.setPending(d.ID, "wake", 3*time.Minute)
	s.logEvent(who, "Woke "+d.Name, false)
	return nil
}

func (s *store) doShutdown(d Device, who string) error {
	err := shutdown(d, s.signer, func(key string) {
		s.edit(func() error {
			for i := range s.Devices {
				if s.Devices[i].ID == d.ID && s.Devices[i].HostKey == "" {
					s.Devices[i].HostKey = key
				}
			}
			return nil
		})
	})
	if err != nil {
		s.logEvent(who, fmt.Sprintf("Couldn't shut down %s: %v", d.Name, err), true)
		return err
	}
	s.setPending(d.ID, "shutdown", 3*time.Minute)
	s.logEvent(who, "Shut down "+d.Name, false)
	return nil
}

func cmp[T comparable](v, def T) T {
	var zero T
	if v == zero {
		return def
	}
	return v
}
