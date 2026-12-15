package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cron is a standard 5-field schedule: minute hour day-of-month month day-of-week, in the server's time zone.
type cron struct {
	min, hour, dom, mon, dow uint64 // bit n set = value n matches
	domAny, dowAny           bool
}

var cronMacros = map[string]string{"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
	"@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}

func parseCron(s string) (*cron, error) {
	s = strings.TrimSpace(s)
	if m, ok := cronMacros[s]; ok {
		s = m
	}
	f := strings.Fields(s)
	if len(f) != 5 {
		return nil, errors.New("a schedule has 5 fields: minute hour day month weekday, like 30 7 * * 1-5")
	}
	c := &cron{domAny: f[2] == "*", dowAny: f[4] == "*"}
	var err error
	for i, p := range []struct {
		dst    *uint64
		lo, hi int
		name   string
	}{{&c.min, 0, 59, "minute"}, {&c.hour, 0, 23, "hour"}, {&c.dom, 1, 31, "day"}, {&c.mon, 1, 12, "month"}, {&c.dow, 0, 7, "weekday"}} {
		if *p.dst, err = cronField(f[i], p.lo, p.hi); err != nil {
			return nil, fmt.Errorf("%s %q: %v", p.name, f[i], err)
		}
	}
	if c.dow&(1<<7) != 0 { // 7 is Sunday too
		c.dow |= 1
	}
	return c, nil
}

// cronField parses lists of *, n, a-b, each with an optional /step.
func cronField(s string, lo, hi int) (uint64, error) {
	var bits uint64
	for _, part := range strings.Split(s, ",") {
		rng, stepS, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			n, err := strconv.Atoi(stepS)
			if err != nil || n < 1 {
				return 0, errors.New("bad step")
			}
			step = n
		}
		a, b := lo, hi
		if rng != "*" {
			as, bs, isRange := strings.Cut(rng, "-")
			var err1, err2 error
			a, err1 = strconv.Atoi(as)
			b = a
			if isRange {
				b, err2 = strconv.Atoi(bs)
			} else if hasStep {
				b = hi // "5/15" means from 5 on
			}
			if err1 != nil || err2 != nil || a < lo || b > hi || a > b {
				return 0, fmt.Errorf("use numbers from %d to %d", lo, hi)
			}
		}
		for v := a; v <= b; v += step {
			bits |= 1 << v
		}
	}
	return bits, nil
}

func has(bits uint64, v int) bool { return bits&(1<<v) != 0 }

// dayOK follows cron: if both day fields are restricted, either may match.
func (c *cron) dayOK(t time.Time) bool {
	d, w := has(c.dom, t.Day()), has(c.dow, int(t.Weekday()))
	if c.domAny || c.dowAny {
		return d && w
	}
	return d || w
}

func (c *cron) match(t time.Time) bool {
	return has(c.min, t.Minute()) && has(c.hour, t.Hour()) && has(c.mon, int(t.Month())) && c.dayOK(t)
}

// next is the first matching minute after t, or zero if none in the next 5 years (like 30 2 31 2 *).
func (c *cron) next(t time.Time) time.Time {
	t = t.Truncate(time.Minute).Add(time.Minute)
	end := t.AddDate(5, 0, 0)
	for t.Before(end) {
		switch {
		case !has(c.mon, int(t.Month())):
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
		case !c.dayOK(t):
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
		case !has(c.hour, t.Hour()):
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location()) // not Truncate: zones like +05:30
		case !has(c.min, t.Minute()):
			t = t.Add(time.Minute)
		default:
			return t
		}
	}
	return time.Time{}
}
