package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html/template"
	"image/png"
	"net/url"
	"strings"
	"time"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// totpCode is RFC 6238 as every authenticator app does it: SHA-1, 30 s steps, 6 digits.
func totpCode(secret string, step int64) string {
	key, err := b32.DecodeString(secret)
	if err != nil || len(key) == 0 {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	h := mac.Sum(nil)
	o := h[len(h)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1000000)
}

// totpMatch returns the time step code belongs to (one step of clock drift either way), or 0.
func totpMatch(secret, code string) int64 {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0
	}
	now := time.Now().Unix() / 30
	for _, s := range []int64{now, now - 1, now + 1} {
		if hmac.Equal([]byte(totpCode(secret, s)), []byte(code)) {
			return s
		}
	}
	return 0
}

// totpQR is the otpauth:// link as a PNG data URL, for the authenticator app to scan.
func totpQR(site, user, secret string) template.URL {
	label := url.PathEscape(site + ":" + user)
	link := "otpauth://totp/" + label + "?" + url.Values{"secret": {secret}, "issuer": {site}}.Encode()
	code, err := qr.Encode(link, qr.M, qr.Auto)
	if err != nil {
		return ""
	}
	if code, err = barcode.Scale(code, 220, 220); err != nil {
		return ""
	}
	var buf bytes.Buffer
	png.Encode(&buf, code)
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()))
}

// recoveryCodes makes 8 one-time codes like "k3f9-2mxa" for signing in without the phone.
func recoveryCodes() []string {
	const abc = "abcdefghjkmnpqrstuvwxyz23456789"
	out := make([]string, 8)
	for i := range out {
		b := make([]byte, 8)
		rand.Read(b)
		for j := range b {
			b[j] = abc[int(b[j])%len(abc)] // shortcut: slight modulo bias over 31 symbols; 8 symbols (~39 bits) is plenty under the rate limit
		}
		out[i] = string(b[:4]) + "-" + string(b[4:])
	}
	return out
}
