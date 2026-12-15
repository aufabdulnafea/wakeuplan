package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"

func main() {
	listen := flag.String("listen", ":8080", "address to serve on")
	data := flag.String("data", "data/wakeuplan.json", "data file (keep it private: it holds the SSH key)")
	trustProxy := flag.Bool("trust-proxy", false, "trust X-Forwarded-For/-Proto from a reverse proxy")
	passwd := flag.String("passwd", "", "set this user's password from stdin, turn off their 2FA and exit (creates an admin if missing)")
	health := flag.String("healthcheck", "", "GET this URL and exit 0 on HTTP 200 (container healthcheck)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println("wakeuplan", version)
		return
	case *health != "":
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(*health)
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}

	st, err := openStore(*data)
	if err != nil {
		log.Fatalf("data: %v", err)
	}
	if *passwd != "" {
		if err := resetPassword(st, *passwd); err != nil {
			log.Fatal(err)
		}
		fmt.Println("password set for", *passwd)
		return
	}

	setupCode := ""
	if len(st.Users) == 0 {
		setupCode = newToken()[:10]
		log.Printf("no users yet: open the site and create the admin account with setup code %s", setupCode)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go st.pollStatus(ctx)
	go st.runSchedules(ctx)

	srv := &http.Server{Addr: *listen, Handler: newServer(st, *trustProxy, setupCode),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 2 * time.Minute}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Printf("wakeuplan %s listening on %s", version, *listen)
	select {
	case err := <-errc:
		log.Fatal(err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
}

// resetPassword is the way back in from the command line: it sets a password and clears 2FA.
func resetPassword(st *store, name string) error {
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		return errors.New("give the new password on stdin")
	}
	pw := sc.Text()
	if err := checkPassword(pw, pw); err != nil {
		return err
	}
	if st.editUser(name, func(*User) error { return nil }) != nil {
		return st.addUser(name, "", pw, pw, true)
	}
	if err := st.setPassword(name, pw); err != nil {
		return err
	}
	return st.editUser(name, func(u *User) error { u.TOTP, u.TOTPStep, u.Recovery, u.Sessions = "", 0, nil, nil; u.Gen++; return nil })
}
