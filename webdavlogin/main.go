// webdavlogin measures whether macOS's `mount_webdav -i` takes a user name and a
// password from a pseudo-terminal, against a WebDAV server on 127.0.0.1 that
// asks for Basic. Usage: webdavlogin [basic|full]
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"
)

var failed []string

func check(what string, ok bool, detail any) {
	word := "PASS"
	if !ok {
		word = "FAIL"
		failed = append(failed, what)
	}
	fmt.Printf("%s %s: %v\n", word, what, detail)
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

type server struct {
	user, password string
	dav            http.Handler
	srv            *http.Server
	addr           string
	mu             sync.Mutex
	good, refused  int
}

func newServer() *server {
	return &server{user: "user-" + random(8), password: random(16), dav: &webdav.Handler{FileSystem: webdav.NewMemFS(), LockSystem: webdav.NewMemLS()}}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u, p, _ := r.BasicAuth()
	s.mu.Lock()
	ok := u == s.user && p == s.password
	if ok {
		s.good++
	} else {
		s.refused++
	}
	s.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="files", charset="UTF-8"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.dav.ServeHTTP(w, r)
}

func (s *server) counts() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := fmt.Sprintf("%d requests with the login, %d answered 401", s.good, s.refused)
	s.good, s.refused = 0, 0
	return out
}

func (s *server) start() {
	addr := s.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	s.addr = ln.Addr().String()
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 30 * time.Second}
	go s.srv.Serve(ln)
}

func (s *server) hide(t string) string {
	return strings.NewReplacer(s.password, "<PASSWORD>", s.user, "<USER>").Replace(t)
}

func (s *server) mount(dir, password string, limit time.Duration) (answered, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	t := time.Now()
	a, err := onTerminal(exec.CommandContext(ctx, "/sbin/mount_webdav", "-i", "-S", "-v", "Files", "http://"+s.addr+"/", dir), s.user, password)
	if ctx.Err() != nil {
		err = fmt.Errorf("no end in %v: %w", limit, err)
	}
	return a, time.Since(t).Round(time.Millisecond), err
}

func run(limit time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(b), err
}

func mounted(dir string) bool {
	out, _ := run(20*time.Second, "/sbin/mount")
	return strings.Contains(out, " on "+dir+" ") || strings.Contains(out, " on /private"+dir+" ")
}

func files(dir string) error {
	a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
	if err := os.WriteFile(a, []byte("hello"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(a, b); err != nil {
		return err
	}
	got, err := os.ReadFile(b)
	if err != nil {
		return err
	}
	if string(got) != "hello" {
		return fmt.Errorf("read %q", got)
	}
	if _, err := os.Stat(a); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the old name is still there: %v", err)
	}
	return os.Remove(b)
}

// watcher lists every process with its arguments (and, for this account's own,
// the environment) as fast as it can.
type watcher struct {
	stop, done chan struct{}
	seen       map[string]bool
	rounds     int
}

func watch() *watcher {
	w := &watcher{stop: make(chan struct{}), done: make(chan struct{}), seen: map[string]bool{}}
	go func() {
		defer close(w.done)
		for {
			for _, flags := range []string{"-axww", "-axwwE"} {
				out, _ := run(20*time.Second, "/bin/ps", flags, "-o", "command=")
				for _, l := range strings.Split(out, "\n") {
					if strings.Contains(l, "webdav") && !strings.Contains(l, "webdavlogin") {
						w.seen[l] = true
					}
				}
			}
			w.rounds++
			select {
			case <-w.stop:
				return
			default:
			}
		}
	}()
	return w
}

func (w *watcher) end() string {
	close(w.stop)
	<-w.done
	var b strings.Builder
	for l := range w.seen {
		b.WriteString(l + "\n")
	}
	return b.String()
}

func main() {
	full := len(os.Args) > 1 && os.Args[1] == "full"
	home, _ := os.UserHomeDir()
	who, _ := run(9*time.Second, "/usr/bin/id")
	ver, _ := run(9*time.Second, "/usr/bin/sw_vers", "-productVersion")
	lang, _ := run(9*time.Second, "/usr/bin/defaults", "read", "-g", "AppleLanguages")
	fmt.Printf("macOS %s%slanguages %s LANG=%q\n", ver, who, strings.Join(strings.Fields(lang), ""), os.Getenv("LANG"))

	s := newServer()
	s.start()
	dir := filepath.Join(home, "webdav-login-test")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		panic(err)
	}
	before, _ := run(60*time.Second, "/usr/bin/security", "dump-keychain")

	w := watch()
	time.Sleep(time.Second)
	a, took, err := s.mount(dir, s.password, 60*time.Second)
	check("mounts with the login typed on a terminal", err == nil && mounted(dir), fmt.Sprintf("%v, error %v, %s", took, err, s.counts()))
	check("two questions, both recognised", a.typed == 2 && !a.stuck, fmt.Sprintf("answered %d, stuck %v", a.typed, a.stuck))
	fmt.Printf("the terminal: %q\n", s.hide(a.screen))
	check("the password is not echoed", !strings.Contains(a.screen, s.password), "")
	if !mounted(dir) {
		fmt.Println("not mounted, the rest is skipped")
		w.end()
		os.Exit(1)
	}
	err = files(dir)
	check("write, rename, read, remove", err == nil, err)
	time.Sleep(time.Second)
	seen := w.end()
	check("ps saw the programs", strings.Contains(seen, "mount_webdav") || strings.Contains(seen, "webdavfs_agent"), fmt.Sprintf("%d rounds", w.rounds))
	check("no password in ps (arguments, environment)", !strings.Contains(seen, s.password), "")
	check("no user name in ps", !strings.Contains(seen, s.user), "")
	for _, l := range strings.Split(strings.TrimSpace(seen), "\n") {
		if i := strings.Index(l, " PATH="); i > 0 {
			l = l[:i] + " ..."
		}
		if len(l) > 220 {
			l = l[:220] + " ..."
		}
		fmt.Println("  ", s.hide(l))
	}

	if full {
		out, err := run(30*time.Second, "/bin/sh", "-c", "/usr/bin/stat -f '%Sp %Su' \"$1\"; pgrep -lf webdavfs_agent", "sh", dir)
		fmt.Printf("the folder and the agent: %s %v\n", strings.TrimSpace(out), err)
		s.counts()
		fmt.Println("nothing done for 10 minutes", time.Now().Format(time.TimeOnly))
		time.Sleep(10*time.Minute + 5*time.Second)
		idle := s.counts()
		err = files(dir)
		check("after 10 idle minutes the drive works, no question", err == nil && mounted(dir), fmt.Sprintf("%v; meanwhile %s; then %s", err, idle, s.counts()))

		s.srv.Close()
		time.Sleep(3 * time.Second)
		s.start()
		err = files(dir)
		for t := time.Now(); err != nil && time.Since(t) < 60*time.Second; err = files(dir) {
			time.Sleep(time.Second)
		}
		check("the server went away and came back: works, no question", err == nil, fmt.Sprintf("%v; %s", err, s.counts()))
	}

	unmount := func() error {
		out, err := run(60*time.Second, "/sbin/umount", dir)
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	}
	err = unmount()
	check("unmounts", err == nil && !mounted(dir), err)

	if full {
		var slowest time.Duration
		good := 0
		for i := 1; i <= 20; i++ {
			a, took, err := s.mount(dir, s.password, 60*time.Second)
			if err == nil && a.typed == 2 {
				err = files(dir)
			}
			if uerr := unmount(); err == nil {
				err = uerr
			}
			if err != nil || a.typed != 2 {
				fmt.Printf("round %d: answered %d, %v, %q\n", i, a.typed, err, s.hide(a.screen))
			} else {
				good++
			}
			slowest = max(slowest, took)
		}
		check("20 times one after another", good == 20, fmt.Sprintf("%d right, slowest mount %v", good, slowest))

		a, took, err := s.mount(dir, "wrong", 60*time.Second)
		check("a wrong password ends with an error and does not wait", err != nil && took < 50*time.Second && !mounted(dir), fmt.Sprintf("%v, %v, answered %d, %q", took, err, a.typed, s.hide(a.screen)))
	}

	// Traces.
	after, _ := run(60*time.Second, "/usr/bin/security", "dump-keychain")
	check("nothing in the keychain", !strings.Contains(after, s.user) && !strings.Contains(after, s.addr), fmt.Sprintf("%d entries before, %d after", strings.Count(before, "keychain:"), strings.Count(after, "keychain:")))
	found := 0
	for _, v := range []string{s.password, s.user} {
		out, _ := run(3*time.Minute, "/usr/bin/grep", "-rlaF", "--", v, filepath.Join(home, "Library"))
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, home) {
				found++
				fmt.Println("   trace:", s.hide(l))
			}
		}
	}
	check("nothing in ~/Library", found == 0, found)
	left, _ := run(20*time.Second, "/usr/bin/pgrep", "-U", fmt.Sprint(os.Getuid()), "-lf", "webdavfs_agent")
	check("no agent left", strings.TrimSpace(left) == "", s.hide(left))
	// For the log search, which needs an administrator.
	if p := os.Getenv("LOGIN_OUT"); p != "" {
		if err := os.WriteFile(p, []byte(s.password+"\n"+s.user+"\n"), 0o644); err != nil {
			fmt.Println(err)
		}
	}
	if len(failed) > 0 {
		fmt.Println("FAILED:", strings.Join(failed, "; "))
		os.Exit(1)
	}
	fmt.Println("ALL PASSED")
}
