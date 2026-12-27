// labtool holds what the vault WebDAV measurement needs beside PowerShell:
//
//	labtool proxy  a logging proxy in front of `filex vault mount`
//	labtool run    starts a program, stamps its log lines, ends it with Ctrl-Break
//	labtool scan   looks for known plaintext in the directories it is given
//	labtool gen    writes a file of -mb megabytes and prints its SHA-256
//	labtool sum    prints a file's SHA-256
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("labtool proxy|run|scan|gen|sum")
	}
	switch os.Args[1] {
	case "proxy":
		proxy(os.Args[2:])
	case "run":
		run(os.Args[2:])
	case "scan":
		scan(os.Args[2:])
	case "gen":
		gen(os.Args[2:])
	case "sum":
		fmt.Println(sum(os.Args[2]))
	default:
		log.Fatal("labtool proxy|run|scan|gen|sum")
	}
}

// ---- proxy ----

type line struct {
	At          string `json:"at"`
	Ms          int64  `json:"ms"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	Length      int64  `json:"length"`
	Answered    int64  `json:"answered"`
	If          string `json:"if,omitempty"`
	LockToken   string `json:"lock_token,omitempty"`
	Granted     string `json:"granted,omitempty"`
	Timeout     string `json:"timeout,omitempty"`
	Depth       string `json:"depth,omitempty"`
	Overwrite   string `json:"overwrite,omitempty"`
	Destination string `json:"destination,omitempty"`
	Agent       string `json:"agent,omitempty"`
	NoneMatch   string `json:"none_match,omitempty"`
	Since       string `json:"since,omitempty"`
	ETag        string `json:"etag,omitempty"`
	Modified    string `json:"modified,omitempty"`
}

type recorder struct {
	http.ResponseWriter
	status int
	n      int64
}

func (r *recorder) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
	r.ResponseWriter.WriteHeader(s)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.n += int64(n)
	return n, err
}

// The mount refuses a request whose Host is not its own address, so the proxy
// writes the mount's address into Host, Destination and If. The secret first
// segment of each path is left out of the log.
func proxy(args []string) {
	f := flag.NewFlagSet("proxy", flag.ExitOnError)
	listen := f.String("listen", "127.0.0.1:18091", "")
	target := f.String("target", "", "http://127.0.0.1:<port>")
	out := f.String("out", "requests.jsonl", "")
	_ = f.Parse(args)
	u, err := url.Parse(*target)
	if err != nil || u.Host == "" {
		log.Fatal("a -target is needed")
	}
	w, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	put := func(l line) {
		mu.Lock()
		defer mu.Unlock()
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(l)
	}
	short := func(p string) string {
		parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
		if len(parts) == 2 {
			return "/" + parts[1]
		}
		return "(root)"
	}
	p := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme, r.Out.URL.Host = u.Scheme, u.Host
		r.Out.Host = u.Host
		for _, h := range []string{"Destination", "If"} {
			if v := r.In.Header.Get(h); v != "" {
				r.Out.Header.Set(h, strings.ReplaceAll(v, "http://"+r.In.Host, "http://"+u.Host))
			}
		}
	}}
	log.Fatal(http.ListenAndServe(*listen, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if r.URL.Path == "/__mark" {
			put(line{At: start.Format("15:04:05.000"), Method: "MARK", Path: r.URL.Query().Get("name")})
			return
		}
		l := line{
			At: start.Format("15:04:05.000"), Method: r.Method, Path: short(r.URL.Path), Length: r.ContentLength,
			If: r.Header.Get("If"), LockToken: r.Header.Get("Lock-Token"), Timeout: r.Header.Get("Timeout"),
			Depth: r.Header.Get("Depth"), Overwrite: r.Header.Get("Overwrite"), Agent: r.UserAgent(),
			NoneMatch: r.Header.Get("If-None-Match"), Since: r.Header.Get("If-Modified-Since"),
		}
		if d, err := url.Parse(r.Header.Get("Destination")); err == nil && d.Path != "" {
			l.Destination = short(d.Path)
		}
		rec := &recorder{ResponseWriter: rw}
		// A save the server refuses after the lock and the empty first PUT.
		code := 0
		if r.Method == http.MethodPut && r.ContentLength != 0 {
			for name, c := range map[string]int{"refuse403": 403, "refuse409": 409, "refuse423": 423, "refuse507": 507} {
				if strings.Contains(r.URL.Path, name) {
					code = c
				}
			}
		}
		if code != 0 {
			_, _ = io.Copy(io.Discard, r.Body)
			http.Error(rec, "refused by the bench", code)
		} else {
			p.ServeHTTP(rec, r)
		}
		l.Status, l.Answered, l.Granted, l.Ms = rec.status, rec.n, rw.Header().Get("Lock-Token"), time.Since(start).Milliseconds()
		l.ETag, l.Modified = rw.Header().Get("ETag"), rw.Header().Get("Last-Modified")
		put(l)
	})))
}

// ---- run ----

func run(args []string) {
	f := flag.NewFlagSet("run", flag.ExitOnError)
	out := f.String("log", "", "where the program's lines go, each with its time")
	stop := f.String("stop", "", "the program is ended (Ctrl-Break) once this file exists")
	_ = f.Parse(args)
	secret := os.Getenv("LAB_SECRET")
	os.Unsetenv("LAB_SECRET")
	w, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	c := exec.Command(f.Arg(0), f.Args()[1:]...)
	c.Stdin = strings.NewReader(secret + "\n")
	c.SysProcAttr = ownGroup()
	pr, pw := io.Pipe()
	c.Stdout, c.Stderr = pw, pw
	if err := c.Start(); err != nil {
		log.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		s := bufio.NewScanner(pr)
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			fmt.Fprintf(w, "%s %s\n", time.Now().Format("15:04:05.000"), s.Text())
		}
		close(done)
	}()
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	asked := time.Time{}
	for {
		select {
		case err := <-ended:
			pw.Close()
			<-done
			fmt.Fprintf(w, "%s [ended: %v]\n", time.Now().Format("15:04:05.000"), err)
			return
		case <-time.After(300 * time.Millisecond):
		}
		if asked.IsZero() {
			if _, err := os.Stat(*stop); err == nil {
				asked = time.Now()
				fmt.Fprintf(w, "%s [Ctrl-Break: %v]\n", asked.Format("15:04:05.000"), ctrlBreak(c.Process.Pid))
			}
		} else if time.Since(asked) > 90*time.Second {
			fmt.Fprintln(w, "[did not end within 90 s: killed]")
			_ = c.Process.Kill()
			asked = time.Now()
		}
	}
}

// ---- scan ----

type hit struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  string `json:"mtime"`
	Needle string `json:"needle"`
	How    string `json:"how"`
}

type scanned struct {
	Label      string         `json:"label"`
	At         string         `json:"at"`
	Files      map[string]int `json:"files"`
	Hits       []hit          `json:"hits"`
	Unreadable []string       `json:"unreadable"`
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func scan(args []string) {
	f := flag.NewFlagSet("scan", flag.ExitOnError)
	label := f.String("label", "", "")
	needles := f.String("needles", "", "one sentence a line; `sha256:<hex> <name>` is a whole file")
	_ = f.Parse(args)
	raw, err := os.ReadFile(*needles)
	if err != nil {
		log.Fatal(err)
	}
	var words []string
	sums := map[string]string{}
	for _, l := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n") {
		if s, ok := strings.CutPrefix(l, "sha256:"); ok {
			sum, name, _ := strings.Cut(s, " ")
			sums[strings.ToLower(sum)] = name
		} else if l != "" {
			words = append(words, l)
		}
	}
	res := scanned{Label: *label, At: time.Now().Format("15:04:05"), Files: map[string]int{}, Hits: []hit{}, Unreadable: []string{}}
	for _, dir := range f.Args() {
		if _, err := os.Stat(dir); err != nil {
			res.Files[dir] = -1
			continue
		}
		res.Files[dir] = 0
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				res.Unreadable = append(res.Unreadable, p+": "+err.Error())
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			res.Files[dir]++
			info, err := d.Info()
			if err != nil {
				return nil
			}
			at := func(needle, how string) {
				res.Hits = append(res.Hits, hit{p, info.Size(), info.ModTime().Format("15:04:05"), needle, how})
			}
			if info.Size() > 300<<20 {
				res.Unreadable = append(res.Unreadable, p+": too large")
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				res.Unreadable = append(res.Unreadable, fmt.Sprintf("%s (%d bytes): %v", p, info.Size(), err))
				return nil
			}
			sum := sha256.Sum256(b)
			if n, ok := sums[hex.EncodeToString(sum[:])]; ok {
				at(n, "the whole file")
			}
			for _, n := range words {
				if bytes.Contains(b, []byte(n)) {
					at(n, "plain")
				}
				if bytes.Contains(b, utf16le(n)) {
					at(n, "utf-16")
				}
			}
			if bytes.HasPrefix(b, []byte("PK")) {
				if z, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
					for _, e := range z.File {
						r, err := e.Open()
						if err != nil {
							continue
						}
						c, _ := io.ReadAll(io.LimitReader(r, 64<<20))
						r.Close()
						for _, n := range words {
							if bytes.Contains(c, []byte(n)) {
								at(n, "inside the zip package")
							}
						}
					}
				}
			}
			return nil
		})
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
}

// ---- gen, sum ----

func gen(args []string) {
	f := flag.NewFlagSet("gen", flag.ExitOnError)
	mb := f.Int64("mb", 1, "millions of bytes")
	seed := f.String("seed", "", "")
	_ = f.Parse(args)
	key := sha256.Sum256([]byte(*seed))
	b, err := aes.NewCipher(key[:])
	if err != nil {
		log.Fatal(err)
	}
	w, err := os.Create(f.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	h := sha256.New()
	stream := cipher.NewCTR(b, make([]byte, aes.BlockSize))
	buf := make([]byte, 1000000)
	for range *mb {
		clear(buf)
		stream.XORKeyStream(buf, buf)
		h.Write(buf)
		if _, err := w.Write(buf); err != nil {
			log.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Println(hex.EncodeToString(h.Sum(nil)))
}

func sum(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return err.Error()
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyBuffer(struct{ io.Writer }{h}, struct{ io.Reader }{f}, make([]byte, 1<<20)); err != nil {
		return err.Error()
	}
	return hex.EncodeToString(h.Sum(nil))
}
