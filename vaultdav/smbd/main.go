// smbd serves one folder with github.com/tobychui/smbsrv (MIT) on 127.0.0.1,
// for the measurement of Windows' SMB client on another port than 445. It runs
// on the bench only. The workflow makes its go.mod, at a fixed commit.
//
//	LAB_SMB_PW=... smbd -listen 127.0.0.1:4455 -dir C:\lab\share [-capture dir] [-slow 180s]
//
// With -slow, closing a file whose name contains "slowclose" takes that long:
// the upload of a large file, which a program waits for in CloseHandle.
package main

import (
	"flag"
	"log"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/tobychui/smbsrv"
	"github.com/tobychui/smbsrv/localfs"
)

type slowShare struct {
	smbsrv.Share
	wait time.Duration
}

type slowFile struct {
	smbsrv.File
	name    string
	wait    time.Duration
	written bool
}

func (s *slowShare) Open(p string, flag int) (smbsrv.File, error) {
	f, err := s.Share.Open(p, flag)
	if err != nil || !strings.Contains(p, "slowclose") {
		return f, err
	}
	return &slowFile{File: f, name: p, wait: s.wait}, nil
}

func (f *slowFile) WriteAt(b []byte, off int64) (int, error) {
	f.written = true
	return f.File.WriteAt(b, off)
}

func (f *slowFile) Close() error {
	if f.written {
		log.Printf("close of %s waits %s", f.name, f.wait)
		time.Sleep(f.wait)
		log.Printf("close of %s answered", f.name)
	}
	return f.File.Close()
}

func main() {
	listen := flag.String("listen", "127.0.0.1:4455", "")
	dir := flag.String("dir", "", "")
	capture := flag.String("capture", "", "")
	slow := flag.Duration("slow", 0, "")
	flag.Parse()
	pw := os.Getenv("LAB_SMB_PW")
	if pw == "" || *dir == "" {
		log.Fatal("LAB_SMB_PW and -dir are needed")
	}
	folder, err := localfs.New(localfs.Config{Name: "SHARE", Path: *dir})
	if err != nil {
		log.Fatal(err)
	}
	var share smbsrv.Share = folder
	if *slow > 0 {
		share = &slowShare{Share: folder, wait: *slow}
	}
	hash := smbsrv.NTHash(pw)
	b, err := localfs.NewBackend(localfs.Options{
		Lookup: func(name string) (string, []byte, bool) { return "lab", hash, strings.EqualFold(name, "lab") },
		Shares: func(string) []smbsrv.Share { return []smbsrv.Share{share} },
		OnAuth: func(user, remote string, ok bool) { log.Printf("login %q ok=%v", user, ok) },
	})
	if err != nil {
		log.Fatal(err)
	}
	s, err := smbsrv.New(smbsrv.Config{
		Address: *listen, ServerName: "LAB", Backend: b, CaptureDir: *capture,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, nil)),
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := s.Start(); err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", s.Addr())
	select {}
}
