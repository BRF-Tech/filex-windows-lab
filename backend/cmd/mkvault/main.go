// mkvault prints the body of POST /api/files/e2e/vault/create for a new, empty
// vault: its key file and the index of generation 1. The web app makes vaults;
// a test bench has no browser. The password is read from LAB_SECRET.
//
//	LAB_SECRET=... mkvault docs://Vault
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log"
	"os"

	"github.com/brf-tech/filex/backend/internal/e2e"
	"github.com/brf-tech/filex/backend/internal/e2edecrypt"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	if len(os.Args) != 2 || os.Getenv("LAB_SECRET") == "" {
		log.Fatal("usage: LAB_SECRET=<password> mkvault <adapter://folder>")
	}
	pw := os.Getenv("LAB_SECRET")
	made := must(e2edecrypt.CreateFolder(pw, e2edecrypt.CreateOptions{}))
	if os.Getenv("LAB_FOLDER") != "" { // only an ordinary encrypted folder's key file
		must(os.Stdout.Write(made.Marker))
		return
	}
	var kf map[string]any
	if err := json.Unmarshal(made.Marker, &kf); err != nil {
		log.Fatal(err)
	}
	var id [16]byte
	must(rand.Read(id[:]))
	kf["v"] = 3
	kf["req"] = []string{e2e.VaultFeature}
	kf["vault"] = map[string]any{"v": e2e.VaultFormat, "id": base64.RawURLEncoding.EncodeToString(id[:]), "pack": e2e.VaultDefaultPackLog2}
	marker := must(json.Marshal(kf))
	m := must(e2edecrypt.ParseMarker(marker))
	keys := must(m.UnlockPassword(pw))
	vk := must(e2edecrypt.NewVaultKeys(keys.FMK, m.Vault.ID))
	w := must(e2edecrypt.NewVaultWriter(e2edecrypt.VaultWriterConfig{
		Keys: vk, PackLog2: e2e.VaultDefaultPackLog2,
		Sink: func(context.Context, [16]byte, []byte) error { return nil },
	}))
	c := must(w.Commit(context.Background()))
	out := map[string]any{"path": os.Args[1], "marker": json.RawMessage(marker), "index": base64.StdEncoding.EncodeToString(c.File)}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		log.Fatal(err)
	}
}
