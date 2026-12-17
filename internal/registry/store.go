package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The registry and independent revision seal must agree on startup. A torn
// publish is an operator recovery event, never an excuse to use old keys.
func write(dir, name string, b []byte) error {
	f, e := os.CreateTemp(dir, ".stage-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
func Save(dir string, s State) error {
	if _, e := s.Compile(); e != nil {
		return e
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = write(dir, "registry.json", b); e != nil {
		return e
	}
	if e = write(dir, "seal", []byte(Digest(string(b)))); e != nil {
		return e
	}
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func Init(dir string) error {
	if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	return Save(dir, Empty())
}
func Private(dir string) bool {
	fi, e := os.Lstat(dir)
	return e == nil && fi.IsDir() && fi.Mode().Perm() == 0700 && fi.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}
func Load(dir string) (State, error) {
	var s State
	bad := errors.New("registry missing, insecure or inconsistent")
	if !Private(dir) {
		return s, bad
	}
	for _, name := range []string{"registry.json", "seal"} {
		fi, e := os.Lstat(filepath.Join(dir, name))
		if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
			return s, bad
		}
	}
	b, e := os.ReadFile(filepath.Join(dir, "registry.json"))
	if e != nil {
		return s, bad
	}
	seal, e := os.ReadFile(filepath.Join(dir, "seal"))
	if e != nil || string(seal) != Digest(string(b)) {
		return s, bad
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF {
		return s, bad
	}
	_, e = s.Compile()
	return s, e
}

type Request struct {
	Op     string
	Change Change
	Nonce  string
}
type Reply struct {
	State  State
	Nonce  string
	Passed bool
	Error  string
}

func Call(dir string, r Request) (Reply, error) {
	var reply Reply
	if !Private(dir) {
		return reply, errors.New("expected a private state directory (0700)")
	}
	conn, e := net.DialTimeout("unix", filepath.Join(dir, "operator.sock"), time.Second)
	if e != nil {
		return reply, errors.New("private resolver unavailable")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if json.NewEncoder(conn).Encode(r) != nil || json.NewDecoder(conn).Decode(&reply) != nil {
		return reply, errors.New("unconfirmed operation, check status before retrying")
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}
