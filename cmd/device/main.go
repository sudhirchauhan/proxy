// Command device prints the public registry entry and writes the secret once.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
)

func legacy() {
	if len(os.Args) != 3 || (os.Args[1] != "parent" && os.Args[1] != "child") {
		log.Fatal("usage: device parent|child PATH.token")
	}
	var buf [32]byte
	if _, e := rand.Read(buf[:]); e != nil {
		log.Fatal(e)
	}
	token := hex.EncodeToString(buf[:])
	f, e := os.OpenFile(os.Args[2], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		log.Fatal(e)
	}
	if _, e = f.WriteString(token); e != nil {
		log.Fatal(e)
	}
	if e = f.Close(); e != nil {
		log.Fatal(e)
	}
	fmt.Printf("{\"%x\":%q}\n", sha256.Sum256([]byte(token)), os.Args[1])
}
