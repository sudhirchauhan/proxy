package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"homeshield/internal/registry"
)

const usage = `device [-dir PRIVATE_DIR] [-dry-run | -yes] COMMAND
  init | status | validate
  household add parent|child
  access HOME PATH.token | access-off HOME
  register HOME "Device alias" parent|child|inherit
  default HOME parent|child
  assign HOME DEVICE parent|child|inherit
  household-deny HOME [NAME.test ...]
  device-deny HOME DEVICE [NAME.test ...]
  issue|rotate HOME DEVICE dot|doh GUIDE.html
  verify HOME DEVICE dot|doh
  revoke HOME DEVICE
Legacy Bearer credential: device parent|child PATH.token`

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "parent" || os.Args[1] == "child") {
		legacy()
		return
	}
	dir := flag.String("dir", ".homeshield", "private directory")
	yes := flag.Bool("yes", false, "confirm reviewed change without prompting")
	dry := flag.Bool("dry-run", false, "validate and preview only")
	flag.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	flag.Parse()
	if e := run(*dir, *yes, *dry, flag.Args()); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

func report(s registry.State) {
	fmt.Println("Applied revision", s.Revision)
	for _, h := range slices.Sorted(maps.Keys(s.Homes)) {
		home := s.Homes[h]
		fmt.Printf("Household %s  default=%s  denies=%d\n", h, home.Profile, len(home.Deny))
		for _, id := range slices.Sorted(maps.Keys(s.Devices)) {
			d := s.Devices[id]
			if d.Home != h {
				continue
			}
			fmt.Printf("  %s  %q  %s (%s)  denies=%d  active=%v\n", id, d.Alias, d.Effective(home), d.Profile, len(d.Deny), slices.Sorted(maps.Keys(d.Keys)))
		}
	}
}

func run(dir string, yes, dry bool, a []string) error {
	n := len(a)
	if n == 0 || yes && dry {
		return errors.New(usage)
	}
	if a[0] == "init" && n == 1 {
		if dry {
			return errors.New("init requires a new directory")
		}
		if registry.Init(dir) != nil {
			return errors.New("cannot create new private directory")
		}
		fmt.Println("Created private registry. Start the private lab.")
		return nil
	}
	op := "read"
	if a[0] == "validate" {
		op = "validate"
	}
	current, e := registry.Call(dir, registry.Request{Op: op})
	if e != nil {
		return e
	}
	s := current.State
	c := registry.Change{Action: a[0], Revision: s.Revision}
	var selector, guide string
	switch {
	case (c.Action == "status" || c.Action == "validate") && n == 1:
		report(s)
		return nil
	case c.Action == "household" && n == 3 && a[1] == "add":
		c.Home = registry.ID()
		c.Profile = a[2]
	case c.Action == "access" && n == 3:
		c.Home = a[1]
		selector = registry.Selector()
		c.Hash = registry.Digest("manager:" + selector)
		if !registry.Private(filepath.Dir(a[2])) || filepath.Ext(a[2]) != ".token" {
			return errors.New("use a new .token file in a private directory")
		}
	case c.Action == "access-off" && n == 2:
		c.Home = a[1]
	case c.Action == "register" && n == 4:
		c.Home = a[1]
		c.ID = registry.ID()
		c.Alias = a[2]
		c.Profile = a[3]
	case c.Action == "default" && n == 3:
		c.Home = a[1]
		c.Profile = a[2]
	case c.Action == "household-deny" && n >= 2:
		c.Home = a[1]
		c.Deny = a[2:]
	case c.Action == "device-deny" && n >= 3:
		c.Home = a[1]
		c.ID = a[2]
		c.Deny = a[3:]
	case c.Action == "assign" && n == 4:
		c.Home = a[1]
		c.ID = a[2]
		c.Profile = a[3]
	case (c.Action == "issue" || c.Action == "rotate") && n == 5:
		c.Home = a[1]
		c.ID = a[2]
		c.Transport = a[3]
		guide = a[4]
		if !registry.Private(filepath.Dir(guide)) || filepath.Ext(guide) != ".html" {
			return errors.New("choose a new .html file inside a private directory (0700)")
		}
		selector = registry.Selector()
		c.Hash = registry.Digest(selector)
	case c.Action == "revoke" && n == 3:
		c.Home = a[1]
		c.ID = a[2]
	case c.Action == "verify" && n == 4 && !dry:
		c.Home = a[1]
		c.ID = a[2]
		c.Transport = a[3]
		return verify(dir, c)
	default:
		return errors.New(usage)
	}
	next, e := s.Apply(c)
	if e != nil {
		return e
	}
	d := next.Devices[c.ID]
	fmt.Printf("Review %s in household %s  default=%s\n", c.Action, c.Home, next.Homes[c.Home].Profile)
	if c.ID != "" {
		fmt.Printf("Device %s  %q  profile=%s  %s\n", c.ID, d.Alias, d.Effective(next.Homes[c.Home]), c.Transport)
		fmt.Println("Other devices keep their settings.")
	} else if c.Action != "household" {
		fmt.Println("This change applies within the selected household.")
	}
	if strings.HasSuffix(c.Action, "-deny") {
		fmt.Println("Replacement deny list:", c.Deny)
	}
	if c.Action == "revoke" || c.Action == "rotate" {
		fmt.Println("Old settings will stop working. Restore previous DNS first for voluntary removal.")
	}
	if c.Action == "access" || c.Action == "access-off" {
		fmt.Println("This replaces household web access and cancels pending invitations.")
	}
	if dry {
		fmt.Println("Preview only. No changes made.")
		return nil
	}
	if !yes {
		want := "yes"
		if c.Action == "revoke" || c.Action == "rotate" {
			want = d.Alias
		}
		fmt.Printf("Type %q to confirm: ", want)
		input := bufio.NewScanner(os.Stdin)
		if !input.Scan() || input.Text() != want {
			return errors.New("cancelled")
		}
	}
	if c.Action == "access" {
		f, err := os.OpenFile(a[2], os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("cannot create new access file")
		}
		_, err = f.WriteString(selector)
		if err == nil {
			err = f.Sync()
		}
		if ce := f.Close(); err != nil || ce != nil {
			return errors.New("could not save household access")
		}
		if err = commit(dir, c, "", ""); err != nil {
			return err
		}
		fmt.Println("Open https://dns.home.test:19443/household and use the private key file.")
		return nil
	}
	if guide != "" {
		staged, e := stageGuide(guide, selector, c.Transport, d.Alias, d.Effective(next.Homes[c.Home]))
		if e != nil {
			return e
		}
		defer os.Remove(staged)
		if _, e = os.Lstat(guide); !os.IsNotExist(e) {
			return errors.New("choose an unused destination")
		}
		// Release the private file only after the resolver has durably accepted this revision.
		return commit(dir, c, staged, guide)
	}
	return commit(dir, c, "", "")
}
func commit(dir string, c registry.Change, staged, guide string) error {
	out, e := registry.Call(dir, registry.Request{Op: "apply", Change: c})
	if e != nil {
		return e
	}
	fmt.Println("Applied revision", out.State.Revision)
	if staged != "" {
		if os.Link(staged, guide) != nil {
			return errors.New("settings active but guide unavailable, rotate before handing over")
		}
		fmt.Println("Private guide saved. Client verification pending.")
	}
	if c.Action == "revoke" || c.Action == "rotate" {
		fmt.Println("Old settings retired in the registry. Live denial checks require the old test client.")
	}
	return nil
}

func verify(dir string, c registry.Change) error {
	r, e := registry.Call(dir, registry.Request{Op: "begin", Change: c})
	if e != nil {
		return e
	}
	fmt.Printf("Within 60 seconds, use the intended client for these DNS lookups:\n%s.check.test.  →  192.0.2.99 or 2001:db8::99\n%s.probe.phishing.test.  →  NXDOMAIN\n", r.Nonce, r.Nonce)
	fmt.Print("Type matched only if both client results agree: ")
	input := bufio.NewScanner(os.Stdin)
	matched := input.Scan() && input.Text() == "matched"
	result, e := registry.Call(dir, registry.Request{Op: "result", Nonce: r.Nonce})
	if e != nil || !matched || !result.Passed {
		return errors.New("cannot verify DNS, restore previous settings or retry with a fresh check")
	}
	fmt.Println("DNS verified for this test via", c.Transport)
	return nil
}
