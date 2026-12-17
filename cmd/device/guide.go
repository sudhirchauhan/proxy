package main

import (
	_ "embed"
	"errors"
	"html/template"
	"os"
	"path/filepath"
)

//go:embed guide.html
var html string
var guideTemplate = template.Must(template.New("private").Parse(html))

func stageGuide(path, selector, transport, alias, profile string) (string, error) {
	endpoint := selector + ".home.test"
	if transport == "doh" {
		endpoint = "https://dns.home.test:19443/d/" + selector + "/dns-query"
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".guide-")
	if e != nil {
		return "", errors.New("cannot stage private guide")
	}
	data := struct {
		Endpoint, Alias, Profile string
		Android                  bool
	}{endpoint, alias, profile, transport == "dot"}
	e = guideTemplate.Execute(f, data)
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(f.Name())
		return "", errors.New("cannot save private guide")
	}
	return f.Name(), nil
}
