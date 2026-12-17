package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	reg "homeshield/internal/registry"
)

// Only test domains use the private resolver. Never sign user-supplied XML.
func appleProfile(id, token string) (any, int) {
	uuid := func() string {
		s := reg.ID()
		return fmt.Sprintf("%s-%s-4%s-8%s-%s", s[:8], s[8:12], s[13:16], s[17:20], s[20:])
	}
	profile := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadDisplayName</key><string>HomeShield DNS lab</string>
<key>PayloadDescription</key><string>Routes test and fixture names through the private lab.</string>
<key>PayloadIdentifier</key><string>test.home.dns.%s</string>
<key>PayloadUUID</key><string>%s</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
<key>PayloadDisplayName</key><string>HomeShield encrypted DNS</string>
<key>PayloadIdentifier</key><string>test.home.dns.%s.settings</string>
<key>PayloadUUID</key><string>%s</string>
<key>PayloadVersion</key><integer>1</integer>
<key>DNSSettings</key><dict>
<key>DNSProtocol</key><string>HTTPS</string>
<key>ServerURL</key><string>%s/d/%s/dns-query</string>
<key>SupplementalMatchDomains</key><array><string>test</string><string>fixture</string></array>
</dict></dict></array></dict></plist>`, id, uuid(), id, uuid(), enrollmentOrigin, token)
	cert, key := os.Getenv("PROFILE_CERT"), os.Getenv("PROFILE_KEY")
	if cert == "" || key == "" {
		return nil, 503
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "openssl", "cms", "-sign", "-nodetach", "-binary", "-md", "sha256", "-outform", "DER", "-signer", cert, "-inkey", key, "-passin", "pass:")
	cmd.Stdin = strings.NewReader(profile)
	data, e := cmd.Output()
	if e != nil {
		return nil, 503
	}
	return data, 200
}
