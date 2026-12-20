package panelapi

import "testing"

// Everything a firewall request does not open is closed. Turning it on must
// not take the server's own services off the Internet.
func TestFirewallKeepsTheServicesOpen(t *testing.T) {
	e := newCertEnv(t, Config{})
	root := e.root(t)
	send := func(firewall map[string]any) map[string]any {
		t.Helper()
		if code, out := root.do("POST", "/api/v1/services", map[string]any{"kind": "firewall", "firewall": firewall}); code != 200 {
			t.Fatalf("%d %v", code, out)
		}
		all := e.actions("apply-firewall")
		return all[len(all)-1]
	}
	// As the panel's own form sends it.
	req := send(map[string]any{"SshPort": 22, "UserPanelPort": 2083, "AdminPanelPort": 2087, "WebmailPort": 2096, "RestrictOutboundSmtp": true})
	spec := req["Spec"].(map[string]any)
	open := map[float64]bool{}
	for _, p := range spec["TcpPorts"].([]any) {
		open[p.(float64)] = true
	}
	for _, p := range []float64{80, 443, 25, 465, 587, 993, 53, 21} {
		if !open[p] {
			t.Errorf("port %v would be closed", p)
		}
	}
	if jsonText(spec["UdpPorts"]) != "[53]" || spec["EnableFtpPassive"] != true || req["Generation"].(float64) < 1 {
		t.Fatalf("request: %v", req)
	}
	// Whoever names ports gets exactly those.
	spec = send(map[string]any{"SshPort": 22, "TcpPorts": []int{80, 443}})["Spec"].(map[string]any)
	if jsonText(spec["TcpPorts"]) != "[80,443]" || spec["UdpPorts"] != nil || spec["EnableFtpPassive"] != nil {
		t.Fatalf("named ports: %v", spec)
	}
	if code, _ := e.alice.do("POST", "/api/v1/services", map[string]any{"kind": "firewall", "firewall": map[string]any{"SshPort": 22}}); code != 403 {
		t.Fatal("an account owner changed the firewall")
	}
}
