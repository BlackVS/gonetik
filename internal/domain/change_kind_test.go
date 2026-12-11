package domain

import "testing"

func TestChangePlanEffectiveKind(t *testing.T) {
	for _, tc := range []struct {
		script string
		want   ChangePlanKind
	}{
		{"", ChangeKindPlain}, {"# /ip firewall filter add\n", ChangeKindPlain},
		{"/ip firewall filter add chain=input action=drop", ChangeKindFirewall},
		{"/ipv6/firewall/filter/add chain=input action=drop", ChangeKindFirewall},
		{"/interface bridge filter add chain=input action=drop", ChangeKindFirewall},
		{"/interface/bridge/nat/add chain=dstnat", ChangeKindFirewall},
		{"/system identity set name=test\n/ip firewall raw add chain=prerouting action=drop", ChangeKindFirewall},
		{"/system identity set name=test", ChangeKindPlain},
		{"/ip/pool/set [find name=a] ranges=10.0.0.1-10.0.0.99", ChangeKindPlain},
		{`/interface wireguard set [find name="wg0"] mtu=1400`, ChangeKindPlain},
		{`/system identity set name="/ip firewall filter add"`, ChangeKindPlain},
		{"/ip address add address=10.0.0.1/24 interface=ether1 # text", ChangeKindPlain},
		{"/ip fi fi add chain=input action=drop", ChangeKindGuarded},
		{"/ip firewall\nadd chain=input action=drop", ChangeKindFirewall},
		{"/ip pool\nset a ranges=10.0.0.1", ChangeKindGuarded},
		{`:execute "/ip firewall filter add chain=input action=drop"`, ChangeKindGuarded},
		{"/system script run stored", ChangeKindGuarded}, {"/import file-name=rules.rsc", ChangeKindGuarded},
		{"/system scheduler add on-event=stored interval=1m", ChangeKindGuarded},
		{"/system identity set name=x; /ip firewall filter add chain=input action=drop", ChangeKindGuarded},
		{`/system identity set name="$[/ip firewall filter add chain=input action=drop]"`, ChangeKindGuarded},
		{`/ip pool set [find name=[/system script run stored]] ranges=10.0.0.1`, ChangeKindGuarded},
		{`/ip pool set [find name=a; /ip firewall filter add chain=input action=drop] ranges=10.0.0.1`, ChangeKindGuarded},
		{`/system identity set name="unterminated`, ChangeKindGuarded},
		{"/unknown/menu set value=x", ChangeKindGuarded},
		{"/system identity set name=x\r/ip firewall filter add chain=input action=drop", ChangeKindGuarded},
		{"/system identity set name=x # benign\r/ip firewall filter add chain=input action=drop", ChangeKindGuarded},
	} {
		t.Run(tc.script, func(t *testing.T) {
			p := ChangePlan{Script: tc.script}
			if got := p.EffectiveKind(); got != tc.want {
				t.Fatalf("kind=%q want %q", got, tc.want)
			}
			if p.RequiresRecovery() != (tc.want != ChangeKindPlain) {
				t.Fatal("recovery requirement differs from kind")
			}
		})
	}
	for _, kind := range []ChangePlanKind{ChangeKindFirewall, ChangeKindGuarded, "future-protected-kind"} {
		p := ChangePlan{Kind: kind, Script: "/system identity print"}
		if p.EffectiveKind() != kind || !p.RequiresRecovery() {
			t.Fatalf("producer protection lost: %+v", p)
		}
	}
}
