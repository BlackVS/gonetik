package domain

import "strings"

// EffectiveKind preserves producer-imposed safeguards and classifies old and
// new generic plans from their executable text. Unknown syntax is guarded;
// this recognizer is deliberately not a RouterOS interpreter.
func (p ChangePlan) EffectiveKind() ChangePlanKind {
	if p.Kind != ChangeKindPlain {
		return p.Kind
	}
	kind := ChangeKindPlain
	for _, line := range p.ScriptLines() {
		if next := commandKind(line); next == ChangeKindFirewall {
			return next
		} else if next == ChangeKindGuarded {
			kind = next
		}
	}
	return kind
}

// RequiresRecovery is shared by apply and its approval summary.
func (p ChangePlan) RequiresRecovery() bool { return p.EffectiveKind() != ChangeKindPlain }

func commandKind(line string) ChangePlanKind {
	// Recognize explicit firewall menus before handling arguments. Aliases or
	// relative/dynamic paths fall through to the guarded result below.
	path := strings.Fields(strings.ReplaceAll(line, "/", " "))
	if len(path) >= 2 && ((path[0] == "ip" || path[0] == "ipv6") && path[1] == "firewall") {
		return ChangeKindFirewall
	}
	if len(path) >= 3 && path[0] == "interface" && path[1] == "bridge" && (path[2] == "filter" || path[2] == "nat") {
		return ChangeKindFirewall
	}
	text, ok := literalCommand(line)
	if !ok || !strings.HasPrefix(text, "/") {
		return ChangeKindGuarded
	}
	fields := strings.Fields(strings.ReplaceAll(text, "/", " "))
	for i, word := range fields {
		switch word {
		case "add", "set", "remove", "enable", "disable", "print", "get", "find", "comment", "unset":
			menu := strings.Join(fields[:i], "/")
			if plainChangeMenus[menu] {
				return ChangeKindPlain
			}
			return ChangeKindGuarded
		}
	}
	return ChangeKindGuarded
}

// Only full menu names with no script hooks are admitted as ordinary changes.
// Other menus, abbreviations, script execution and imports require recovery.
var plainChangeMenus = map[string]bool{
	"ip/address": true, "ip/pool": true, "ip/route": true, "ip/dns": true,
	"ip/dns/static": true, "ip/dhcp-server/network": true, "ip/dhcp-server/lease": true,
	"ipv6/address": true, "ipv6/route": true,
	"system/identity": true, "system/clock": true, "system/ntp/client": true,
	"system/ntp/client/servers": true, "system/ntp/server": true,
	"interface/ethernet": true, "interface/wireguard": true, "interface/wireguard/peers": true,
	"interface/list": true, "interface/list/member": true, "user": true, "user/group": true,
}

// literalCommand removes constant strings and simple local find selectors.
// Everything capable of introducing other commands stays unclassified.
func literalCommand(line string) (string, bool) {
	// RouterOS also treats bare CR as a command boundary. Check before a
	// comment can hide a later physical line from this limited recognizer.
	if strings.ContainsAny(line, "\r\n") {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '#':
			return b.String(), true
		case '"':
			end := strings.IndexByte(line[i+1:], '"')
			if end < 0 {
				return "", false
			}
			end += i + 1
			if strings.ContainsAny(line[i+1:end], "\\$") {
				return "", false
			}
			b.WriteString("literal")
			i = end
		case '\\', '$', ';', '{', '}', '(', ')', ':', ']':
			return "", false
		case '[':
			end := strings.IndexByte(line[i+1:], ']')
			if end < 0 {
				return "", false
			}
			end += i + 1
			selector, ok := literalCommand(line[i+1 : end])
			if !ok || strings.ContainsAny(line[i+1:end], "[#") {
				return "", false
			}
			parts := strings.Fields(selector)
			if len(parts) == 0 || parts[0] != "find" {
				return "", false
			}
			b.WriteString("selector")
			i = end
		default:
			b.WriteByte(line[i])
		}
	}
	return b.String(), true
}
