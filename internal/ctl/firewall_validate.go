package ctl

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ParsePortRange validates "80" or "20000:50000" / "20000-50000" and returns
// canonical string plus inclusive start/end bounds.
func ParsePortRange(raw string) (string, int, int, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", 0, 0, errors.New("端口或端口范围不能为空")
	}
	sep := ""
	if strings.Contains(text, ":") {
		sep = ":"
	} else if strings.Contains(text, "-") {
		sep = "-"
	}
	if sep == "" {
		p, err := strconv.Atoi(text)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, 0, fmt.Errorf("无效端口号：%s", raw)
		}
		return strconv.Itoa(p), p, p, nil
	}
	a, b, ok := strings.Cut(text, sep)
	if !ok {
		return "", 0, 0, fmt.Errorf("无效端口范围：%s", raw)
	}
	start, err1 := strconv.Atoi(strings.TrimSpace(a))
	end, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
		return "", 0, 0, fmt.Errorf("无效端口范围：%s", raw)
	}
	if start == end {
		return strconv.Itoa(start), start, start, nil
	}
	return fmt.Sprintf("%d:%d", start, end), start, end, nil
}

// ValidateFirewallRules checks protocol/action syntax and enforces anti-lockout:
// no deny rule may cover sshPort or panelPort.
func ValidateFirewallRules(rules []FirewallRule, sshPort, panelPort int) error {
	for i := range rules {
		r := &rules[i]
		proto := strings.ToLower(strings.TrimSpace(r.Proto))
		switch proto {
		case "tcp", "udp", "tcp+udp":
			r.Proto = proto
		default:
			return fmt.Errorf("不支持的协议 %q（仅支持 tcp、udp、tcp+udp）", r.Proto)
		}
		act := strings.ToLower(strings.TrimSpace(r.Action))
		switch act {
		case "allow", "deny":
			r.Action = act
		default:
			return fmt.Errorf("不支持的动作 %q（仅支持 allow、deny）", r.Action)
		}
		canonical, start, end, err := ParsePortRange(r.PortRange)
		if err != nil {
			return err
		}
		r.PortRange = canonical
		if act == "deny" && (proto == "tcp" || proto == "tcp+udp") {
			if sshPort > 0 && sshPort >= start && sshPort <= end {
				return fmt.Errorf("防锁死拦截：禁止封禁当前 SSH 端口 %d", sshPort)
			}
			if panelPort > 0 && panelPort >= start && panelPort <= end {
				return fmt.Errorf("防锁死拦截：禁止封禁当前面板端口 %d", panelPort)
			}
		}
	}
	return nil
}
