package server

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"bilgewatch/internal/agent"
)

// The severities are for the usual case and for a setting that is only for some users or addresses.
var hardeningRules = map[string]struct {
	sev int
	Rule
}{
	"HST-001": {sevMedium, Rule{Title: "SSH permits a login with a password", Description: "Attackers try usual passwords on each SSH server that they can find. A password can also be stolen or used in more than one place. A key does not have these problems. If PAM asks for a second factor, the risk is much smaller, but Bilgewatch cannot see this.",
		Resolution: "First make sure that each administrator can log in with a key. Then make the file /etc/ssh/sshd_config.d/00-hardening.conf with the two lines \"PasswordAuthentication no\" and \"KbdInteractiveAuthentication no\". SSH uses the first value that it finds, so the name must come before the names of the other files. Examine the result with \"sudo sshd -t\" and load it with \"sudo systemctl reload ssh\". Keep your session open until a new login works."}},
	"HST-002": {sevHigh, Rule{Title: "Root can log in through SSH with a password", Description: "Each attacker knows the name of this user, so only the password is a protection. After the login, the attacker has all rights on the server.",
		Resolution: "Set \"PermitRootLogin prohibit-password\" in a file such as /etc/ssh/sshd_config.d/00-hardening.conf. Root can then only log in with a key, and tools such as Ansible continue to work. Examine the result with \"sudo sshd -t\" and load it with \"sudo systemctl reload ssh\"."}},
	"HST-003": {sevHigh, Rule{Title: "SSH permits users without a password", Description: "If a user of the server has an empty password, each person can log in as this user.",
		Resolution: "Remove the line \"PermitEmptyPasswords yes\" from the settings of SSH. Examine the result with \"sudo sshd -t\" and load it with \"sudo systemctl reload ssh\"."}},
	"HST-004": {sevLow, Rule{Title: "A protection of the kernel is off", Description: "Debian and Ubuntu turn most of these protections on. They make it more difficult for a program without rights to get the rights of root. A value of 0 usually means that somebody changed the setting, or that the distribution does not set it.",
		Resolution: "Write the setting with the good value into a file such as /etc/sysctl.d/90-hardening.conf, for example \"kernel.kptr_restrict = 1\". Load it with \"sudo sysctl --system\". Some tools that measure programs or the kernel need a lower value. If you use such a tool, add an exception."}},
	"HST-005": {sevHigh, Rule{Title: "A database of the server is open to the network", Description: "Other computers can connect directly to the service. A database often has weak passwords or none, and a vulnerability in it is then sufficient to get the data. Bilgewatch knows the service from its usual port. It does not know the rules of a firewall.",
		Resolution: "If only programs on this server use the service, let it listen only on 127.0.0.1. The name of the setting is \"bind-address\" for MySQL and MariaDB, \"listen_addresses\" for PostgreSQL and \"bind\" for Redis. If other servers need it, permit only their addresses in a firewall, and then add an exception for this port."}},
	"HST-006": {sevCritical, Rule{Title: "The Docker API is open to the network", Description: "Port 2375 is the usual port of the Docker API without encryption and without a login. Each computer that can connect to it can start a container with all rights, and thus gets the rights of root on the server. Automatic attacks look for this port all the time.",
		Resolution: "Remove \"tcp://\" from the option \"hosts\" in /etc/docker/daemon.json and from the options of docker.service, then restart Docker. To use Docker from a different computer, use SSH: \"docker -H ssh://user@server\"."}},
	"HST-007": {sevMedium, Rule{Title: "A service still uses an old version after an update", Description: "The service started before the last update of its program or of a library. Until its next start, it uses the old version, also with the vulnerabilities that the update corrected. Bilgewatch compares the start of the service with the time of the update.",
		Resolution: "Restart the service with \"sudo systemctl restart\" and its name. This interrupts the service for a short time. For services that all others need, for example dbus.service, restart the server. The tool needrestart can do this after each update."}},
}

var kernelTexts = map[string]string{
	"fs.protected_hardlinks":           "The good value is 1. Without it, a user can make a second name for a file of a different user and trick programs of root.",
	"fs.protected_symlinks":            "The good value is 1. Without it, a user can trick programs of root with a link in a folder such as /tmp.",
	"kernel.kptr_restrict":             "The good value is 1 or 2. Without it, programs can see addresses in the memory of the kernel, and attacks on the kernel need these.",
	"kernel.randomize_va_space":        "The good value is 2. Without it, programs always use the same addresses in the memory, and this makes attacks on them easier.",
	"kernel.unprivileged_bpf_disabled": "The good value is 1 or 2. Without it, each user can load BPF programs into the kernel. This part of the kernel often had vulnerabilities.",
}

// hardeningSource tells which check a finding is from. One can fail, and the findings of the others must not change then.
func hardeningSource(rule string) string {
	switch rule {
	case "HST-004":
		return "kernel"
	case "HST-005", "HST-006":
		return "services"
	case "HST-007":
		return "restarts"
	}
	return "ssh"
}

// addHardening returns the checks that worked. A check without a result keeps its earlier findings.
func (n *Normalized) addHardening(h *agent.Hardening) (on []string) {
	if h == nil {
		n.Missing = append(n.Missing, "ssh", "kernel")
		n.addNote("Bilgewatch did not examine the settings of SSH and the kernel. Update the agent of this host.")
		return nil
	}
	unknown := false
	for _, x := range []struct {
		source, text string
		list         []agent.Setting
	}{{"ssh", "the settings of SSH", h.SSH}, {"kernel", "the settings of the kernel", h.Kernel}} {
		if x.list == nil {
			n.Missing = append(n.Missing, x.source)
			if x.source != "ssh" || len(h.Unread) == 0 {
				n.addNote("The agent could not examine " + x.text + ". See the log of the agent.")
			}
			continue
		}
		on = append(on, x.source)
		for _, s := range x.list {
			r, ok := hardeningRules[s.Rule]
			if !ok || hardeningSource(s.Rule) != x.source {
				unknown = true
				continue
			}
			f := Finding{Class: "hardening", Rule: s.Rule, Pkg: s.Name, Sev: r.sev, Message: settingText(s)}
			if s.Match {
				f.Sev = sevLow
			}
			n.addSetting(f)
		}
	}
	if len(h.Unread) > 0 {
		text := "The agent must not read these files of SSH. They do not change the result for all users, but they can have rules for some users."
		if h.SSH == nil {
			text = "Bilgewatch did not examine the settings of SSH, because the agent must not read these files. If they contain no secrets, permit all users to read them with \"chmod 644\"."
		}
		n.addNote(text + itemList(h.Unread, 20))
		n.keepAlso(func(f Finding) bool {
			return hardeningSource(f.Rule) == "ssh" && slices.ContainsFunc(h.Unread, func(file string) bool {
				_, from, _ := strings.Cut(f.Message, fromFile)
				return strings.HasPrefix(from, file+".") || strings.HasPrefix(from, file+"/") // It can be a folder.
			})
		})
	}
	if unknown {
		n.addNote("The agent found a setting that this version of Bilgewatch does not know. Install the newest version.")
	}
	return on
}

// addSetting adds a finding one time and completes its rule.
func (n *Normalized) addSetting(f Finding) {
	f.FP = strings.Join([]string{f.Class, f.Rule, f.Pkg}, "|")
	if slices.ContainsFunc(n.Findings, func(o Finding) bool { return o.FP == f.FP }) {
		return
	}
	rule := hardeningRules[f.Rule].Rule
	rule.ID, rule.Class = f.Rule, "hardening"
	n.Findings, n.Rules[f.Rule] = append(n.Findings, f), rule
}

// openDatabases finds the services that only programs of the owner should use, from their usual ports.
func openDatabases(l []agent.Service) (out []Finding) {
	for _, s := range l {
		name := databasePorts[strconv.Itoa(s.Port)]
		if name == "" || !s.Open || s.Proto != "tcp" {
			continue
		}
		f := Finding{Class: "hardening", Rule: "HST-005", Pkg: fmt.Sprintf("%d/%s", s.Port, s.Proto)}
		if s.Port == 2375 {
			f.Rule = "HST-006"
		}
		f.Sev, f.Message = hardeningRules[f.Rule].sev, "This is the usual port of "+name+"."
		switch {
		case s.Unit == "container":
			f.Message += " A container in the network of the server opens it."
		case s.Unit != "":
			f.Message += " The service " + s.Unit + " opens it."
		}
		out = append(out, f)
	}
	return out
}

// addServices works like addHardening.
func (n *Normalized) addServices(l []agent.Service) (on []string) {
	if l == nil {
		n.Missing = append(n.Missing, "services")
		n.addNote("Bilgewatch did not examine the open ports of this host. The tab \"Services\" tells the reason.")
		return nil
	}
	for _, f := range openDatabases(l) {
		n.addSetting(f)
	}
	return []string{"services"}
}

// addRestarts works like addHardening.
func (n *Normalized) addRestarts(r *agent.Restarts) (on []string) {
	if r == nil {
		n.Missing = append(n.Missing, "restarts")
		n.addNote("Bilgewatch did not examine if services of this host need a restart after an update. Use the current agent, and for the server with Bilgewatch also the current Compose file.")
		return nil
	}
	for _, s := range r.Old {
		n.addSetting(Finding{Class: "hardening", Rule: "HST-007", Pkg: s.Unit, Sev: hardeningRules["HST-007"].sev, Message: "The service started before the last update of " + joinMax(s.Packages, 5) + "."})
	}
	if len(r.Unknown) > 0 {
		n.addNote("Bilgewatch does not know the programs of these services, so it did not examine if they need a restart after an update." + itemList(r.Unknown, 20))
		n.keepAlso(func(f Finding) bool { return f.Rule == "HST-007" && slices.Contains(r.Unknown, f.Pkg) })
	}
	return []string{"restarts"}
}

// keepAlso adds findings that stay open, because their check did not examine all things.
func (n *Normalized) keepAlso(keep func(Finding) bool) {
	first := n.keep
	n.keep = func(f Finding) bool { return f.Class == "hardening" && keep(f) || first != nil && first(f) }
}

const fromFile = ", from the file "

func settingText(s agent.Setting) string {
	if t, ok := kernelTexts[s.Name]; ok {
		return fmt.Sprintf("%s has the value %s. %s", s.Name, s.Value, t)
	}
	text := fmt.Sprintf("%s has the value %q%s%s.", s.Name, s.Value, fromFile, s.File)
	if s.File == "" {
		text = fmt.Sprintf("%s has the value %q. This is the default of SSH, because no file sets it.", s.Name, s.Value)
	}
	if s.Match {
		text += " It is only for some users or addresses, from a line with \"Match\"."
	}
	return text
}
