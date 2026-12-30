package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	agentUser = "bilgewatch-agent"
)

const (
	agentBinary = "/usr/local/sbin/bilgewatch-agent" // In a different folder, SELinux gives the services no access to Docker.
)

const (
	agentEtc = "/etc/bilgewatch-agent"
)

const (
	agentUnit = "/etc/systemd/system/bilgewatch-agent"
)

func command(name string, args ...string) error {
	b, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(b)))
	}
	return nil
}

func needRoot() error {
	if os.Getuid() != 0 {
		return errors.New("start this command as root")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("systemd is necessary")
	}
	// Root must not use programs from a folder of a normal user.
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	b, err := exec.Command("systemctl", "--version").Output()
	if err != nil {
		return err
	}
	var v int
	if fmt.Sscanf(string(b), "systemd %d", &v); v < 247 {
		return fmt.Errorf("systemd 247 or newer is necessary, for example Debian 11, Ubuntu 22.04 or Rocky Linux 9. This server has version %d", v)
	}
	return nil
}

func installAgent(ctx context.Context, url, code string) (err error) {
	if err := needRoot(); err != nil {
		return err
	}
	if !URLFormat.MatchString(url) || !SecretFormat.MatchString(code) {
		return errors.New("the address or the code is not valid")
	}
	if _, err := os.Lstat(agentEtc); err == nil {
		return errors.New("the agent is already installed. To register the server again, first start: " + agentBinary + " uninstall")
	}
	// All of these must be new, because a failed installation deletes them.
	if command("getent", "passwd", agentUser) == nil || command("getent", "group", agentUser) == nil {
		return errors.New("the user or the group " + agentUser + " already exists. Remove it first")
	}
	for _, d := range []string{agentBinary, agentState} {
		if _, err := os.Lstat(d); err == nil {
			return errors.New("the path " + d + " already exists. Remove it first")
		}
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	g := &Agent{URL: url, Token: hex.EncodeToString(secret), Root: "/", Docker: "", HTTP: HTTPClient(), Pause: 2 * time.Second}
	rep, err := g.collect(ctx)
	if err != nil {
		return err
	}
	if !rep.HasPackages() {
		if _, err := os.Stat(dockerSock); err != nil {
			return errors.New("this server has no dpkg and no Docker, so there is nothing to examine. Without dpkg, only images and containers are possible")
		}
		fmt.Println("This server has no dpkg. Bilgewatch examines only its images and containers, but not the packages of the server.")
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	// Prepare all that can fail before the registration, because the code is valid only one time.
	defer func() {
		if err != nil {
			removeAgent()
		}
	}()
	if err := command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", agentUser); err != nil {
		return err
	}
	if err := os.Mkdir(agentEtc, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(agentEtc+"/token", []byte(g.Token+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeAgentFiles(url); err != nil {
		return err
	}
	if err := g.Post(ctx, "/v1/enroll", body, "X-Enroll-Code", code); err != nil {
		return err
	}
	if err := command("systemctl", "enable", "--now", "--quiet", "bilgewatch-agent.timer"); err != nil {
		return err
	}
	if err := command("systemctl", "start", "--no-block", "bilgewatch-agent.service"); err != nil {
		return err
	}
	fmt.Println("The server is registered. Now accept it in Bilgewatch on the page Hosts.")
	return nil
}

func updateAgent() error {
	if err := needRoot(); err != nil {
		return err
	}
	b, err := os.ReadFile(agentEtc + "/url")
	if err != nil {
		return errors.New("the agent is not installed")
	}
	url := strings.TrimSpace(string(b))
	if !URLFormat.MatchString(url) {
		return errors.New("the address in " + agentEtc + "/url is not valid")
	}
	if err := writeAgentFiles(url); err != nil {
		return err
	}
	if err := command("systemctl", "restart", "bilgewatch-agent.timer"); err != nil {
		return err
	}
	if err := command("systemctl", "start", "--no-block", "bilgewatch-agent.service"); err != nil {
		return err
	}
	fmt.Println("The agent is up to date.")
	return nil
}

func uninstallAgent() error {
	if err := needRoot(); err != nil {
		return err
	}
	if err := removeAgent(); err != nil {
		return err
	}
	fmt.Println("The agent is removed. Also delete the host in Bilgewatch.")
	return nil
}

func removeAgent() error {
	for _, u := range []string{".timer", ".service", "-docker.service"} {
		if _, err := os.Stat(agentUnit + u); err == nil {
			if err := command("systemctl", "disable", "--now", "--quiet", filepath.Base(agentUnit)+u); err != nil {
				log.Print(err)
			}
			if err := os.Remove(agentUnit + u); err != nil {
				return err
			}
		}
	}
	err := command("systemctl", "daemon-reload")
	for _, d := range []string{agentEtc, agentBinary, agentBinary + ".part", agentState} {
		err = errors.Join(err, os.RemoveAll(d))
	}
	err = errors.Join(err, os.RemoveAll(agentUnit+".service.d")) // For example the list of directories
	if command("getent", "passwd", agentUser) == nil {
		err = errors.Join(err, command("userdel", agentUser))
	}
	return err
}

// writeAgentFiles writes the program and the units. Only root can change them.
func writeAgentFiles(url string) error {
	if err := os.WriteFile(agentEtc+"/url", []byte(url+"\n"), 0o600); err != nil {
		return err
	}
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer src.Close()
	os.Remove(agentBinary + ".part")
	w, err := os.OpenFile(agentBinary+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, src)
	// The umask must not make the files unreadable for the user of the agent.
	if err := errors.Join(err, w.Chmod(0o755), w.Close()); err != nil {
		os.Remove(agentBinary + ".part")
		return err
	}
	if err := os.Rename(agentBinary+".part", agentBinary); err != nil {
		return err
	}
	for name, text := range agentUnits(url) {
		if err := os.WriteFile(agentUnit+name, []byte(text), 0o644); err != nil {
			return err
		}
		if err := os.Chmod(agentUnit+name, 0o644); err != nil {
			return err
		}
	}
	return command("systemctl", "daemon-reload")
}

const unitLimits = `PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
`

func agentUnits(url string) map[string]string {
	return map[string]string{
		".service": `[Unit]
Description=Send the packages of this server to Bilgewatch
Wants=network-online.target bilgewatch-agent-docker.service
After=network-online.target bilgewatch-agent-docker.service

[Service]
Type=oneshot
ExecStart=` + agentBinary + ` send
Environment=BILGEWATCH_URL=` + url + `
User=` + agentUser + `
Group=` + agentUser + `
LoadCredential=token:` + agentEtc + `/token
StateDirectory=bilgewatch-agent
StateDirectoryMode=0700
TimeoutStartSec=6h
Nice=10
IOSchedulingClass=idle
MemoryMax=4G
TasksMax=256
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
` + unitLimits,
		// Root is necessary for the socket of Docker, but this service has no network and no other rights.
		"-docker.service": `[Unit]
Description=Read-only access to Docker for the Bilgewatch agent
ConditionPathExists=` + dockerSock + `
StopWhenUnneeded=yes

[Service]
ExecStart=` + agentBinary + ` docker-proxy
User=root
Group=` + agentUser + `
RuntimeDirectory=bilgewatch-agent
RuntimeDirectoryMode=0750
PrivateNetwork=yes
MemoryMax=512M
TasksMax=64
RestrictAddressFamilies=AF_UNIX
` + unitLimits,
		".timer": `[Unit]
Description=Send the packages of this server to Bilgewatch each hour

[Timer]
OnCalendar=hourly
RandomizedDelaySec=20min
Persistent=true

[Install]
WantedBy=timers.target
`,
	}
}
