package server

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"bilgewatch/internal/agent"
	"bilgewatch/internal/scan"
)

// scanPlan tells which scanners run for a target, and which scanners the settings turn off.
// inspected is false if the agent did not look for secrets and wrong settings.
func (a *App) scanPlan(kind string, inspected, programs bool) (on, off []string) {
	if kind == "container" {
		return []string{"container"}, nil
	}
	on = []string{"vuln"}
	for _, x := range []struct {
		name, setting string
		applies       bool
	}{{"secret", "scan_secrets", kind != "host" && inspected}, {"misconfig", "scan_misconfig", kind != "host" && inspected}, {"runtime", "scan_runtimes", kind == "image" || programs || isRemote(kind)}} {
		if x.applies && a.setting(x.setting) == "1" {
			on = append(on, x.name)
		} else {
			off = append(off, x.name)
		}
	}
	return on, off
}

func trivyCommon(out string) []string {
	return []string{"--quiet", "--disable-telemetry", "--skip-version-check", "--skip-db-update", "--timeout", "45m", "--format", "json", "--list-all-pkgs", "--output", out}
}

func registryArgs(name string, on []string, out string) []string {
	// A registry can send a wrong layer under a known layer ID. In the shared
	// cache, that layer would hide the findings of other images.
	args := append([]string{"image", "--image-src", "remote", "--cache-backend", "memory"}, trivyCommon(out)...)
	scanners := "vuln"
	if slices.Contains(on, "secret") {
		scanners += ",secret"
	}
	if slices.Contains(on, "misconfig") {
		args = append(args, "--image-config-scanners", "misconfig")
	}
	return append(args, "--scanners", scanners, name)
}

// scan stops when the disk becomes full: a small layer can unpack to a very large file.
func (a *App) scan(ctx context.Context, scanID int64, t target) error {
	ctx, cancel := a.runner().WatchDisk(ctx)
	defer cancel(nil)
	err := a.scanTarget(ctx, scanID, t)
	if err != nil && errors.Is(context.Cause(ctx), scan.ErrDiskFull) {
		return scan.ErrDiskFull
	}
	return err
}

func (a *App) scanTarget(ctx context.Context, scanID int64, t target) error {
	tmp := filepath.Join(a.cfg.DataDir, "tmp", fmt.Sprintf("scan-%d", scanID))
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var from agent.ImageReport
	listed := t.Kind == "image" || t.Kind == "dir" // The agent made the list.
	if listed {
		var err error
		if from, err = a.hostImage(t.Host, t.ImageID); err != nil {
			return err
		}
	}
	on, off := a.scanPlan(t.Kind, isRemote(t.Kind) || from.Checks != nil, len(from.Programs) > 0)
	if t.Kind == "container" {
		c, err := a.hostContainer(t.Host, t.Name)
		if err != nil {
			return err
		}
		n := containerReport(c.Inspect)
		if a.setting("scan_compromise") != "1" {
			off = append(off, "compromise")
		} else if c.Programs != nil {
			on = append(on, "compromise")
			n.addCompromise(programFindings(c.Programs))
			if c.Programs.More {
				n.Missing, n.keep = []string{"compromise"}, func(f Finding) bool { return f.Class == "compromise" }
				n.Note = "Bilgewatch did not look for new programs in all changed files of this container. It has a very large number of these files, or names that are not valid. Attackers can use this to hide a program."
			}
		} else if c.Running {
			n.Warning, n.Missing = "The agent could not look for new programs in this container. See the log of the agent.", []string{"compromise"}
		}
		return a.save(scanID, t, &scan.Report{}, n, on, off)
	}
	out, kernel := filepath.Join(tmp, "report.json"), ""
	var args []string
	programs := ""
	var updates *agent.UpdateList
	var system *agent.Integrity
	var signs []agent.Sign
	var hardening *agent.Hardening
	var services []agent.Service
	var restarts *agent.Restarts
	ubuntuData := ubuntuUsual
	switch {
	case t.Kind == "host":
		root, from, err := a.hostRoot(t.Host, tmp)
		if err != nil {
			return err
		}
		if ubuntuData, err = useUbuntuPro(root, from, time.Now()); err != nil {
			return err
		}
		kernel, updates, system, signs, hardening, services, restarts = from.Kernel, from.Updates, from.System, from.Signs, from.Hardening, from.Services, from.Restarts
		args = append(append([]string{"rootfs"}, trivyCommon(out)...), "--scanners", "vuln", "--pkg-types", "os", root)
	case !listed:
		args = registryArgs(t.Name, on, out)
	default:
		list := filepath.Join(tmp, "list.json")
		programs = filepath.Join(tmp, "programs.json")
		if err := errors.Join(os.WriteFile(list, from.List, 0o600), os.WriteFile(programs, from.Programs, 0o600)); err != nil {
			return err
		}
		args = append([]string{"sbom"}, append(trivyCommon(out), "--scanners", "vuln", list)...)
	}
	if err := a.trivy(ctx, tmp, args); err != nil {
		return err
	}
	f, err := os.Open(out)
	if err != nil {
		return err
	}
	defer f.Close()
	rep, err := scan.ParseReport(f)
	if err != nil {
		return err
	}
	if listed { // The list of packages has no build instructions.
		from.Meta.OS = rep.Metadata.OS
		rep.Metadata = from.Meta
		for _, r := range from.Checks {
			if !slices.Contains(on, "secret") {
				r.Secrets = nil
			}
			if !slices.Contains(on, "misconfig") {
				r.Misconfs = nil
			}
			rep.Results = append(rep.Results, r)
		}
	}
	warning := ""
	if slices.Contains(on, "runtime") {
		id := t.ImageID
		if isRemote(t.Kind) {
			id = rep.Metadata.ImageID
		}
		var err error
		if programs == "" {
			programs, err = a.listPrograms(ctx, tmp, t, id)
		}
		var res scan.Result
		if err == nil {
			res, err = a.matchPrograms(ctx, tmp, programs)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// The Trivy result is still good. Keep the earlier runtime findings.
			log.Printf("runtimes of %q: %q", t.Name, err)
			warning = "The scan for programs without a package failed: " + err.Error()
			on = slices.DeleteFunc(on, func(x string) bool { return x == "runtime" })
		} else {
			rep.Results = append(rep.Results, res)
		}
	}
	if ubuntuData == ubuntuEnded {
		rep.Metadata.OS.EOSL = true // The data for Ubuntu Pro hides this.
	}
	markForeign(updates, rep)
	dropWrongData(rep)
	vendors := a.setting("scan_runtimes") == "1"
	if vendors {
		// Without this result, the scan would close the earlier findings of these packages.
		if err := a.matchVendor(ctx, tmp, rep); err != nil {
			return fmt.Errorf("the scan of the packages from other sources failed: %w", err)
		}
	}
	limitFixes(updates, rep)
	if ubuntuData == ubuntuEnded {
		dropProFixes(rep)
	}
	n := normalize(rep, kernel)
	n.Warning = warning
	if o := rep.Metadata.OS; o.Family == "debian" && strings.HasSuffix(o.Name, "/sid") {
		n.Warning = strings.TrimSpace(n.Warning + " There is no vulnerability data for the packages of Debian testing and unstable.")
	}
	if o := rep.Metadata.OS; o.Family == "ubuntu" && o.EOSL && ubuntuData == ubuntuUsual {
		n.Warning = strings.TrimSpace(n.Warning + " There is no vulnerability data for the system packages, because the support of this Ubuntu release ended. Change to a newer release.")
	}
	n.addNote(orphanNote(updates, rep))
	if s := notChecked(rep, vendors); len(s) > 0 {
		n.addNote("Bilgewatch has no vulnerability data for these packages, because they do not come from the distribution. Read the security messages of their makers." + itemList(s, 20))
	}
	switch {
	case a.setting("scan_compromise") != "1":
		off = append(off, "compromise", "system")
	case t.Kind == "host":
		on = append(on, n.addHostChecks(system, signs)...)
	case a.setting("malware_since") != "":
		on = append(on, "compromise")
		fs, err := a.findMalware(n.Packages)
		if err != nil {
			return err
		}
		n.addCompromise(fs)
	}
	if t.Kind == "host" {
		on = append(on, n.addHardening(hardening)...)
		on = append(on, n.addServices(services)...)
		on = append(on, n.addRestarts(restarts)...)
	}
	if t.Host != 0 {
		n.ownTexts()
	}
	if t.Host != 0 && (len(n.Packages) > 50000 || len(n.Findings) > 100000) {
		return errors.New("the list of packages from the other host is too large")
	}
	if err := a.save(scanID, t, rep, n, on, off); err != nil {
		return err
	}
	if t.Kind == "host" {
		return nil // The raw host report is very large, and the database has the data.
	}
	return gzipFile(f, a.reportPath(t.ID))
}

func (a *App) reportPath(id int64) string {
	return filepath.Join(a.cfg.DataDir, "reports", strconv.FormatInt(id, 10)+".json.gz")
}

func gzipFile(src *os.File, dst string) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	w, err := os.OpenFile(dst+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	_, err = io.Copy(z, src)
	if err := errors.Join(err, z.Close(), w.Close()); err != nil {
		os.Remove(dst + ".part")
		return err
	}
	return os.Rename(dst+".part", dst)
}
