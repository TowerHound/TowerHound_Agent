package command

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
)

// The engine quarantines and cleans the files of a scan report, all of them. A decision is about one file, so the agent
// gives the engine a report of its own that lists this file only. Its name is no SCANID: the engine does not take it for
// a scan, neither in its list nor in the daily maintenance. It is removed after the run.

// CodeNotInReport means the scan report does not have the file, or is not there any more (protocol §6.6). Only files the
// engine has detected on this server are ever touched.
const CodeNotInReport = "not_in_report"

// putBackTimeout limits the steps that end with the file in its place. They go on when the command runs out of time.
const putBackTimeout = 10 * time.Minute

func listName(id string) string { return "towerhound." + id }

// fileArgv is the engine call for the files of a list. The settings are given because the engine's own may say otherwise:
// one click must not clean what was only to be moved, and cleaning is off without them.
func fileArgv(action, list string) []string {
	if action == policy.Clean {
		return []string{"scanner", "-co", "quarantine_hits=1,quarantine_clean=1", "-n", list}
	}
	return []string{"scanner", "-co", "quarantine_clean=0", "-q", list}
}

// fileRun treats the one file of a quarantine or clean command.
type fileRun struct {
	*Executor
	id         string
	heading    string   // first line of a report, which tells the engine its format
	name       string   // path on the disk
	shown      string   // path in the command, by which the API knows the file
	signatures []string // all that the report has for the file
	runs       int
	output     strings.Builder
	exitCode   *int
}

func (x *Executor) treatFile(ctx context.Context, id string, v *Validated) Outcome {
	ctx, cancel := context.WithTimeout(ctx, x.timeout(v.Action))
	defer cancel()
	hits, err := scanner.ReadHits(ctx, x.runner(), v.ScanID)
	if err != nil {
		return Outcome{Failure: reject(CodeNotInReport, "could not read the report of scan %s; scan the file again", v.ScanID)}
	}
	f := &fileRun{Executor: x, id: id, shown: v.File}
	same := func(h scanner.Hit) bool { return h.File == v.File }
	if !slices.ContainsFunc(hits, same) {
		same = func(h scanner.Hit) bool { return scanner.KnownAs(h.Name, v.File) }
	}
	var inQuarantine string // moved by the scan itself
	for _, h := range hits {
		if !same(h) {
			continue
		}
		if f.name != "" && f.name != h.Name {
			return Outcome{Failure: reject(CodeNotInReport, "scan %s has several files with this name, which differ in bytes that are not UTF-8; scan them again", v.ScanID)}
		}
		f.name = h.Name
		if !slices.Contains(f.signatures, h.Signature) {
			f.signatures = append(f.signatures, h.Signature)
		}
		if h.Quarantined && h.QuarantinePath != "" && x.exists(h.QuarantinePath) {
			inQuarantine = h.QuarantinePath
		}
	}
	switch {
	case f.name == "":
		return Outcome{Failure: reject(CodeNotInReport, "scan %s did not detect this file", v.ScanID)}
	case x.exists(f.name):
	case inQuarantine != "":
		return f.outcome(StatusQuarantined, inQuarantine, nil)
	default:
		// Also if something else has taken its place: following a link would change a file nobody decided about.
		f.say("The file is not there any more. Nothing was done.")
		return f.outcome(StatusMissing, "", nil)
	}
	if f.heading, err = f.reportHeading(v.ScanID); err != nil {
		return Outcome{Failure: reject(CodeNotInReport, "could not open the report of scan %s; scan the file again", v.ScanID)}
	}
	if v.Action == policy.Clean {
		return f.clean(ctx)
	}
	return f.quarantine(ctx)
}

// reportHeading returns the first line of a scan report. The engine compresses reports that are some weeks old.
func (f *fileRun) reportHeading(scanID string) (string, error) {
	dir, err := f.Engine.SessionDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(f.Root+dir, "session.tsv."+scanID)
	var r io.Reader
	file, err := os.Open(path)
	if err == nil {
		r = file
	} else if file, err = os.Open(path + ".gz"); err != nil {
		return "", err
	} else if r, err = gzip.NewReader(file); err != nil {
		file.Close()
		return "", err
	}
	defer file.Close()
	line, err := bufio.NewReader(io.LimitReader(r, 64<<10)).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "#") {
		return "", errors.Join(err, errors.New("unexpected report format"))
	}
	return line, nil
}

func (f *fileRun) quarantine(ctx context.Context) Outcome {
	path, failure := f.move(ctx)
	switch {
	case path != "":
		return f.outcome(StatusQuarantined, path, failure)
	case f.exists(f.name):
		return f.outcome(StatusUnchanged, "", failure)
	}
	return f.outcome(StatusMissing, "", failure)
}

// clean removes the malicious code from a copy, where nobody but the agent can get at it, and the site keeps the file
// until that has worked. Then the original goes to the quarantine, from where it can be restored, and the clean copy takes
// its place. The engine's own way would leave a file it fails to clean changed and impossible to restore.
func (f *fileRun) clean(ctx context.Context) Outcome {
	if !slices.ContainsFunc(f.signatures, f.Engine.HasCleaner) {
		f.say("The scanner engine has no rule to clean this signature. The file was not changed.")
		return f.outcome(StatusUnchanged, "", nil)
	}
	dir, err := os.MkdirTemp(f.Root+f.Engine.QuarantineDir(), ".clean-")
	if err != nil {
		return f.outcome(StatusUnchanged, "", reject(CodeExecError, "could not create a directory to clean the file in"))
	}
	defer os.RemoveAll(dir)
	copied := filepath.Join(dir, "file")
	before, err := copyFile(f.Root+f.name, copied)
	if err != nil {
		return f.outcome(StatusUnchanged, "", reject(CodeExecError, "could not copy the file to clean it"))
	}
	if failure := f.engine(ctx, policy.Clean, copied); failure != nil {
		return f.outcome(StatusUnchanged, "", failure)
	}
	after := f.md5(strings.TrimPrefix(copied, f.Root))
	if after == "" || after == before || !f.cleanedOnRecord(copied) {
		f.say("The file could not be cleaned. It was not changed.")
		return f.outcome(StatusUnchanged, "", nil)
	}

	// From here on the file is missing in the site until one of the two is in its place.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), putBackTimeout)
	defer cancel()
	original, failure := f.move(ctx)
	if original == "" {
		if f.exists(f.name) {
			return f.outcome(StatusUnchanged, "", failure)
		}
		return f.outcome(StatusMissing, "", failure)
	}
	if f.md5(original) != before {
		failure = reject(CodeExecError, "the file changed while it was being cleaned; it was put back")
	} else if err := f.putCleaned(ctx, copied, original); err != nil {
		failure = reject(CodeExecError, "could not put the cleaned file in its place: %v", err)
	} else {
		return f.outcome(StatusCleaned, original, nil)
	}
	if f.exists(f.name) { // somebody else put a file there
		return f.outcome(StatusQuarantined, original, failure)
	}
	if f.restore(ctx, original); f.exists(f.name) {
		return f.outcome(StatusUnchanged, "", failure)
	}
	return f.outcome(StatusQuarantined, original, failure)
}

// putCleaned adds the cleaned copy to the quarantine as if it came from the place of the original and lets the engine
// restore it from there, which gives it the owner and permissions of the original.
func (f *fileRun) putCleaned(ctx context.Context, cleaned, original string) error {
	entry := original + ".cleaned"
	info, err := os.ReadFile(f.Root + original + ".info")
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(info), "\n"), "\n")
	fields := strings.SplitN(lines[len(lines)-1], ":", 9)
	if len(fields) != 9 || fields[8] != f.name {
		return errors.New("unexpected .info format")
	}
	// The time of the change: with the old one, a PHP that keeps compiled files would go on running the malicious code.
	fields[6] = strconv.FormatInt(time.Now().Unix(), 10)
	lines[len(lines)-1] = strings.Join(fields, ":")
	defer os.Remove(f.Root + entry)
	defer os.Remove(f.Root + entry + ".info")
	if err := os.WriteFile(f.Root+entry+".info", []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(cleaned, f.Root+entry); err != nil {
		return err
	}
	want := f.md5(entry)
	f.restore(ctx, entry)
	if want == "" || f.md5(f.name) != want {
		return errors.New("the scanner engine did not restore it")
	}
	return nil
}

// move has the engine quarantine the file and returns where it is now, or "".
func (f *fileRun) move(ctx context.Context) (string, *Rejection) {
	before := f.quarantineInfos()
	failure := f.engine(ctx, policy.Quarantine, f.name)
	if failure != nil && failure.Code == CodeTimeout && f.exists(f.name) {
		return "", failure
	}
	for path, orig := range f.quarantineInfos() {
		if _, seen := before[path]; !seen && orig == f.name && f.exists(path) {
			return path, failure
		}
	}
	return "", failure
}

func (f *fileRun) restore(ctx context.Context, path string) {
	f.add(f.run(ctx, f.runID(), policy.Restore, []string{"scanner", "-s", path}))
}

// engine runs the action for a list with this file only.
func (f *fileRun) engine(ctx context.Context, action, file string) *Rejection {
	dir, err := f.Engine.SessionDir()
	if err != nil {
		return reject(CodeExecError, "could not find the reports of the scanner engine")
	}
	list := filepath.Join(f.Root+dir, "session.tsv."+listName(f.id))
	_ = os.Remove(list)
	defer os.Remove(list)
	w, err := os.OpenFile(list, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return reject(CodeExecError, "could not write the list for the scanner engine")
	}
	_, err = io.WriteString(w, f.heading)
	for _, s := range f.signatures {
		if action == policy.Quarantine && s != f.signatures[0] {
			break // a file can be moved once
		}
		if err == nil {
			_, err = fmt.Fprintf(w, "%s\t%s\t-\n", s, file)
		}
	}
	if err := errors.Join(err, w.Close()); err != nil {
		return reject(CodeExecError, "could not write the list for the scanner engine")
	}
	return f.add(f.run(ctx, f.runID(), action, fileArgv(action, listName(f.id))))
}

// cleanedOnRecord reports whether the engine has checked the file after cleaning it and found nothing: it notes the files
// this is true for, and its exit code does not tell.
func (f *fileRun) cleanedOnRecord(file string) bool {
	dir, err := f.Engine.SessionDir()
	if err != nil {
		return false
	}
	h, err := os.Open(filepath.Join(f.Root+dir, "clean.hist"))
	if err != nil {
		return false
	}
	defer h.Close()
	if st, err := h.Stat(); err == nil && st.Size() > 64<<10 {
		_, _ = h.Seek(-64<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(h)
	return slices.Contains(strings.Split(string(b), "\n"), file)
}

// runID names the unit of a run: a command can take several.
func (f *fileRun) runID() string {
	if f.runs++; f.runs == 1 {
		return f.id
	}
	return f.id + "-" + strconv.Itoa(f.runs)
}

func (f *fileRun) add(o Outcome) *Rejection {
	f.output.WriteString(o.Output)
	f.exitCode = o.ExitCode
	return o.Failure
}

func (f *fileRun) say(s string) { f.output.WriteString(s + "\n") }

func (f *fileRun) outcome(status, quarantinePath string, failure *Rejection) Outcome {
	items := make([]Affected, 0, len(f.signatures))
	for _, s := range f.signatures {
		items = append(items, Affected{File: f.shown, Signature: s, Status: status, QuarantinePath: scanner.Printable(quarantinePath)})
	}
	tail := &tailBuffer{max: MaxOutput}
	_, _ = tail.Write([]byte(f.output.String()))
	o := Outcome{ExitCode: f.exitCode, Failure: failure}
	o.Output, o.OutputTruncated = tail.String()
	o.Result, _ = json.Marshal(affectedResult(items))
	return o
}

// copyFile copies a regular file, not one a link points to, and returns its MD5.
func copyFile(from, to string) (string, error) {
	src, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer src.Close()
	if st, err := src.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", errors.Join(err, os.ErrInvalid)
	}
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	h := md5.New()
	_, err = io.Copy(io.MultiWriter(dst, h), src)
	return hex.EncodeToString(h.Sum(nil)), errors.Join(err, dst.Close())
}
