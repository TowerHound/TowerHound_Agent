// Package packages updates the Composer packages of a project (agent protocol §24): it works out what an update would change
// and writes nothing (plan.go), makes exactly that change later (change.go), and puts the earlier packages back, on request
// or because the site stopped working.
//
// The agent runs as root and projects belong to customers, so this package keeps two sides apart:
//
//   - The root side (Planner) reads project files the way the inventory does, decides which user, PHP and Composer to use,
//     and starts a transient systemd service. It starts no Composer, no PHP and no other program inside a project.
//   - The worker (RunWorker) is this same binary inside that service: it runs as the owner of the project, without
//     privileges and with a closed network except for the internet. It can write to one directory at most, and where
//     Composer runs that is never the project but the new directory of packages. It checks these limits itself before it
//     starts, because systemd accepts a setting it cannot enforce.
//
// Code of the customer may run in the service: --no-plugins and --no-scripts make that harder, they do not rule it out.
// What keeps the server safe is that there is nothing to gain in there. Everything the worker says is therefore untrusted
// input, like a file of the customer.
package packages

import (
	"fmt"
	"regexp"
)

// Error codes of packages_plan (agent protocol §24.4).
const (
	CodeNotProject     = "path_not_allowed"
	CodeOwnerMismatch  = "owner_mismatch"
	CodeUnsupported    = "project_unsupported"
	CodePluginRequired = "plugin_required"
	CodeLockMissing    = "lock_missing"
	CodeTooLarge       = "too_large"
	CodePHPUnknown     = "php_unknown"
	CodePHPTooOld      = "php_too_old"
	CodeSandbox        = "sandbox_unavailable"
	CodeComposer       = "composer_blocked"
	CodeUnresolvable   = "unresolvable"
	CodeNetwork        = "network_unavailable"
	CodeChanged        = "project_changed"
	CodeFailed         = "composer_failed"
	CodeTimeout        = "timeout"
	CodeBusy           = "busy"
)

// Error codes of packages_apply and packages_rollback (agent protocol §24.8).
const (
	CodeStale       = "plan_stale"
	CodeDeployed    = "deployed_by_git"
	CodeDiskFull    = "disk_full"
	CodeDailyLimit  = "daily_limit"
	CodeVendorOwn   = "vendor_modified"
	CodeBackupGone  = "backup_missing"
	CodeRolledBack  = "health_failed_rolled_back"
	CodeUndoFailed  = "rollback_failed"
	CodeInterrupted = "agent_restarted"
)

// Error is why there is no plan.
type Error struct {
	Code    string
	Message string
	// Packages are the packages of the project that stand in the way, if known.
	Packages []string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Operations.
const (
	OpFix     = "fix"     // the named packages, which have a known vulnerability; what cannot be fixed is left out
	OpUpdate  = "update"  // the named packages
	OpAll     = "all"     // everything within the limits of composer.json
	OpInstall = "install" // vendor as composer.lock says
)

// MaxPackages is the most packages one command may name.
const MaxPackages = 200

// namePattern is Composer's own pattern. A version ("psr/log:3.0.0") or an option ("--working-dir=/tmp") does not match.
var namePattern = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)

// ValidName reports whether s can be the name of a Composer package.
func ValidName(s string) bool { return len(s) <= 200 && namePattern.MatchString(s) }

var phpPattern = regexp.MustCompile(`^[5-9]\.[0-9]{1,2}$`)

// ValidPHP reports whether s is a PHP version as the panel sends it ("8.3").
func ValidPHP(s string) bool { return phpPattern.MatchString(s) }

// Args are the arguments of packages_plan.
type Args struct {
	Path      string
	Operation string
	Packages  []string
	// PHP is the version a person chose in the panel; empty = the one the site runs on.
	PHP string
	// Minor lets CodeIgniter 4 go to a later minor version, which can need changes in app/ by hand.
	Minor bool
}
