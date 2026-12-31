package realtime

import (
	"strconv"
	"strings"
	"syscall"
)

// users tells whose files these are. A user may own files under many other ids: /etc/subuid lends out ranges of them, and
// the owner can switch between them at will. An account must not be named after an id that belongs to nobody known.
type users struct {
	known map[uint32]bool
	lent  []lentIDs
}

// lentIDs is a range of ids lent to a user.
type lentIDs struct{ first, last, to uint32 }

func readUsers() users { return parseUsers(readLines("/etc/passwd"), readLines("/etc/subuid")) }

func parseUsers(passwd, subuid []string) users {
	u := users{known: map[uint32]bool{}}
	names := map[string]uint32{}
	for _, line := range passwd {
		if f := strings.Split(line, ":"); len(f) > 2 {
			if uid, err := strconv.ParseUint(f[2], 10, 32); err == nil {
				u.known[uint32(uid)] = true
				names[f[0]], names[f[2]] = uint32(uid), uint32(uid) // the ranges name their user either way
			}
		}
	}
	for _, line := range subuid {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 3 {
			continue
		}
		first, err := strconv.ParseUint(f[1], 10, 32)
		count, err2 := strconv.ParseUint(f[2], 10, 32)
		// Those of root are for containers and the ids in them for different users.
		if to := names[f[0]]; to != 0 && err == nil && err2 == nil && count > 0 {
			u.lent = append(u.lent, lentIDs{uint32(first), uint32(min(first+count-1, 1<<32-1)), to})
		}
	}
	return u
}

// real returns the user behind an id; ok is false when there is none, and then it is the id itself.
func (u users) real(uid uint32) (user uint32, ok bool) {
	if u.known[uid] {
		return uid, true
	}
	for _, r := range u.lent {
		if r.first <= uid && uid <= r.last {
			return r.to, true
		}
	}
	return uid, false
}

// ownerOf returns the user of an account's directory: with some control panels one customer has many accounts, one per
// domain. An account without a known user is on its own.
func (u users) ownerOf(account string) string {
	if _, name := splitAccount(account); name != "" {
		if name[0] >= '0' && name[0] <= '9' {
			return name
		}
		return customer(account)
	}
	var st syscall.Stat_t
	if syscall.Lstat(account, &st) != nil || st.Uid == 0 {
		return account
	}
	user, ok := u.real(st.Uid)
	if !ok {
		return account
	}
	return strconv.Itoa(int(user))
}
