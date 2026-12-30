package realtime

import "slices"

// entryOverhead is roughly what a queued path costs besides its bytes.
const entryOverhead = 48

// files are the queued files of one account.
type files struct {
	paths map[string]struct{}
	bytes int
}

// queue holds changed files by account. Files are taken account by account in turn, so that one account with very many
// files does not hold up the others.
type queue struct {
	accounts map[string]*files
	order    []string // accounts that have files, the next one first
	files    int
	bytes    int
}

func (q *queue) add(account, p string) {
	set := q.accounts[account]
	if set == nil {
		if q.accounts == nil {
			q.accounts = map[string]*files{}
		}
		set = &files{paths: map[string]struct{}{}}
		q.accounts[account] = set
		q.order = append(q.order, account)
	}
	if _, dup := set.paths[p]; dup {
		return
	}
	set.paths[p] = struct{}{}
	set.bytes += len(p) + entryOverhead
	q.files++
	q.bytes += len(p) + entryOverhead
}

// item is a queued file.
type item struct{ account, path string }

// take removes up to n files, at most perAccount of each account; accounts skip tells to leave out stay where they are.
func (q *queue) take(n, perAccount int, skip func(account string) bool) []item {
	var out []item
	for _, account := range slices.Clone(q.order) {
		if len(out) >= n {
			break
		}
		if skip != nil && skip(account) {
			continue
		}
		out = append(out, q.takeFrom(account, min(perAccount, n-len(out)))...)
	}
	return out
}

// takeFrom removes up to n files of an account. What is left of it goes to the end of the line.
func (q *queue) takeFrom(account string, n int) []item {
	set := q.accounts[account]
	if set == nil {
		return nil
	}
	var out []item
	for p := range set.paths {
		if len(out) >= n {
			break
		}
		delete(set.paths, p)
		set.bytes -= len(p) + entryOverhead
		q.files--
		q.bytes -= len(p) + entryOverhead
		out = append(out, item{account, p})
	}
	q.order = slices.DeleteFunc(q.order, func(a string) bool { return a == account })
	if len(set.paths) > 0 {
		q.order = append(q.order, account)
	} else {
		delete(q.accounts, account)
	}
	return out
}

func (q *queue) has(account string) bool { return q.accounts[account] != nil }

// size returns the bytes an account takes up.
func (q *queue) size(account string) int {
	if set := q.accounts[account]; set != nil {
		return set.bytes
	}
	return 0
}

// largest returns the account that takes up the most memory, which is not always the one with the most files.
func (q *queue) largest() (account string, bytes int) {
	for a, set := range q.accounts {
		if set.bytes > bytes {
			account, bytes = a, set.bytes
		}
	}
	return account, bytes
}

// drop forgets the files of an account and returns how many there were.
func (q *queue) drop(account string) int {
	return len(q.takeFrom(account, q.files))
}
