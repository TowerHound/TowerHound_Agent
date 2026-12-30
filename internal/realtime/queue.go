package realtime

import "slices"

// entryOverhead is roughly what a queued path costs besides its bytes.
const entryOverhead = 48

// queue holds changed files by account. Files are taken account by account in turn, so that one account with very many
// files does not hold up the others.
type queue struct {
	accounts map[string]map[string]struct{}
	order    []string // accounts that have files, the next one first
	files    int
	bytes    int
}

func (q *queue) add(account, p string) {
	set := q.accounts[account]
	if set == nil {
		if q.accounts == nil {
			q.accounts = map[string]map[string]struct{}{}
		}
		set = map[string]struct{}{}
		q.accounts[account] = set
		q.order = append(q.order, account)
	}
	if _, dup := set[p]; dup {
		return
	}
	set[p] = struct{}{}
	q.files++
	q.bytes += len(p) + entryOverhead
}

// item is a queued file.
type item struct{ account, path string }

// take removes up to n files, at most perAccount of each account.
func (q *queue) take(n, perAccount int) []item {
	var out []item
	for range len(q.order) {
		if len(out) >= n {
			break
		}
		account := q.order[0]
		q.order = q.order[1:]
		set, left := q.accounts[account], min(perAccount, n-len(out))
		for p := range set {
			if left == 0 {
				break
			}
			left--
			delete(set, p)
			q.files--
			q.bytes -= len(p) + entryOverhead
			out = append(out, item{account, p})
		}
		if len(set) > 0 {
			q.order = append(q.order, account)
		} else {
			delete(q.accounts, account)
		}
	}
	return out
}

// largest returns the account with the most files.
func (q *queue) largest() (account string, files int) {
	for a, set := range q.accounts {
		if len(set) > files {
			account, files = a, len(set)
		}
	}
	return account, files
}

// drop forgets the files of an account.
func (q *queue) drop(account string) {
	for p := range q.accounts[account] {
		q.files--
		q.bytes -= len(p) + entryOverhead
	}
	delete(q.accounts, account)
	q.order = slices.DeleteFunc(q.order, func(a string) bool { return a == account })
}
