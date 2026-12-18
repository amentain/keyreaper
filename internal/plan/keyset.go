package plan

import "github.com/amentain/keyreaper/internal/sshkey"

// SetPlan is the plan for a key store that holds bare keys rather than an
// authorized_keys file (RouterOS /user ssh-keys): no options, no comments
// to keep, and keys are removed and added one by one.
type SetPlan struct {
	Remove   []int    // indexes into the keys given to Set
	Add      []string // "<type> <base64> [comment]" lines to add
	AddFPs   []string // fingerprints of Add, same order
	Changes  []Change
	Unknown  []Change // as in FilePlan
	Warnings []string
}

func (p SetPlan) Changed() bool { return len(p.Remove)+len(p.Add) > 0 }

// Set plans one user's key set, without the allowlist.
func (r *Rules) Set(keys []*sshkey.Key) SetPlan { return r.SetIn(keys, Env{}) }

// SetIn plans one user's key set in env. A key known by neither blob nor
// fingerprint can only be matched by type rules.
func (r *Rules) SetIn(keys []*sshkey.Key, env Env) SetPlan {
	var p SetPlan
	actions := make([]Action, len(keys))
	details := make([]string, len(keys))
	surviving := map[string]bool{}
	for i, k := range keys {
		actions[i], details[i] = r.ClassifyIn(sshkey.Line{Key: k}, env)
		if actions[i] != Reap && actions[i] != Replace && k.SHA256() != "" {
			surviving[k.SHA256()] = true
		}
	}
	added := map[string]bool{}
	for i, k := range keys {
		switch actions[i] {
		case Replace:
			p.Remove = append(p.Remove, i)
			p.Changes = append(p.Changes, Change{Replace, i + 1, k.SHA256(), k.Label(), r.name(k), "rule " + details[i]})
			rr := r.replaceByName(details[i])
			for j, nk := range rr.newKeys {
				fp := nk.SHA256()
				if surviving[fp] || added[fp] {
					continue
				}
				added[fp] = true
				p.Add = append(p.Add, rr.newLines[j])
				p.AddFPs = append(p.AddFPs, fp)
				p.Changes = append(p.Changes, Change{Add, 0, fp, nk.Label(), r.name(nk), "rule " + rr.name})
			}
		case Reap:
			p.Remove = append(p.Remove, i)
			p.Changes = append(p.Changes, Change{Reap, i + 1, k.SHA256(), k.Label(), r.name(k), details[i]})
		case Unknown:
			p.Unknown = append(p.Unknown, Change{Unknown, i + 1, k.SHA256(), k.Label(), "?", k.Comment})
		}
	}
	return p
}
