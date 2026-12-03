package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
)

// applyROS changes /user ssh-keys on a RouterOS host. There are no files to
// back up, so the order does the safety work:
//
//  1. add the new keys, then log in afresh with verify_identity; if that
//     fails, remove them again: nothing old has been touched yet;
//  2. only then remove the old keys, and log in again; if that fails, put
//     back every removed key whose text keyreaper knows (registry) and
//     remove the added ones.
//
// The journal is saved before each step, for "keyreaper rollback".
func (a *app) applyROS(ctx context.Context, hp hostPlan, ts string) string {
	cur, err := remote.FetchRouterOS(ctx, hp.r)
	if err != nil {
		return "re-read failed: " + err.Error()
	}
	now := map[string]remote.ROSKey{}
	for _, k := range cur.ROSKeys {
		now[k.ID] = k
	}
	for _, rp := range hp.ros {
		for _, i := range rp.plan.Remove {
			if k := rp.keys[i]; now[k.ID] != k {
				return remote.ROSKeysPath + " changed since scan, re-run plan"
			}
		}
	}

	j := &state.Journal{Host: hp.host, Time: ts, Platform: remote.RouterOS}
	undo := func(why string) string {
		if errs := rosUndo(context.WithoutCancel(ctx), hp.r, j); len(errs) > 0 {
			return why + "; ROLLBACK INCOMPLETE, fix by hand: " + strings.Join(errs, "; ")
		}
		return why + "; rolled back"
	}

	for _, rp := range hp.ros {
		for _, line := range rp.plan.Add {
			k, err := remote.ROSAdd(ctx, hp.r, rp.user, line)
			if err != nil {
				return undo(fmt.Sprintf("adding a key for %s failed: %v", rp.user, err))
			}
			pk := k.Key()
			j.Added = append(j.Added, state.KeyEntry{ID: k.ID, User: rp.user, FP: pk.SHA256(), Label: pk.Label(), Line: line})
			if err := state.SaveJournal(j); err != nil {
				return undo("cannot save journal: " + err.Error())
			}
		}
	}
	if len(j.Added) > 0 {
		if err := hp.r.VerifyFresh(ctx); err != nil {
			return undo(fmt.Sprintf("login test with the new keys failed (%v), nothing was removed", err))
		}
	}

	var ids []string
	for _, rp := range hp.ros {
		for _, i := range rp.plan.Remove {
			k := rp.keys[i]
			pk := k.Key()
			j.Removed = append(j.Removed, state.KeyEntry{ID: k.ID, User: k.User, FP: pk.SHA256(), Label: pk.Label(), Line: a.rosKeyLine(k)})
			ids = append(ids, k.ID)
		}
	}
	if err := state.SaveJournal(j); err != nil {
		return undo("cannot save journal: " + err.Error())
	}
	if err := remote.ROSRemove(ctx, hp.r, ids...); err != nil {
		return undo("removing keys failed: " + err.Error())
	}
	if err := hp.r.VerifyFresh(ctx); err != nil {
		return undo(fmt.Sprintf("login test failed (%v)", err))
	}
	return fmt.Sprintf("ok, %d keys added, %d removed in %s", len(j.Added), len(j.Removed), remote.ROSKeysPath)
}

// rosKeyLine is the text of a RouterOS key, needed to put it back: from
// the device if it shows it, else from the registry. "" if unknown.
func (a *app) rosKeyLine(k remote.ROSKey) string {
	if k.Line != "" {
		return k.Line
	}
	if a.reg == nil {
		return ""
	}
	if e := a.reg.Lookup(k.Key()); e != nil && e.Key != nil {
		line := e.Key.Marshal()
		if c := strings.Join(strings.Fields(k.Owner), "_"); c != "" {
			line += " " + c
		}
		return line
	}
	return ""
}

// rosUndo reverts what journal j did on a RouterOS host: puts the removed
// keys back first (so a user is never left without its keys), then
// removes the added ones. Entries already in the wanted state are skipped,
// so it is safe to run after a partial apply or twice.
func rosUndo(ctx context.Context, r remote.Runner, j *state.Journal) []string {
	cur, err := remote.FetchRouterOS(ctx, r)
	if err != nil {
		return []string{"re-read failed: " + err.Error()}
	}
	present := map[string]bool{} // by id and by user+fingerprint
	for _, k := range cur.ROSKeys {
		present[k.ID] = true
		if fp := k.Key().SHA256(); fp != "" {
			present[k.User+" "+fp] = true
		}
	}
	has := func(e state.KeyEntry) bool {
		if e.FP != "" {
			return present[e.User+" "+e.FP]
		}
		return present[e.ID]
	}
	var errs []string
	for _, e := range j.Removed {
		if has(e) {
			continue
		}
		if e.Line == "" {
			errs = append(errs, fmt.Sprintf("%s's %s %s cannot be put back: keyreaper never saw the key itself (add it to registry.keys)", e.User, e.Label, e.FP))
			continue
		}
		if _, err := remote.ROSAdd(ctx, r, e.User, e.Line); err != nil {
			errs = append(errs, fmt.Sprintf("put back %s's %s: %v", e.User, e.FP, err))
		}
	}
	var ids []string
	for _, e := range j.Added {
		if present[e.ID] {
			ids = append(ids, e.ID)
		}
	}
	if err := remote.ROSRemove(ctx, r, ids...); err != nil {
		errs = append(errs, "remove added keys: "+err.Error())
	}
	return errs
}
