package apitoken

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// RevocationCap is how many per-key revocation entries one subject may hold.
// A self-service revoke of a new key past it is refused with
// ErrRevocationLimit; a repeat of a key already counted never is. The
// subject-wide key (RevokeSubject) is not counted. See
// kdex-tech/host-manager#261.
const RevocationCap = 256

// revocationSetMax bounds a subject's counter set. A revoke-any (RevokeAny)
// is counted but never refused, so without it the set would grow without
// bound; past it a revoke-any is still recorded, only not counted, and so
// not compacted by a revoke-all.
const revocationSetMax = 4 * RevocationCap

// ErrRevocationLimit refuses a self-service revoke of a new key, and a mint,
// for a subject at RevocationCap. The count goes down only when entries
// expire (RevocationTTL) or a revoke-all compacts them, not on a retry.
var ErrRevocationLimit = errors.New("the subject holds as many per-key revocations as this host allows")

// errRevocationSetContended is updateRevocationSet's answer when the set's
// latest expiry kept moving under it.
var errRevocationSetContended = errors.New("revocation count: the set kept changing under contention")

// revocationCountPrefix namespaces the counter keys. A jti is bare hex and a
// subject revocation starts "sub:", so neither collides with one.
const revocationCountPrefix = "revcount:"

// revocationCountKey is the key of sub's counter: a set of the per-key
// revocations made for sub (revocationSet), in the revocation class beside
// the entries it counts, so it survives host generations and the in-memory
// backend never evicts it.
func revocationCountKey(sub string) string {
	hash := sha256.Sum256([]byte(sub))
	return revocationCountPrefix + hex.EncodeToString(hash[:])
}

// RevokeOption changes how a per-key revocation is counted.
type RevokeOption func(*revokeOptions)

type revokeOptions struct {
	uncapped bool
}

// RevokeAny marks a revocation made for another subject (revoke-any): it is
// recorded in that subject's set, so a revoke-all compacts it, but it is
// never refused at RevocationCap.
func RevokeAny() RevokeOption {
	return func(o *revokeOptions) { o.uncapped = true }
}

// revocationPair is one per-key revocation in a subject's set: the jti it
// stored, the time it stored and when it expires, in Unix nanoseconds.
type revocationPair struct {
	id  [sha256.Size]byte
	at  int64
	exp int64
}

// revocationPairBytes is a pair's encoded size: the jti's 32 bytes and two
// 8-byte times.
const revocationPairBytes = sha256.Size + 8 + 8

// revocationID is a jti's 32 bytes. Every jti is GenerateJTI's sha256 hex;
// anything else is hashed, which still names it uniquely.
func revocationID(jti string) [sha256.Size]byte {
	var id [sha256.Size]byte
	if b, err := hex.DecodeString(jti); err == nil && len(b) == len(id) {
		copy(id[:], b)
		return id
	}
	return sha256.Sum256([]byte(jti))
}

func newRevocationPair(jti string, at, exp time.Time) revocationPair {
	return revocationPair{id: revocationID(jti), at: at.UnixNano(), exp: exp.UnixNano()}
}

// jti is the pair's revocation-store key.
func (p revocationPair) jti() string {
	return hex.EncodeToString(p.id[:])
}

// revocationSet is the value of a counter key: fixed-size pairs, base64.
type revocationSet []revocationPair

func (s revocationSet) encode() string {
	buf := make([]byte, 0, len(s)*revocationPairBytes)
	for _, p := range s {
		buf = append(buf, p.id[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(p.at))
		buf = binary.BigEndian.AppendUint64(buf, uint64(p.exp))
	}
	return base64.RawStdEncoding.EncodeToString(buf)
}

// decodeRevocationSet reads a counter's value. One that cannot be read
// counts as empty: the counter bounds storage, and refusing every revoke of
// the subject over a bad value would be worse than an undercount.
func decodeRevocationSet(value string) revocationSet {
	buf, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(buf)%revocationPairBytes != 0 {
		return nil
	}
	set := make(revocationSet, 0, len(buf)/revocationPairBytes)
	for rec := range slices.Chunk(buf, revocationPairBytes) {
		var p revocationPair
		copy(p.id[:], rec)
		p.at = int64(binary.BigEndian.Uint64(rec[sha256.Size:]))
		p.exp = int64(binary.BigEndian.Uint64(rec[sha256.Size+8:]))
		set = append(set, p)
	}
	return set
}

// live is s without the pairs that have expired at now.
func (s revocationSet) live(now int64) revocationSet {
	return slices.DeleteFunc(s, func(p revocationPair) bool { return p.exp <= now })
}

// latest is the latest expiry in s, zero when s is empty.
func (s revocationSet) latest() int64 {
	var latest int64
	for _, p := range s {
		latest = max(latest, p.exp)
	}
	return latest
}

// revocationSetAttempts bounds updateRevocationSet's runs when the latest
// expiry it guessed was wrong.
const revocationSetAttempts = 4

// updateRevocationSet rewrites sub's counter with what mutate returns for its
// live pairs (expired ones are pruned on every write), through the cache's
// atomic Update, with the key's ttl at the latest expiry it holds. Update
// takes the ttl before it runs mutate, so guess is the expected latest
// expiry; a miss runs again with the right one.
func (tm *TokenManager) updateRevocationSet(ctx context.Context, sub string, guess int64, mutate func(revocationSet) (revocationSet, bool)) error {
	key := revocationCountKey(sub)
	deadline := guess
	for range revocationSetAttempts {
		now := time.Now().UnixNano()
		var stale bool
		var need int64
		_, err := tm.revocationCache.Update(ctx, key, func(current string, _ bool) (string, bool) {
			stale = false
			next, write := mutate(decodeRevocationSet(current).live(now))
			if !write {
				return "", false
			}
			if latest := next.latest(); latest != deadline {
				stale, need = true, latest
				return "", false
			}
			return next.encode(), true
		}, cache.WithTTL(max(time.Duration(deadline-now), time.Millisecond)))
		if err != nil || !stale {
			return err
		}
		deadline = need
	}
	return errRevocationSetContended
}

// countRevocation records the revocation of jti at `at`, expiring at exp, in
// sub's set. A key already in the set is refreshed, never counted twice. A
// new key past RevocationCap is refused with ErrRevocationLimit, unless the
// revocation is uncapped (RevokeAny).
func (tm *TokenManager) countRevocation(ctx context.Context, sub, jti string, at, exp time.Time, o revokeOptions) error {
	pair := newRevocationPair(jti, at, exp)
	var refused, uncounted bool
	err := tm.updateRevocationSet(ctx, sub, pair.exp, func(set revocationSet) (revocationSet, bool) {
		refused, uncounted = false, false
		if i := slices.IndexFunc(set, func(p revocationPair) bool { return p.id == pair.id }); i >= 0 {
			set[i].at = max(set[i].at, pair.at)
			set[i].exp = max(set[i].exp, pair.exp)
			return set, true
		}
		switch {
		case len(set) >= RevocationCap && !o.uncapped:
			refused = true
			return nil, false
		case len(set) >= revocationSetMax:
			uncounted = true
			return nil, false
		}
		return append(set, pair), true
	})
	switch {
	case err != nil:
		return fmt.Errorf("failed to count the revocation: %w", err)
	case refused:
		return ErrRevocationLimit
	case uncounted:
		logf.FromContext(ctx).Info("a revoke-any revocation is recorded but not counted: the subject's revocation set is full",
			"max", revocationSetMax)
	}
	return nil
}

// revocationCount is how many live per-key revocations sub's set holds.
func (tm *TokenManager) revocationCount(ctx context.Context, sub string) (int, error) {
	current, found, _, err := tm.revocationCache.Get(ctx, revocationCountKey(sub))
	if err != nil {
		return 0, fmt.Errorf("failed to read the revocation count: %w", err)
	}
	if !found {
		return 0, nil
	}
	return len(decodeRevocationSet(current).live(time.Now().UnixNano())), nil
}

// refuseMintAtRevocationCap refuses, with ErrRevocationLimit, a mint for a
// subject AT RevocationCap. The headroom is the point: a client that drops a
// key it was just handed (eum's mint-failure cleanup) can always revoke it,
// since a mint succeeds only below the cap. A count that cannot be read fails
// the mint. mintKey's callers take no context, so the read runs on
// context.Background(), bounded by the store client's own timeouts.
func (tm *TokenManager) refuseMintAtRevocationCap(sub string) error {
	if tm.revocationCache == nil {
		return nil
	}
	count, err := tm.revocationCount(context.Background(), sub)
	if err != nil {
		return err
	}
	if count >= RevocationCap {
		return ErrRevocationLimit
	}
	return nil
}

// compactRevocations deletes sub's per-key revocations that a subject-wide
// revocation stored at cutoff supersedes, and drops them from sub's set.
//
// An entry stored at or before cutoff, or with no readable time, is
// superseded: revoked() reads the subject key with the same
// issuedNoLaterThan rule, and a token issued at or before its entry's time
// was issued at or before cutoff. An entry stored after cutoff revokes
// tokens the subject key does not, and is kept.
//
// Each entry is expired through its own atomic Update, which writes only
// when the entry it reads is superseded, so a concurrent re-revoke (a newer
// time) is never deleted. The set then drops a pair only when its entry was
// found superseded or gone AND the pair's own time is at or before cutoff,
// so a pair a concurrent revoke added or refreshed after cutoff stays. The
// one residue: a revoke that took its time before cutoff but lands after
// the snapshot can leave a superseded entry uncounted.
func (tm *TokenManager) compactRevocations(ctx context.Context, sub string, cutoff time.Time) error {
	current, found, _, err := tm.revocationCache.Get(ctx, revocationCountKey(sub))
	if err != nil || !found {
		return err
	}
	snapshot := decodeRevocationSet(current).live(time.Now().UnixNano())

	gone := make(map[[sha256.Size]byte]bool, len(snapshot))
	for _, p := range snapshot {
		superseded, err := tm.expireSupersededRevocation(ctx, p.jti(), cutoff)
		if err != nil {
			return err
		}
		if superseded {
			gone[p.id] = true
		}
	}
	if len(gone) == 0 {
		return nil
	}

	drop := func(set revocationSet) (revocationSet, bool) {
		return slices.DeleteFunc(set, func(p revocationPair) bool {
			return gone[p.id] && p.at <= cutoff.UnixNano()
		}), true
	}
	guess, _ := drop(slices.Clone(snapshot))
	return tm.updateRevocationSet(ctx, sub, guess.latest(), drop)
}

// expireSupersededRevocation expires jti's entry at once when a subject-wide
// revocation at cutoff supersedes it, and reports whether the entry is
// superseded or already gone. The cache has no conditional delete, so the
// entry is rewritten through Update with the shortest ttl: the write lands
// only if the entry still holds what was read.
func (tm *TokenManager) expireSupersededRevocation(ctx context.Context, jti string, cutoff time.Time) (bool, error) {
	var superseded bool
	_, err := tm.revocationCache.Update(ctx, jti, func(stored string, found bool) (string, bool) {
		if !found {
			superseded = true
			return "", false
		}
		if at, perr := time.Parse(time.RFC3339Nano, stored); perr == nil && at.After(cutoff) {
			superseded = false
			return "", false
		}
		superseded = true
		return stored, true
	}, cache.WithTTL(time.Millisecond))
	return superseded, err
}
