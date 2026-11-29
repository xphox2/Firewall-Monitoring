package handlers

import (
	"context"
	"fmt"
	"log"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"firewall-mon/internal/database"
)

// AdvanceIPSecDeploys is the background half of the IPSec deploy saga.
//
// WHY it exists: a deploy only moved forward (deploying → degraded → up/down,
// or the automatic rollback after a partial failure) while somebody polled
// GET …/deploy. Close the progress view mid-deploy — or deploy from a console
// that never polled — and the tunnel sat at `deploying` forever: its SA was
// never verified, a failed end was never compensated, and the row blocked
// edit, delete and redeploy.
//
// The API primary calls this every 15 s, right after the rollback reconciler,
// from the SAME goroutine. Every deploy write is guarded on the status AND on
// the record it was computed from (TransitionIPSecDeployIfUnchanged), so a
// writer that keeps the status — the UUID banking, the discover POST and
// merge, the bulk-orphan discovery, recheck — is never overwritten by a stale
// blob: the stale writer loses and re-reads. Running serially with the
// banking still saves those lost races.
//
// It applies the SAME rules as the poll (advanceIPSecDeploy) — including the
// age guard: neither starts an automatic rollback of a failure older than
// ipsecAutoRollbackMaxAge.
//
// A degraded tunnel whose SA stays inconclusive never settles by design (a
// guessed up/down is worse than an honest degraded), so it would be re-read
// every tick forever. Once an evaluation of it changed nothing and had no
// probe in flight, it rests for ipsecDegradedIdleRecheck — unless its row
// changes (a recheck replacing the SA probes), which wakes it on the next
// tick. The rest is keyed on the row's updated_at, read without loading the
// tunnel, so it holds even when another API instance served the recheck. Any
// write to the row moves that stamp (banking, a discovery merge), so the
// back-off holds only while the row is untouched — erring towards reading.
func AdvanceIPSecDeploys(ctx context.Context, db database.Store) {
	stamps, err := db.ListIPSecTunnelStampsByStatus(ipsecAdvanceStatuses)
	if err != nil {
		ipsecAdvanceLog.report(0, "listing the tunnels to advance failed: "+err.Error())
		return
	}
	ipsecAdvanceLog.clear(0)
	ids := make([]uint, 0, len(stamps))
	for id := range stamps {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	now := ipsecAdvanceNow()
	live := make(map[uint]bool, len(ids))
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		live[id] = true
		if ipsecAdvanceIdle.resting(id, now, stamps[id]) {
			continue
		}
		status, saPending, transitioned, ok := advanceOneIPSecTunnel(db, id)
		if ok && status == ipsecStatusDegraded && !saPending && !transitioned {
			ipsecAdvanceIdle.rest(id, now.Add(ipsecDegradedIdleRecheck), stamps[id])
		} else {
			ipsecAdvanceIdle.wake(id)
		}
	}
	ipsecAdvanceLog.forgetExcept(live)
	ipsecAdvanceIdle.forgetExcept(live)
}

// ipsecDegradedIdleRecheck is how often an inconclusive degraded tunnel is
// re-read.
const ipsecDegradedIdleRecheck = time.Minute

// ipsecAdvanceNow is the advancer's clock; a variable so a test can move it.
var ipsecAdvanceNow = time.Now

// ipsecIdleSet remembers the degraded tunnels resting until a given time,
// and the row stamp the rest was decided on.
type ipsecIdleSet struct {
	mu    sync.Mutex
	until map[uint]ipsecRest
}

type ipsecRest struct {
	until time.Time
	stamp time.Time
}

var ipsecAdvanceIdle = &ipsecIdleSet{until: map[uint]ipsecRest{}}

// resting reports whether id is still resting: its rest has not run out AND
// its row has not changed since the rest was decided.
func (s *ipsecIdleSet) resting(id uint, now, stamp time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.until[id]
	return ok && now.Before(r.until) && r.stamp.Equal(stamp)
}

func (s *ipsecIdleSet) rest(id uint, until, stamp time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.until[id] = ipsecRest{until: until, stamp: stamp}
}

func (s *ipsecIdleSet) wake(id uint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.until, id)
}

func (s *ipsecIdleSet) forgetExcept(live map[uint]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.until {
		if !live[id] {
			delete(s.until, id)
		}
	}
}

// ipsecAdvanceStatuses are the states the deploy saga leaves only when
// something evaluates it. rolling_back belongs to the rollback reconciler.
var ipsecAdvanceStatuses = []string{ipsecStatusDeploying, ipsecStatusDegraded}

// ipsecAdvanceTunnel is the evaluation the advancer runs. It is a variable so
// a test can prove that one tunnel that panics does not stop the others.
var ipsecAdvanceTunnel = advanceIPSecDeploy

// advanceOneIPSecTunnel advances one tunnel. A panic is recovered HERE, per
// tunnel: logging.SafeGo recovers the goroutine but does not restart its loop,
// so one tunnel whose stored intent or device document trips a vendor parser
// would otherwise stop the deploy advancer AND the rollback reconciler that
// shares its goroutine.
//
// It reports the frame's status and SA flag; ok is false when the evaluation
// failed or panicked.
func advanceOneIPSecTunnel(db database.Store, id uint) (status string, saPending, transitioned, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
			if ipsecAdvanceLog.report(id, fmt.Sprintf("panic: %v", r)) {
				log.Printf("ipsec-deploy-advancer: tunnel %d: stack:\n%s", id, debug.Stack())
			}
		}
	}()
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		ipsecAdvanceLog.report(id, "loading the tunnel failed: "+err.Error())
		return "", false, false, false
	}
	from := m.Status
	frame, transitioned, aerr := ipsecAdvanceTunnel(db, m, advanceOpts{})
	if aerr != nil {
		ipsecAdvanceLog.report(id, aerr.Error())
		return "", false, false, false
	}
	ipsecAdvanceLog.clear(id)
	status, _ = frame["status"].(string)
	saPending, _ = frame["sa_pending"].(bool)
	if transitioned {
		log.Printf("ipsec-deploy-advancer: tunnel %d (%s): %s → %v — %v", id, m.Name, from, frame["status"], frame["note"])
	}
	return status, saPending, transitioned, true
}

// ipsecAdvanceErrLog dedupes the advancer's error lines.
//
// WHY: a tunnel whose deploy record cannot be read fails the same way every
// 15 s for as long as it stays in its state. One line per distinct error is
// the signal; the same line four times a minute buries it.
type ipsecAdvanceErrLog struct {
	mu   sync.Mutex
	last map[uint]string // tunnel id (0 = the listing itself) → last logged error
}

var ipsecAdvanceLog = &ipsecAdvanceErrLog{last: map[uint]string{}}

// report logs msg unless it is the error already logged for id. It returns
// whether the line was written.
func (l *ipsecAdvanceErrLog) report(id uint, msg string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last[id] == msg {
		return false
	}
	l.last[id] = msg
	if id == 0 {
		log.Printf("ipsec-deploy-advancer: %s", msg)
	} else {
		log.Printf("ipsec-deploy-advancer: tunnel %d: %s", id, msg)
	}
	return true
}

// clear forgets id's last error after it advanced cleanly, so a recurrence is
// logged again.
func (l *ipsecAdvanceErrLog) clear(id uint) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.last, id)
}

// forgetExcept drops the entries of tunnels that left the advanced statuses.
func (l *ipsecAdvanceErrLog) forgetExcept(live map[uint]bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id := range l.last {
		if id != 0 && !live[id] {
			delete(l.last, id)
		}
	}
}
