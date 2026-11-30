package database

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"firewall-mon/internal/models"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Ends of VPN evidence: telling a DELETED tunnel apart from one that merely was
// not reported this cycle.
//
// Before relay schema v7 the server had no way to know a tunnel was gone: the
// collector sends nothing for zero tunnels and nothing for a failed poll, so a
// deleted tunnel just stopped being reported and aged out of the 3 h evidence
// horizon (VPNEvidenceGrace) — drawn on the map, counted on the dashboard and
// holding its VPN_TUNNEL_DOWN alert open the whole time.
//
// Two facts now end a tunnel's evidence early:
//
//  1. A TOMBSTONE — Firewall-Mon rolled the tunnel back itself. Written in the
//     same transaction as the rolled_back transition (transitionIPSecDeploy),
//     cleared when the tunnel is deployed again.
//  2. An INVENTORY — a collector writer's complete listing of a device's ipsec
//     tunnels. Only the two CONFIG-LEVEL listings send one: the FortiGate SNMP
//     base table (fgVpnTunTable lists a static tunnel whether or not it is up)
//     and the FortiGate SSH config read. Session listings (dial-up, SSL-VPN,
//     OPNsense API, IF-MIB) send none — a disconnected peer is not a deleted
//     tunnel — and keep the horizon.
//
// One more fact ends a FortiGate DIAL-UP SESSION row (not a tunnel): the SNMP
// inventory is sent on every successful poll, stamped with the same poll time
// as that poll's rows, and the dial-up table is walked in the same poll. A
// dial-up instance row older than the device's last TWO SNMP listings was
// absent from both polls — the peer disconnected. Such a row is no longer
// current state and leaves the readers (dialupSessionEnded). It is NOT a drop:
// the tunnel was not deleted, so it never reaches the removed set or alert
// resolution. Before this, the collector's hardcoded "up" for a session row
// was served for the whole 3 h horizon after the peer left — a dropped
// provisioned dial-up tunnel stayed green on the map and its connection edge,
// and a departed road-warrior kept counting as "connected".
//
// An inventory only ever drops rows of its OWN writer (vpn_status.source), and
// only once the tunnel is missing from two consecutive listings. Rows from
// collectors before v7 carry no source and keep the horizon.

const (
	// VPNDropTombstone: Firewall-Mon rolled the tunnel back.
	VPNDropTombstone = "tombstone"
	// VPNDropRemovedFromConfig: the device's own complete listing no longer has it.
	VPNDropRemovedFromConfig = "removed_from_config"

	// VPNSourceSNMP and VPNSourceSSHConfig are the two collector writers that
	// tag their rows and send inventories.
	VPNSourceSNMP      = "snmp"
	VPNSourceSSHConfig = "ssh_config"

	// vpnInventoryEmptyDebounce is how long two EMPTY listings must persist
	// before they drop anything: an SNMP agent restart, an HA failover or a
	// view change can return a successful but empty base-table walk.
	vpnInventoryEmptyDebounce = 10 * time.Minute
)

// ValidVPNSource reports whether s is a collector writer tag.
func ValidVPNSource(s string) bool { return s == VPNSourceSNMP || s == VPNSourceSSHConfig }

// VPNDrop is a tunnel whose evidence ended early, and why.
type VPNDrop struct {
	DeviceID   uint
	TunnelName string
	Reason     string
}

// migrateVPNStatusSource (v85) adds vpn_status.source. A constant-default
// column is metadata-only on PostgreSQL 11+ (no rewrite, fast even if the table
// is partitioned) — the v52 system_status.source precedent. The baseline
// AutoMigrate (v1) already ran on existing installs and never adds it.
func (d *Database) migrateVPNStatusSource() error {
	if !d.dialect.IsPostgres() {
		return d.db.AutoMigrate(&models.VPNStatus{})
	}
	if err := d.execMaintenanceDDL(`ALTER TABLE vpn_status ADD COLUMN IF NOT EXISTS source varchar(16) NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("migrate v85 add vpn_status.source: %w", err)
	}
	log.Printf("migrate v85 vpn_status.source: ensured column exists (varchar(16) not null default '')")
	return nil
}

// migrateVPNInventoriesTombstones (v86) creates vpn_inventories and
// vpn_tunnel_tombstones. Small, unpartitioned, AutoMigrate is idempotent — the
// v65 device_purge_jobs precedent.
func (d *Database) migrateVPNInventoriesTombstones() error {
	return d.db.AutoMigrate(&models.VPNInventory{}, &models.VPNTunnelTombstone{})
}

// migrateVPNInventoryLastListed (v87) adds listed_at / listed_tunnels — the
// most recent non-empty listing — and backfills them from whichever stored
// snapshot is non-empty (current first, then prev). Only rows still NULL are
// touched, so a re-run is a no-op. A prev snapshot counts only when it really
// exists: a first insert leaves prev_tunnels empty and prev_taken_at NULL, and an
// empty-but-set listed_tunnels would let the reader drop without proof.
func (d *Database) migrateVPNInventoryLastListed() error {
	if d.dialect.IsPostgres() {
		for _, ddl := range []string{
			`ALTER TABLE vpn_inventories ADD COLUMN IF NOT EXISTS listed_at timestamptz`,
			`ALTER TABLE vpn_inventories ADD COLUMN IF NOT EXISTS listed_tunnels text`,
		} {
			if err := d.execMaintenanceDDL(ddl); err != nil {
				return fmt.Errorf("migrate v87 %q: %w", ddl, err)
			}
		}
	} else if err := d.db.AutoMigrate(&models.VPNInventory{}); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE vpn_inventories SET listed_at = taken_at, listed_tunnels = tunnels
		  WHERE listed_at IS NULL AND tunnels IS NOT NULL AND tunnels NOT IN ('', '[]')`,
		`UPDATE vpn_inventories SET listed_at = prev_taken_at, listed_tunnels = prev_tunnels
		  WHERE listed_at IS NULL AND prev_taken_at IS NOT NULL
		    AND prev_tunnels IS NOT NULL AND prev_tunnels NOT IN ('', '[]')`,
	} {
		res := d.db.Exec(q)
		if res.Error != nil {
			return fmt.Errorf("migrate v87 backfill: %w", res.Error)
		}
		log.Printf("migrate v87 vpn_inventories last listing: backfilled %d row(s)", res.RowsAffected)
	}
	return nil
}

// SaveVPNInventory stores a collector writer's listing for one device.
//
// The previous snapshot is rotated into prev_*; a listing no newer than the
// stored one is ignored (a replayed or overlapping send), so stored state only
// moves forward. tunnels must be non-nil: nil is not "empty" (the handler
// rejects it before it gets here).
func (d *Database) SaveVPNInventory(deviceID uint, source string, takenAt time.Time, tunnels []string, now time.Time) error {
	if tunnels == nil {
		return fmt.Errorf("vpn inventory: nil tunnel list")
	}
	// PostgreSQL stores microseconds. Compared at nanosecond precision, a
	// replayed identical listing would read as NEWER than its own stored copy
	// (the stored value lost its nanoseconds) and rotate into prev_* — two
	// "consecutive" listings out of one, defeating the debounce. Truncate
	// before comparing and before storing, so both sides agree on every
	// dialect.
	takenAt = takenAt.Truncate(time.Microsecond)
	now = now.Truncate(time.Microsecond)
	blob, err := json.Marshal(tunnels)
	if err != nil {
		return err
	}
	return d.db.Transaction(func(tx *gorm.DB) error {
		var cur models.VPNInventory
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("device_id = ? AND source = ?", deviceID, source).Take(&cur).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			row := models.VPNInventory{DeviceID: deviceID, Source: source, TakenAt: takenAt, Tunnels: string(blob), ReceivedAt: now}
			if len(tunnels) == 0 {
				// No stored listing to compare with: debounce from now.
				t := now
				row.EmptySince = &t
			} else {
				t := takenAt
				row.ListedAt, row.ListedTunnels = &t, string(blob)
			}
			// A concurrent first insert loses the unique index; the next
			// cycle's listing rotates normally.
			return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error
		}
		if err != nil {
			return err
		}
		if !takenAt.After(cur.TakenAt) {
			return nil // older or equal: replay / overlapping poll
		}
		prevAt := cur.TakenAt
		fields := map[string]interface{}{
			"taken_at":      takenAt,
			"tunnels":       string(blob),
			"prev_taken_at": prevAt,
			"prev_tunnels":  cur.Tunnels,
			"received_at":   now,
		}
		// empty_since marks when the listing turned empty; it keeps its first
		// value across further empty listings and clears on a non-empty one.
		// listed_* follows only non-empty listings, so it survives the run of
		// empties that the debounce is waiting out.
		switch {
		case len(tunnels) > 0:
			fields["empty_since"] = nil
			fields["listed_at"] = takenAt
			fields["listed_tunnels"] = string(blob)
		case cur.EmptySince == nil:
			fields["empty_since"] = now
		}
		return tx.Model(&models.VPNInventory{}).Where("id = ?", cur.ID).Updates(fields).Error
	})
}

// writeIPSecTombstonesTx is the in-transaction hook of transitionIPSecDeploy —
// its ONLY caller (a guardrail test pins that, alongside the deploy_json
// one-writer rule). Running inside the guarded transition is what makes the
// tombstone exactly as durable as the status it describes: a rolled_back that
// commits always has its tombstones, one that loses the guard never does.
//
//   - rolled_back: one tombstone per end device, phase1_name = the tunnel's
//     name, with the tunnel's selectors so its unnamed dial-up rows match too.
//     Selectors are stored, not re-read, because a rolled_back tunnel's intent
//     can be edited afterwards.
//   - deploying: the tunnel is going back onto its devices — clear them. (The
//     prior status is gone after the UPDATE; clearing on every deploy start is
//     harmless, since a draft has none.)
func writeIPSecTombstonesTx(tx *gorm.DB, id uint, toStatus string, now time.Time) error {
	if toStatus != IPSecRollbackStatusRolledBack && toStatus != IPSecDeployStatusDeploying {
		return nil
	}
	var m models.IPSecTunnel
	if err := tx.Select("id", "name", "a_device_id", "b_device_id", "intent_json").Take(&m, id).Error; err != nil {
		return err
	}
	if m.Name == "" {
		return nil
	}
	ends := make([]uint, 0, 2)
	for _, dev := range []uint{m.ADeviceID, m.BDeviceID} {
		if dev != 0 {
			ends = append(ends, dev)
		}
	}
	if len(ends) == 0 {
		return nil
	}
	if toStatus == IPSecDeployStatusDeploying {
		return tx.Where("device_id IN ? AND phase1_name = ?", ends, m.Name).Delete(&models.VPNTunnelTombstone{}).Error
	}
	pair := provisionedPairFromModel(&m)
	sel, err := json.Marshal(pair)
	if err != nil {
		return err
	}
	for _, dev := range ends {
		row := models.VPNTunnelTombstone{DeviceID: dev, Phase1Name: m.Name, Selectors: string(sel), RemovedAt: now}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "device_id"}, {Name: "phase1_name"}},
			DoUpdates: clause.AssignmentColumns([]string{"selectors", "removed_at"}),
		}).Create(&row).Error; err != nil {
			return err
		}
	}
	return nil
}

func decodeVPNNames(blob string) []string {
	if strings.TrimSpace(blob) == "" {
		return nil
	}
	var names []string
	if json.Unmarshal([]byte(blob), &names) != nil {
		return nil
	}
	return names
}

func vpnNameSet(blob string) map[string]bool {
	names := decodeVPNNames(blob)
	out := make(map[string]bool, len(names))
	for _, n := range names {
		// A blank name is never a tunnel (no row carries one): counting it
		// would make a malformed [""] listing read as non-empty.
		if strings.TrimSpace(n) == "" {
			continue
		}
		out[strings.ToLower(n)] = true
	}
	return out
}

type vpnInvKey struct {
	device uint
	source string
}

type vpnInvSnap struct {
	takenAt    time.Time
	names      map[string]bool
	prevAt     *time.Time
	prevNames  map[string]bool
	emptySince *time.Time
	// listedAt/listedNames: the most recent NON-EMPTY listing (collector
	// clock). Nil/empty when the source never listed anything.
	listedAt    *time.Time
	listedNames map[string]bool
	// receivedAt is when the SERVER stored the current listing — the one
	// clock that can be compared with a tombstone's removed_at.
	receivedAt time.Time
}

type vpnTomb struct {
	phase1    string // lower-cased
	removedAt time.Time
	pair      ProvisionedTunnelPair
	hasPair   bool
}

// vpnEvidence is everything the drop rules need, loaded once per read.
type vpnEvidence struct {
	inv   map[vpnInvKey]*vpnInvSnap
	tombs map[uint][]vpnTomb
	now   time.Time
	// live returns the currently provisioned pairs (lazy: only a tombstoned
	// device's dial-up rows ever need it). A lookup error is kept, and makes
	// liveCarries answer "yes" — keep the row — rather than drop a dial-up
	// row a live tunnel may well carry.
	live    func() (map[string]ProvisionedTunnelPair, error)
	liveMap map[string]ProvisionedTunnelPair
	liveErr error
	liveOK  bool
}

func (e *vpnEvidence) empty() bool { return e == nil || (len(e.inv) == 0 && len(e.tombs) == 0) }

// loadVPNEvidence reads the inventories and tombstones of the given devices
// (nil = every device). A read failure is logged and yields NO evidence: the
// readers then fall back to the horizon, which can show a deleted tunnel a
// while longer but can never hide a live one.
func (d *Database) loadVPNEvidence(deviceIDs []uint, now time.Time) *vpnEvidence {
	ev := &vpnEvidence{inv: map[vpnInvKey]*vpnInvSnap{}, tombs: map[uint][]vpnTomb{}, now: now}
	ev.live = func() (map[string]ProvisionedTunnelPair, error) {
		pairs, err := d.GetProvisionedTunnelPairs()
		if err != nil {
			log.Printf("vpn evidence: provisioned pairs (dial-up selector drops skipped this read): %v", err)
		}
		return pairs, err
	}
	var invs []models.VPNInventory
	q := d.db.Model(&models.VPNInventory{})
	if deviceIDs != nil {
		if len(deviceIDs) == 0 {
			return ev
		}
		q = q.Where("device_id IN ?", deviceIDs)
	}
	if err := q.Find(&invs).Error; err != nil {
		log.Printf("vpn evidence: inventories: %v", err)
		return &vpnEvidence{now: now}
	}
	for _, in := range invs {
		ev.inv[vpnInvKey{in.DeviceID, in.Source}] = &vpnInvSnap{
			takenAt: in.TakenAt, names: vpnNameSet(in.Tunnels),
			prevAt: in.PrevTakenAt, prevNames: vpnNameSet(in.PrevTunnels),
			emptySince: in.EmptySince, receivedAt: in.ReceivedAt,
			listedAt: in.ListedAt, listedNames: vpnNameSet(in.ListedTunnels),
		}
	}
	var tombs []models.VPNTunnelTombstone
	tq := d.db.Model(&models.VPNTunnelTombstone{})
	if deviceIDs != nil {
		tq = tq.Where("device_id IN ?", deviceIDs)
	}
	if err := tq.Find(&tombs).Error; err != nil {
		log.Printf("vpn evidence: tombstones: %v", err)
		return &vpnEvidence{now: now}
	}
	for _, t := range tombs {
		vt := vpnTomb{phase1: strings.ToLower(t.Phase1Name), removedAt: t.RemovedAt}
		if strings.TrimSpace(t.Selectors) != "" && json.Unmarshal([]byte(t.Selectors), &vt.pair) == nil {
			vt.hasPair = true
		}
		ev.tombs[t.DeviceID] = append(ev.tombs[t.DeviceID], vt)
	}
	return ev
}

// vpnEvidenceEnds applies the two early ends to rows that already passed
// withinVPNGrace, BEFORE mergeVPNWriters (the same placement the merge's
// config fallback depends on: a dropped state row lets a surviving config row
// carry the tunnel). It returns the rows kept and one VPNDrop per dropped row.
//
// Rule 1 (tombstone): a row on a tombstoned device reported no later than the
// tombstone, named for the tunnel (phase1_name, tunnel_name, or the OPNsense
// child "<name>:…"), from any source. An unnamed dial-up row (ipsec-dialup,
// "dialup-<ip>") matches by the tunnel's stored selectors, unless a LIVE
// provisioned tunnel on the device also carries it.
//
// Rule 2 (inventory, same source, debounced): an ipsec row tagged snmp or
// ssh_config whose tunnel is absent from BOTH stored listings of its own
// writer, both taken after the row. Two EMPTY listings additionally wait
// vpnInventoryEmptyDebounce.
//
// Rule 2b (sibling, bounded): an ssh_config row is also dropped when Rule 2
// dropped the snmp row s of the same tunnel AND phase1, the config row is no
// newer than s (the last SNMP sighting), and no SSH listing taken after s
// still lists the tunnel. Anchoring to s — which does not move — means one SSH
// read after SNMP lost the tunnel keeps it for as long as SSH keeps listing it.
func vpnEvidenceEnds(rows []models.VPNStatus, ev *vpnEvidence) ([]models.VPNStatus, []VPNDrop) {
	if ev.empty() || len(rows) == 0 {
		return rows, nil
	}
	type tkey struct {
		device uint
		name   string
	}
	dropped := make([]string, len(rows)) // reason per row, "" = kept
	ended := make([]bool, len(rows))     // a dial-up session that is over: not kept, not a drop
	lastSNMPDrop := map[tkey]models.VPNStatus{}
	for i := range rows {
		r := rows[i]
		if ev.dialupSessionEnded(r) {
			ended[i] = true
			continue
		}
		if ev.tombstoned(r) {
			dropped[i] = VPNDropTombstone
			continue
		}
		if ev.inventoryDrops(r) {
			dropped[i] = VPNDropRemovedFromConfig
			if r.Source == VPNSourceSNMP {
				k := tkey{r.DeviceID, strings.ToLower(r.TunnelName)}
				if prev, ok := lastSNMPDrop[k]; !ok || r.Timestamp.After(prev.Timestamp) {
					lastSNMPDrop[k] = r
				}
			}
		}
	}
	for i := range rows {
		c := rows[i]
		if dropped[i] != "" || c.Source != VPNSourceSSHConfig || c.TunnelType != "ipsec" {
			continue
		}
		s, ok := lastSNMPDrop[tkey{c.DeviceID, strings.ToLower(c.TunnelName)}]
		if !ok || !strings.EqualFold(s.Phase1Name, c.Phase1Name) || c.Timestamp.After(s.Timestamp) {
			continue
		}
		if ev.sshListsAfter(c.DeviceID, c.TunnelName, s.Timestamp) {
			continue
		}
		dropped[i] = VPNDropRemovedFromConfig
	}
	kept := rows[:0:0]
	var drops []VPNDrop
	for i := range rows {
		if ended[i] {
			continue
		}
		if dropped[i] == "" {
			kept = append(kept, rows[i])
			continue
		}
		drops = append(drops, VPNDrop{DeviceID: rows[i].DeviceID, TunnelName: rows[i].TunnelName, Reason: dropped[i]})
	}
	return kept, drops
}

func (e *vpnEvidence) tombstoned(r models.VPNStatus) bool {
	tombs := e.tombs[r.DeviceID]
	if len(tombs) == 0 {
		return false
	}
	name := strings.ToLower(r.TunnelName)
	p1 := strings.ToLower(r.Phase1Name)
	for _, t := range tombs {
		// Clock note: removed_at is the SERVER's clock, the row's timestamp the
		// collector's. A collector running AHEAD can stamp a pre-deletion row
		// after removed_at; that row then falls to Rule 2 or the horizon. A
		// collector running BEHIND can stamp a row reported after the rollback
		// before removed_at, which would hide a re-created tunnel; that is what
		// relistedAfter guards, comparing server time with server time. Old
		// collectors (no inventory) keep that exposure for the size of the skew.
		if r.Timestamp.After(t.removedAt) {
			continue
		}
		if (p1 != "" && p1 == t.phase1) || name == t.phase1 || strings.HasPrefix(name, t.phase1+":") {
			if e.relistedAfter(r.DeviceID, name, t.removedAt) {
				continue
			}
			return true
		}
		// relistedAfter is deliberately NOT consulted here: inventories list
		// only base-table ipsec names, never a "dialup-<ip>" row, so no listing
		// can ever re-confirm one.
		if r.TunnelType == "ipsec-dialup" && t.hasPair && provisionedCarries(t.pair, r) && !e.liveCarries(r) {
			return true
		}
	}
	return false
}

// relistedAfter reports whether the device has, from either writer, a current
// listing the SERVER received after `after` that names the tunnel: the tunnel
// is back on the box since the rollback, whatever the collector's clock says.
//
// Only the CURRENT listing counts, so a read taken just before the deletion but
// received just after the rollback overrides the tombstone only until that
// writer's next listing replaces it:
//   - an SNMP walk racing the rollback: one SNMP cycle at most (~60 s);
//   - an in-flight SSH read: until the next accepted SSH listing (~15 min);
//   - if that writer's listings stop altogether: until Rule 2/2b ends the row
//     or it leaves the evidence horizon.
//
// Both writers are honoured on purpose. SNMP cannot refute an SSH-only tunnel
// (one the base table does not list), so trusting SNMP alone would hide those.
func (e *vpnEvidence) relistedAfter(device uint, lowerName string, after time.Time) bool {
	for _, src := range []string{VPNSourceSNMP, VPNSourceSSHConfig} {
		in := e.inv[vpnInvKey{device, src}]
		if in != nil && in.receivedAt.After(after) && in.names[lowerName] {
			return true
		}
	}
	return false
}

// liveCarries reports whether a currently provisioned tunnel on the device
// carries the row. When the provisioned pairs cannot be read it answers true:
// the row is kept, because dropping a dial-up row a live tunnel carries would
// hide a working tunnel.
func (e *vpnEvidence) liveCarries(r models.VPNStatus) bool {
	if !e.liveOK {
		e.liveOK = true
		if e.live != nil {
			e.liveMap, e.liveErr = e.live()
		}
	}
	if e.liveErr != nil {
		return true
	}
	for _, p := range e.liveMap {
		if (p.A == r.DeviceID || p.B == r.DeviceID) && provisionedCarries(p, r) {
			return true
		}
	}
	return false
}

func (e *vpnEvidence) inventoryDrops(r models.VPNStatus) bool {
	if r.TunnelType != "ipsec" || !ValidVPNSource(r.Source) {
		return false
	}
	in := e.inv[vpnInvKey{r.DeviceID, r.Source}]
	if in == nil || in.prevAt == nil {
		return false
	}
	if !in.takenAt.After(r.Timestamp) || !in.prevAt.After(r.Timestamp) {
		return false
	}
	name := strings.ToLower(r.TunnelName)
	if in.names[name] || in.prevNames[name] {
		return false
	}
	if len(in.names) == 0 && len(in.prevNames) == 0 {
		// The empty debounce guards against a bogus empty walk, so it protects
		// only the tunnels the last NON-EMPTY listing still had. A row that
		// listing already omitted — taken after the row, so it would have
		// carried the row's tunnel — was proven gone before the device
		// emptied; protecting it would bring a dropped tunnel back for the
		// whole debounce. listedNames must be non-empty: a missing or corrupt
		// listing proves nothing.
		if in.listedAt != nil && len(in.listedNames) > 0 &&
			in.listedAt.After(r.Timestamp) && !in.listedNames[name] {
			return true
		}
		if in.emptySince == nil || e.now.Sub(*in.emptySince) < vpnInventoryEmptyDebounce {
			return false
		}
	}
	return true
}

// dialupSessionEnded reports whether a FortiGate dial-up SESSION row is over:
// its device's last two SNMP listings were both taken after it, so the peer was
// absent from both polls. The collector stamps a poll's rows and its inventory
// with the same time, so a connected peer's row always carries the latest
// listing's taken_at and is never ended. Two listings, not one, because the
// dial-up walk can fail on its own (silently) while the base walk succeeds and
// the inventory is still sent — one such poll must not end a live session.
// Without an SNMP listing (a non-FortiGate, a pre-v7 collector) nothing is
// known and the row keeps the horizon.
//
// "After" means after by more than dialupSamePollSlack. The rows and the
// listing share one collector timestamp, but a collector whose clock runs AHEAD
// of the server has both clamped to their own server arrival times
// (clampIngestTimestamp) — and the listing is posted after the rows, so the
// SAME poll's listing would read as strictly later than its own rows. Without
// the slack that poll would count as a miss, and one silent dial-up walk
// failure would end a live session instead of two.
func (e *vpnEvidence) dialupSessionEnded(r models.VPNStatus) bool {
	if r.TunnelType != vpnTypeDialup || r.Source != VPNSourceSNMP {
		return false
	}
	in := e.inv[vpnInvKey{r.DeviceID, VPNSourceSNMP}]
	if in == nil || in.prevAt == nil {
		return false
	}
	after := r.Timestamp.Add(dialupSamePollSlack)
	return in.takenAt.After(after) && in.prevAt.After(after)
}

// dialupSamePollSlack is how far apart one poll's rows and listing may land on
// the server when both were clamped to arrival time: the gap between two POSTs
// of the same poll — seconds — and well under the SNMP poll interval (60 s by
// default), so a genuinely later poll still counts.
const dialupSamePollSlack = 15 * time.Second

// sshListsAfter reports whether an SSH listing taken after t lists the tunnel.
func (e *vpnEvidence) sshListsAfter(device uint, tunnel string, t time.Time) bool {
	in := e.inv[vpnInvKey{device, VPNSourceSSHConfig}]
	if in == nil {
		return false
	}
	name := strings.ToLower(tunnel)
	if in.takenAt.After(t) && in.names[name] {
		return true
	}
	if in.prevAt != nil && in.prevAt.After(t) && in.prevNames[name] {
		return true
	}
	return false
}

// vpnRemovedTunnels reduces drops to the tunnels that are GONE: dropped and
// absent from the merged kept set. A state row dropped while the tunnel's
// config row survives means the tunnel still exists, so it is not removed.
// One entry per (device, tunnel); a tombstone reason wins.
func vpnRemovedTunnels(drops []VPNDrop, kept []models.VPNStatus) []VPNDrop {
	if len(drops) == 0 {
		return nil
	}
	type tkey struct {
		device uint
		name   string
	}
	alive := make(map[tkey]bool, len(kept))
	for _, k := range kept {
		alive[tkey{k.DeviceID, strings.ToLower(k.TunnelName)}] = true
	}
	idx := map[tkey]int{}
	var out []VPNDrop
	for _, dr := range drops {
		k := tkey{dr.DeviceID, strings.ToLower(dr.TunnelName)}
		if alive[k] {
			continue
		}
		if i, ok := idx[k]; ok {
			if dr.Reason == VPNDropTombstone {
				out[i].Reason = VPNDropTombstone
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, dr)
	}
	return out
}
