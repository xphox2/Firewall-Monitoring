package handlers

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"firewall-mon/internal/api/response"
	"firewall-mon/internal/auth"
	"firewall-mon/internal/config"
	"firewall-mon/internal/configdiff"
	"firewall-mon/internal/database"
	"firewall-mon/internal/httputil"
	"firewall-mon/internal/models"
	"firewall-mon/internal/snmp"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func (h *Handler) GetDevices(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusOK, response.Success([]models.Device{}))
		return
	}

	devices, err := db.GetAllDevices()
	if err != nil {
		httputil.InternalError(c, "Failed to get devices", err)
		return
	}

	httputil.RedactDevices(devices)

	c.JSON(http.StatusOK, response.Success(devices))
}

func (h *Handler) CreateDevice(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	// reuse_name (v0.11.241) is a request-only flag, kept off the model so it
	// never appears in a device response and the update allow-list cannot see
	// it. The embedded struct's fields promote through encoding/json, so the
	// device keys bind exactly as before.
	var req struct {
		models.Device
		ReuseName bool `json:"reuse_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}
	device := req.Device

	// Validate required fields
	if strings.TrimSpace(device.Name) == "" || strings.TrimSpace(device.IPAddress) == "" {
		c.JSON(http.StatusBadRequest, response.Error("Name and IP address are required"))
		return
	}

	// Length validation
	if len(device.Name) > 255 || len(device.Hostname) > 255 || len(device.IPAddress) > 255 {
		c.JSON(http.StatusBadRequest, response.Error("Name, hostname, and IP address must be 255 characters or less"))
		return
	}
	if len(device.Location) > 500 || len(device.Description) > 1000 {
		c.JSON(http.StatusBadRequest, response.Error("Location (max 500) or description (max 1000) too long"))
		return
	}

	// Default and validate vendor. An omitted vendor is "generic" (the
	// standards-only SNMP profile, no deny projection) — the operator picks
	// FortiGate explicitly; nothing is assumed to be one.
	if device.Vendor == "" {
		device.Vendor = GenericVendor
	}
	if !isValidVendor(device.Vendor) {
		c.JSON(http.StatusBadRequest, response.Error(invalidVendorMessage()))
		return
	}

	// Validate IP to prevent SSRF - skip for probe-managed devices (they use private IPs)
	if device.ProbeID == nil || *device.ProbeID == 0 {
		if !isValidExternalIP(device.IPAddress) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid or disallowed IP address"))
			return
		}
	}

	// Default and validate SNMP port
	if device.SNMPPort == 0 {
		device.SNMPPort = 161
	}
	if device.SNMPPort < 1 || device.SNMPPort > 65535 {
		c.JSON(http.StatusBadRequest, response.Error("Invalid SNMP port"))
		return
	}

	// AUDIT-197: validate the assigned site exists so a bad site_id is a clear 400
	// rather than an opaque FK-violation 500. site_id 0/nil is the legitimate
	// "unassigned" case and stays allowed.
	if device.SiteID != nil && *device.SiteID > 0 {
		if _, err := db.GetSite(*device.SiteID); err != nil {
			c.JSON(http.StatusBadRequest, response.Error("Site not found"))
			return
		}
	}

	// An ACTIVE device already holding the name is the plain 409 regardless of
	// any retired namesake: without this check a retired device with the same
	// name would turn the collision into the restore/create-new advisory below,
	// whose "create new" branch can only fail against the partial unique index.
	// The index stays authoritative for concurrent creates and restores (the
	// 409 on CreateDevice below).
	var activeCount int64
	if err := db.Gorm().Model(&models.Device{}).
		Where("name = ? AND retired_at IS NULL", device.Name).Count(&activeCount).Error; err != nil {
		httputil.InternalError(c, "Failed to create device", err)
		return
	}
	if activeCount > 0 {
		c.JSON(http.StatusConflict, response.Error("device name already in use"))
		return
	}

	// Same-name re-add (v0.11.239): a retired device with this exact name keeps
	// its history under its original id, so tell the client which retired
	// device it is — the UI offers to restore it with these settings, or (since
	// v0.11.241, names being unique among ACTIVE devices only) to create a new
	// device that reuses the name by re-posting with `reuse_name: true`, which
	// skips this advisory check. The most recently retired one is named, with
	// the count so the UI can say when several share the name.
	if !req.ReuseName {
		var retired models.Device
		if err := db.Gorm().Select("id, retired_at").
			Where("name = ? AND retired_at IS NOT NULL", device.Name).
			Order("retired_at DESC").First(&retired).Error; err == nil {
			var retiredCount int64
			if err := db.Gorm().Model(&models.Device{}).
				Where("name = ? AND retired_at IS NOT NULL", device.Name).Count(&retiredCount).Error; err != nil {
				httputil.InternalError(c, "Failed to create device", err)
				return
			}
			c.JSON(http.StatusConflict, gin.H{
				"success":           false,
				"error":             "a retired device with this name exists",
				"retired_device_id": retired.ID,
				"retired_at":        retired.RetiredAt,
				"retired_count":     retiredCount,
			})
			return
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			httputil.InternalError(c, "Failed to create device", err)
			return
		}
	}

	device.ID = 0
	device.UUID = "" // server-minted (BeforeCreate); never client-supplied
	device.Status = "unknown"
	device.RetiredAt = nil
	device.CreatedAt = time.Time{}
	device.UpdatedAt = time.Time{}
	device.LastPolled = time.Time{}
	if err := db.CreateDevice(&device); err != nil {
		if database.IsUniqueViolation(err) {
			c.JSON(http.StatusConflict, response.Error("device name already in use"))
			return
		}
		httputil.InternalError(c, "Failed to create device", err)
		return
	}

	httputil.RedactDevice(&device)
	c.JSON(http.StatusCreated, response.Success(device))
}

func (h *Handler) UpdateDevice(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}

	device, err := db.GetDevice(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Device not found"))
		return
	}
	// A retired device is frozen: `enabled`/`probe_id` are in the allow-list and
	// an edit would otherwise produce an "enabled retired" device that no active
	// path polls. Restore (optionally with settings) is the only way forward.
	if device.RetiredAt != nil {
		c.JSON(http.StatusConflict, response.Error("device is retired; restore it first"))
		return
	}

	var updates map[string]interface{}
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}

	filteredUpdates, ok := prepareDeviceUpdates(c, db, device, updates)
	if !ok {
		return
	}
	if len(filteredUpdates) == 0 {
		c.JSON(http.StatusBadRequest, response.Error("No valid fields to update"))
		return
	}

	h.writeDeviceUpdates(c, db, id, device, filteredUpdates)
}

// maxWanSpeedMbps bounds the WAN speed an edit may store (1 Tbps).
const maxWanSpeedMbps = 1_000_000

// prepareDeviceUpdates applies the UpdateDevice contract to a raw JSON body:
// allow-list filtering, length/port/IP/enabled/vendor validation, probe and
// site existence checks, and the secret handling (mask or empty = "leave
// unchanged", otherwise encrypt). It writes the 400 itself and returns ok=false
// on any rejection. Shared by UpdateDevice and RestoreDevice so a
// restore-with-settings can never bypass a check an edit would apply.
func prepareDeviceUpdates(c *gin.Context, db database.Store, device *models.Device, updates map[string]interface{}) (map[string]interface{}, bool) {
	// H-10: public_visible is the ONLY control exposing a device to the
	// unauthenticated public dashboard, so changing it (either direction) is
	// admin-only — an operator must not be able to publish device telemetry.
	if _, has := updates["public_visible"]; has && !auth.RoleAtLeast(c.GetString("role"), auth.RoleAdmin) {
		c.JSON(http.StatusForbidden, response.Error("Only admins can change public visibility"))
		return nil, false
	}
	// D-25: api_insecure_tls disables TLS verification for the vendor REST API,
	// which would expose the API token to a MITM. Changing it is admin-only, and
	// enabling it is audit-logged.
	if _, has := updates["api_insecure_tls"]; has && !auth.RoleAtLeast(c.GetString("role"), auth.RoleAdmin) {
		c.JSON(http.StatusForbidden, response.Error("Only admins can change API TLS verification"))
		return nil, false
	}
	if v, ok := updates["api_insecure_tls"].(bool); ok && v {
		log.Printf("device %d: api_insecure_tls enabled (TLS verification disabled for the vendor REST API)", device.ID)
	}

	allowedFields := map[string]bool{
		"name":              true,
		"hostname":          true,
		"ip_address":        true,
		"snmp_port":         true,
		"snmp_community":    true,
		"snmp_version":      true,
		"snmpv3_username":   true,
		"snmpv3_auth_type":  true,
		"snmpv3_auth_pass":  true,
		"snmpv3_priv_type":  true,
		"snmpv3_priv_pass":  true,
		"location":          true,
		"description":       true,
		"enabled":           true,
		"public_visible":    true,
		"site_id":           true,
		"probe_id":          true,
		"vendor":            true,
		"ssh_username":      true,
		"ssh_password":      true,
		"ssh_port":          true,
		"ssh_poll_enabled":  true,
		"ssh_poll_interval": true,
		"api_token":         true,
		"api_port":          true,
		"api_insecure_tls":  true,
		// The WAN link speed the dashboard sizes utilisation against. Create
		// always stored it (it binds the whole model); without it here an
		// edit silently dropped the operator's choice.
		"wan_speed_mbps": true,
	}

	filteredUpdates := httputil.FilterAllowedFields(updates, allowedFields)

	// Validate string field lengths
	stringLimits := map[string]int{
		"name": 255, "hostname": 255, "ip_address": 255,
		"location": 500, "description": 1000,
		"snmp_community": 255, "snmpv3_username": 255,
	}
	for field, maxLen := range stringLimits {
		if val, ok := filteredUpdates[field]; ok {
			if str, isStr := val.(string); isStr && len(str) > maxLen {
				c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("Field %s exceeds max length of %d", field, maxLen)))
				return nil, false
			}
		}
	}

	// Validate snmp_port is a valid number if present
	if portVal, ok := filteredUpdates["snmp_port"]; ok {
		port, isNum := portVal.(float64) // JSON numbers decode as float64
		if !isNum || port < 1 || port > 65535 || port != float64(int(port)) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid SNMP port"))
			return nil, false
		}
	}

	// M-5: validate the remaining port/numeric/enum fields the allow-list admits
	// so a malformed value can't be persisted and later crash a poller (or be
	// interpreted as an unsafe default on read).
	for _, portField := range []struct{ name, label string }{
		{"ssh_port", "SSH port"},
		{"api_port", "API port"},
	} {
		if v, ok := filteredUpdates[portField.name]; ok {
			p, isNum := v.(float64) // JSON numbers decode as float64
			if !isNum || p < 1 || p > 65535 || p != float64(int(p)) {
				c.JSON(http.StatusBadRequest, response.Error("Invalid "+portField.label))
				return nil, false
			}
		}
	}
	if v, ok := filteredUpdates["snmp_version"]; ok {
		s, isStr := v.(string)
		if !isStr || (s != "1" && s != "2c" && s != "3") {
			c.JSON(http.StatusBadRequest, response.Error("Invalid SNMP version (must be '1', '2c', or '3')"))
			return nil, false
		}
	}
	// 0 means auto-detect; the top is far above any link a firewall has.
	if v, ok := filteredUpdates["wan_speed_mbps"]; ok {
		n, isNum := v.(float64) // JSON numbers decode as float64
		if !isNum || n < 0 || n > maxWanSpeedMbps || n != float64(int(n)) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid WAN speed"))
			return nil, false
		}
	}
	if v, ok := filteredUpdates["ssh_poll_interval"]; ok {
		n, isNum := v.(float64) // JSON numbers decode as float64
		if !isNum || n < 0 || n != float64(int(n)) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid SSH poll interval"))
			return nil, false
		}
	}

	// Validate ip_address if present - skip for probe-managed devices (they use private IPs)
	if ipVal, ok := filteredUpdates["ip_address"]; ok {
		if device.ProbeID != nil && *device.ProbeID > 0 {
		} else {
			ipStr, isStr := ipVal.(string)
			if !isStr || !isValidExternalIP(ipStr) {
				c.JSON(http.StatusBadRequest, response.Error("Invalid or disallowed IP address"))
				return nil, false
			}
		}
	}

	// Validate enabled is boolean if present
	if enabledVal, ok := filteredUpdates["enabled"]; ok {
		if _, isBool := enabledVal.(bool); !isBool {
			c.JSON(http.StatusBadRequest, response.Error("Invalid value for enabled"))
			return nil, false
		}
	}

	// Validate vendor if present
	if vendorVal, ok := filteredUpdates["vendor"]; ok {
		vendorStr, isStr := vendorVal.(string)
		if !isStr || !isValidVendor(vendorStr) {
			c.JSON(http.StatusBadRequest, response.Error(invalidVendorMessage()))
			return nil, false
		}
	}

	// Validate the target probe exists when reassigning. Without this, an
	// UPDATE that sets probe_id to a non-existent probe fails with an opaque
	// foreign-key-violation 500 and the WHOLE update rolls back — so the device
	// silently keeps its previous probe, which presents to the operator as
	// "the reassignment saved but reverted on refresh". A nil/0 value is the
	// explicit "unassign" case and is allowed.
	if probeVal, ok := filteredUpdates["probe_id"]; ok && probeVal != nil {
		pf, isNum := probeVal.(float64) // JSON numbers decode as float64
		if !isNum || pf < 0 || pf != float64(int(pf)) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid probe ID"))
			return nil, false
		}
		if pf > 0 {
			if _, err := db.GetProbe(uint(pf)); err != nil {
				c.JSON(http.StatusBadRequest, response.Error("Target probe not found"))
				return nil, false
			}
		}
	}

	// AUDIT-197: validate the target site the same way (mirror of the probe_id
	// block above and UpdateProbe's site_id check). Without it, reassigning to a
	// non-existent site fails with an opaque FK-violation 500 that rolls back the
	// whole update. A nil/0 value is the explicit "unassign" case and is allowed.
	if siteVal, ok := filteredUpdates["site_id"]; ok && siteVal != nil {
		sf, isNum := siteVal.(float64) // JSON numbers decode as float64
		if !isNum || sf < 0 || sf != float64(int(sf)) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid site ID"))
			return nil, false
		}
		if sf > 0 {
			if _, err := db.GetSite(uint(sf)); err != nil {
				c.JSON(http.StatusBadRequest, response.Error("Site not found"))
				return nil, false
			}
		}
	}

	// Encrypt SNMP secrets before database write.
	//
	// CRITICAL: the GET endpoints mask these fields as RedactedMask ("********").
	// A client that loads a device and saves it back resends the mask. We must
	// treat the mask (and an empty string) as "leave unchanged" and drop the
	// field — persisting the mask would overwrite the real secret with
	// "********", which silently breaks SNMP polling for that device (the
	// collector then polls with "********" and every request times out).
	for _, field := range []string{"snmp_community", "snmpv3_auth_pass", "snmpv3_priv_pass"} {
		val, ok := filteredUpdates[field]
		if !ok {
			continue
		}
		str, isStr := val.(string)
		if !isStr || str == "" || str == httputil.RedactedMask {
			delete(filteredUpdates, field)
			continue
		}
		ct, err := db.EncryptField(str)
		if err != nil {
			// D-12: never fall back to storing the plaintext secret.
			httputil.InternalError(c, "Failed to encrypt device credential", err)
			return nil, false
		}
		filteredUpdates[field] = ct
	}

	// Encrypt SSH password if present. ssh_password is now redacted on GET
	// (v0.11.78), so the client resends the mask on an unchanged save — treat the
	// mask (and empty) as "leave unchanged" exactly like the SNMP secrets above.
	if sshPw, ok := filteredUpdates["ssh_password"]; ok {
		str, isStr := sshPw.(string)
		if !isStr || str == "" || str == httputil.RedactedMask {
			delete(filteredUpdates, "ssh_password")
		} else {
			ct, err := db.EncryptField(str)
			if err != nil {
				httputil.InternalError(c, "Failed to encrypt device credential", err)
				return nil, false
			}
			filteredUpdates["ssh_password"] = ct
		}
	}

	// api_token (vendor REST credential) is redacted on GET like ssh_password —
	// same mask/empty = "leave unchanged" guard so a round-trip save never
	// overwrites the real token with the mask.
	if apiTok, ok := filteredUpdates["api_token"]; ok {
		str, isStr := apiTok.(string)
		if !isStr || str == "" || str == httputil.RedactedMask {
			delete(filteredUpdates, "api_token")
		} else {
			ct, err := db.EncryptField(str)
			if err != nil {
				httputil.InternalError(c, "Failed to encrypt device credential", err)
				return nil, false
			}
			filteredUpdates["api_token"] = ct
		}
	}

	// The CLEAR opt-in.
	//
	// The mask-or-empty rule above is deliberately conservative: an empty
	// value means "leave unchanged", because a client that loads a device
	// and saves it back resends the mask, and writing the mask over the real
	// secret silently breaks SNMP polling.
	//
	// That leaves an operator with no way to REMOVE a credential - an API
	// token they no longer want, an SSH password that should not be
	// stored. So clearing is EXPLICIT: a `clear_secrets` array naming the
	// fields to empty. A round-trip save never sends it, so the safety
	// property above is untouched.
	//
	// The names are validated against the secret fields, so the array can
	// never be used to write an arbitrary column.
	cleared, err := applySecretClears(c, updates, filteredUpdates)
	if err != nil {
		return nil, false
	}
	for _, field := range cleared {
		log.Printf("device %d: %s cleared by %s", device.ID, field, c.GetString("username"))
	}

	return filteredUpdates, true
}

// clearableDeviceSecrets are the device credential fields an operator may
// explicitly CLEAR. It is the same set the secret handling encrypts, so a
// name outside it is a 400 rather than a silent no-op.
var clearableDeviceSecrets = map[string]bool{
	"snmp_community":   true,
	"snmpv3_auth_pass": true,
	"snmpv3_priv_pass": true,
	"ssh_password":     true,
	"api_token":        true,
}

// applySecretClears handles the `clear_secrets` opt-in.
//
// It returns the fields it cleared, and writes the 400 itself when the
// request names a field that is not a clearable secret.
func applySecretClears(c *gin.Context, updates map[string]interface{}, filteredUpdates map[string]interface{}) ([]string, error) {
	raw, ok := updates["clear_secrets"]
	if !ok {
		return nil, nil
	}
	// The key is not a column, so it must never reach the database write.
	delete(updates, "clear_secrets")

	list, ok := raw.([]interface{})
	if !ok {
		c.JSON(http.StatusBadRequest, response.Error("clear_secrets must be an array of field names"))
		return nil, fmt.Errorf("clear_secrets is not an array")
	}
	// Removing a credential is ADMIN-ONLY.
	//
	// The console hides the Clear control from an operator, but the device
	// update route is operator-level, so without a check here the control
	// would be the only thing standing between an operator and a cleared
	// credential. This mirrors the two neighbouring admin gates.
	if len(list) > 0 && !auth.RoleAtLeast(c.GetString("role"), auth.RoleAdmin) {
		c.JSON(http.StatusForbidden, response.Error("Only admins can remove a device credential"))
		return nil, fmt.Errorf("clear_secrets is admin-only")
	}

	cleared := make([]string, 0, len(list))
	for _, item := range list {
		name, isStr := item.(string)
		if !isStr || !clearableDeviceSecrets[name] {
			c.JSON(http.StatusBadRequest, response.Error("clear_secrets may only name a device credential: "+strings.Join(sortedSecretNames(), ", ")))
			return nil, fmt.Errorf("clear_secrets names an unknown field")
		}
		// A body that sets a NEW value for the field and also clears it asks
		// for two things at once. The clear used to win silently; the honest
		// answer is a 400. (The mask-or-empty rules above have already
		// removed a mask or an empty value, so a non-empty entry here is a
		// real new value; "" is an earlier entry of this same list.)
		if v, has := filteredUpdates[name]; has && v != "" {
			c.JSON(http.StatusBadRequest, response.Error("cannot both set and clear "+name+" in one request"))
			return nil, fmt.Errorf("clear_secrets names a field the body also sets")
		}
		// The clear is applied AFTER the mask-or-empty rules, so it is not
		// deleted by them.
		filteredUpdates[name] = ""
		cleared = append(cleared, name)
	}
	return cleared, nil
}

// sortedSecretNames lists the clearable fields for the error message.
func sortedSecretNames() []string {
	names := make([]string, 0, len(clearableDeviceSecrets))
	for name := range clearableDeviceSecrets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// writeDeviceUpdates persists a prepared update map and responds with the
// fresh row.
//
// Write via Model(&Device{}).Where(id) rather than Model(device). The
// `device` here was loaded by GetDevice, which Preload("Probe")/Preload(
// "Site") — so it carries loaded belongs-to associations. gorm's
// Model(loadedStruct).Updates(map) re-derives the foreign keys from those
// loaded associations (the OLD probe/site) and overrides probe_id/site_id in
// the map, silently reverting any reassignment. Passing a bare model + WHERE
// makes gorm honor the map values verbatim.
func (h *Handler) writeDeviceUpdates(c *gin.Context, db database.Store, id uint, device *models.Device, filteredUpdates map[string]interface{}) {
	if len(filteredUpdates) > 0 {
		if err := db.Gorm().Model(&models.Device{}).Where("id = ?", id).Updates(filteredUpdates).Error; err != nil {
			if database.IsUniqueViolation(err) {
				c.JSON(http.StatusConflict, response.Error("device name already in use"))
				return
			}
			httputil.InternalError(c, "Failed to update device", err)
			return
		}
		if _, ok := filteredUpdates["vendor"]; ok {
			// The ingest paths must see the new vendor now, not after the
			// cache TTL (a re-tagged FortiGate starts projecting denies at
			// once).
			h.forgetDeviceVendor(id)
		}
	}
	respondDevice(c, db, id, device)
}

// respondDevice re-fetches the device after a write and returns it redacted,
// falling back to the pre-write copy if the re-read fails.
func respondDevice(c *gin.Context, db database.Store, id uint, device *models.Device) {
	updated, err := db.GetDevice(id)
	if err != nil {
		httputil.RedactDevice(device)
		c.JSON(http.StatusOK, response.Success(device))
		return
	}
	httputil.RedactDevice(updated)
	c.JSON(http.StatusOK, response.Success(updated))
}

// RetireDevice soft-deletes a device: history preserved, polling and ingest
// stop, open alerts/incidents closed (database.RetireDevice). This is what
// DELETE /admin/api/devices/:id does since v0.11.239 — a stale client that
// still calls DELETE gets the safe behavior.
func (h *Handler) RetireDevice(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	if err := db.RetireDevice(id); err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, response.Error("Device not found"))
		case errors.Is(err, database.ErrDeviceRetired):
			c.JSON(http.StatusConflict, response.Error("device is already retired"))
		default:
			httputil.InternalError(c, "Failed to retire device", err)
		}
		return
	}
	c.JSON(http.StatusOK, response.Message("Device retired"))
}

// RestoreDevice reverses a retire. The body is OPTIONAL: when present it is a
// device-settings object (the same shape PUT accepts) applied after the
// restore through the same allow-list, validation and secret handling as
// UpdateDevice, with `enabled` stripped — a restored device is always
// re-enabled. This is the "same-name re-add" path: the create form's values
// are applied to the retired row instead of creating a second device.
//
// Settings are validated BEFORE the restore so a rejected body (400) leaves the
// device retired; blank/masked secrets keep the stored encrypted values. The
// restore and the settings write are ONE transaction (database.RestoreDevice):
// a settings write the database rejects (name collision → 409) rolls the
// restore back, so the device is never left restored-but-misconfigured.
func (h *Handler) RestoreDevice(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	device, err := db.GetDevice(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Device not found"))
		return
	}
	if device.RetiredAt == nil {
		c.JSON(http.StatusConflict, response.Error("device is not retired"))
		return
	}
	// A purge job that is queued or deleting this device's rows wins over a
	// restore: restoring mid-purge would bring back a device whose history is
	// being removed underneath it (the worker also re-checks retired_at, so
	// the device row itself is never deleted from under a restore that slips
	// past this check). Cancel the job first.
	if active, err := db.GetActiveDevicePurgeJob(id); err != nil {
		httputil.InternalError(c, "Failed to check purge jobs", err)
		return
	} else if active != nil {
		c.JSON(http.StatusConflict, gin.H{
			"success": false,
			"error":   fmt.Sprintf("a purge job is %s for this device; cancel it first", active.Status),
			"job_id":  active.ID,
		})
		return
	}

	var filtered map[string]interface{}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		var updates map[string]interface{}
		if err := c.ShouldBindJSON(&updates); err != nil && !errors.Is(err, io.EOF) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
			return
		}
		delete(updates, "enabled")
		if len(updates) > 0 {
			filtered, ok = prepareDeviceUpdates(c, db, device, updates)
			if !ok {
				return
			}
		}
	}

	if err := db.RestoreDevice(id, filtered); err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, response.Error("Device not found"))
		case errors.Is(err, database.ErrDeviceNotRetired):
			c.JSON(http.StatusConflict, response.Error("device is not retired"))
		case database.IsUniqueViolation(err):
			c.JSON(http.StatusConflict, response.Error("device name already in use"))
		default:
			httputil.InternalError(c, "Failed to restore device", err)
		}
		return
	}

	respondDevice(c, db, id, device)
}

// DeleteDevice is the pre-v0.11.239 hard delete of the devices row. It is no
// longer routed (DELETE /admin/api/devices/:id → RetireDevice); the permanent
// purge job in a follow-up repurposes the DB method as its final step.
func (h *Handler) DeleteDevice(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}

	if err := db.DeleteDevice(id); err != nil {
		httputil.InternalError(c, "Failed to delete device", err)
		return
	}

	c.JSON(http.StatusOK, response.Message("Device deleted"))
}

// revealableDeviceSecrets is the whitelist of device credential fields the
// reveal endpoint may return in plaintext. Anything not listed is rejected, so
// the endpoint can never be turned into a general field dumper.
var revealableDeviceSecrets = map[string]func(*models.Device) string{
	"ssh_password":     func(d *models.Device) string { return d.SSHPassword },
	"snmp_community":   func(d *models.Device) string { return d.SNMPCommunity },
	"snmpv3_auth_pass": func(d *models.Device) string { return d.SNMPV3AuthPass },
	"snmpv3_priv_pass": func(d *models.Device) string { return d.SNMPV3PrivPass },
	"api_token":        func(d *models.Device) string { return d.APIToken },
}

// RevealDeviceSecret returns ONE decrypted device credential in plaintext, so an
// operator can recover/confirm a stored secret (e.g. an SSH admin password) they
// otherwise only see masked. It is deliberately narrow and defense-in-depth:
//
//   - admin-only (the route is in adminOnlyRoutes) and rate-limited at the route;
//   - re-verifies the CALLER'S OWN password before returning anything, so a
//     hijacked but idle admin session can't harvest credentials;
//   - whitelists the field, so it can't be coerced into dumping arbitrary data;
//   - writes an explicit audit record naming who revealed which field on which
//     device (the audit middleware also records the attempt + status, including
//     a failed password check, independently).
//
// The plaintext is returned in the JSON body only; it is NEVER written to a log.
func (h *Handler) RevealDeviceSecret(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}

	var req struct {
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
		Field    string `json:"field"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}
	extract, allowed := revealableDeviceSecrets[req.Field]
	if !allowed {
		c.JSON(http.StatusBadRequest, response.Error("Unknown secret field"))
		return
	}

	// Re-verify the caller's own password (+ TOTP when enrolled) — the shared
	// step-up helper (handlers_devices_purge.go); the TOTP replay guard is
	// shared by every TOTP consumer, so a code spent here can't be replayed on
	// a purge, a login or a 2FA disable (and vice versa).
	usernameStr, userID, ok := h.reauthCaller(c, db, req.Password, req.TOTPCode)
	if !ok {
		return
	}

	device, err := db.GetDevice(id) // secrets decrypted in-place by the store
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Device not found"))
		return
	}
	secret := extract(device)
	if secret == "" {
		c.JSON(http.StatusNotFound, response.Error("No value is stored for that field"))
		return
	}

	// Explicit forensic record: WHO revealed WHICH field on WHICH device. The
	// value itself is never logged. Best-effort — a log failure must not block
	// the operator's legitimate recovery.
	if err := db.SaveAuditLog(&models.AuditLog{
		CreatedAt: time.Now(),
		Actor:     usernameStr,
		ActorID:   userID,
		Method:    "POST",
		Action:    "reveal_secret",
		Target:    fmt.Sprintf("device_id=%d field=%s", id, req.Field),
		Status:    http.StatusOK,
		IPAddress: c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}); err != nil {
		log.Printf("reveal-secret: audit log write failed for device %d field %s by %s: %v", id, req.Field, usernameStr, err)
	}

	c.JSON(http.StatusOK, response.Success(gin.H{"field": req.Field, "secret": secret}))
}

func (h *Handler) GetDeviceDetail(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}

	device, err := db.GetDevice(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Device not found"))
		return
	}

	// Redact secrets
	httputil.RedactDevice(device)

	// Latest system status
	var systemStatus *models.SystemStatus
	var ss models.SystemStatus
	if err := db.Gorm().Where("device_id = ?", id).Order("timestamp DESC").First(&ss).Error; err == nil {
		systemStatus = &ss
	}

	// Helper: get all records at the latest timestamp for a device (single query with subquery)
	gdb := db.Gorm()
	latestSnapshotQuery := func(table string) *gorm.DB {
		return gdb.Where("device_id = ? AND timestamp = (SELECT MAX(timestamp) FROM "+table+" WHERE device_id = ?)", id, id)
	}

	// Latest interface stats
	var interfaces []models.InterfaceStats
	if err := latestSnapshotQuery("interface_stats").Find(&interfaces).Error; err != nil {
		log.Printf("Device %d: failed to get interface stats: %v", id, err)
	}

	// Union with sFlow-only interfaces (audit L18): a device that is SNMP
	// host-restricted but pushes sFlow if_counters has no interface_stats
	// snapshot, so it would render zero interface cards and the sflow-chart
	// endpoint — the whole point of the feature — would never be called. Add a
	// synthetic card for each flow if_index not already present, so the operator
	// sees the interface and clicking it hits loadInterfaceChart → sflow-chart.
	if counters, err := db.GetLatestInterfaceCountersByDevice(id); err != nil {
		log.Printf("Device %d: failed to get sFlow interface counters: %v", id, err)
	} else if len(counters) > 0 {
		haveIdx := make(map[int]struct{}, len(interfaces))
		for _, iface := range interfaces {
			haveIdx[iface.Index] = struct{}{}
		}
		for _, ctr := range counters {
			idx := int(ctr.IfIndex)
			if _, ok := haveIdx[idx]; ok {
				continue
			}
			haveIdx[idx] = struct{}{}
			status, adminStatus := sflowIfStatus(ctr.IfStatus)
			interfaces = append(interfaces, models.InterfaceStats{
				DeviceID:    id,
				Timestamp:   ctr.Timestamp,
				Name:        fmt.Sprintf("if%d", idx), // sFlow counters carry no ifName
				Index:       idx,
				Type:        int(ctr.IfType),
				Speed:       ctr.IfSpeed,
				Status:      status,
				AdminStatus: adminStatus,
				InBytes:     ctr.InOctets,
				InErrors:    ctr.InErrors,
				OutBytes:    ctr.OutOctets,
				OutErrors:   ctr.OutErrors,
			})
		}
	}

	// Latest VPN statuses
	vpnStatuses, err := db.GetLatestVPNStatuses(id)
	if err != nil {
		log.Printf("Device %d: failed to get VPN statuses: %v", id, err)
	}

	// Latest hardware sensors
	var sensors []models.HardwareSensor
	if err := latestSnapshotQuery("hardware_sensors").Find(&sensors).Error; err != nil {
		log.Printf("Device %d: failed to get hardware sensors: %v", id, err)
	} else {
		log.Printf("Device %d: got %d hardware sensors", id, len(sensors))
		for i, s := range sensors {
			log.Printf("Device %d: sensor[%d] name=%q value=%.1f unit=%q status=%q", id, i, s.Name, s.Value, s.Unit, s.Status)
		}
	}

	// Latest processor stats
	processorStats, err := db.GetLatestProcessorStats(id)
	if err != nil {
		log.Printf("Device %d: failed to get processor stats: %v", id, err)
	}

	// Recent alerts
	var recentAlerts []models.Alert
	if err := gdb.Where("device_id = ?", id).Order("timestamp DESC").Limit(20).Find(&recentAlerts).Error; err != nil {
		log.Printf("Device %d: failed to get recent alerts: %v", id, err)
	}

	// Ping stats
	var pingStats []models.PingStats
	if err := gdb.Where("device_id = ?", id).Order("updated_at DESC").Limit(100).Find(&pingStats).Error; err != nil {
		log.Printf("Device %d: failed to get ping stats: %v", id, err)
	}

	// Latest HA status
	var haStatus []models.HAStatus
	if err := latestSnapshotQuery("ha_status").Find(&haStatus).Error; err != nil {
		log.Printf("Device %d: failed to get HA status: %v", id, err)
	}

	// Latest security stats
	var securityStats *models.SecurityStats
	var secStats models.SecurityStats
	if err := gdb.Where("device_id = ?", id).Order("timestamp DESC").First(&secStats).Error; err == nil {
		securityStats = &secStats
	}

	// Latest SD-WAN health
	var sdwanHealth []models.SDWANHealth
	if err := latestSnapshotQuery("sdwan_health").Find(&sdwanHealth).Error; err != nil {
		log.Printf("Device %d: failed to get SD-WAN health: %v", id, err)
	}

	// Latest license info
	var licenseInfo []models.LicenseInfo
	if err := latestSnapshotQuery("license_info").Find(&licenseInfo).Error; err != nil {
		log.Printf("Device %d: failed to get license info: %v", id, err)
	}

	// Latest disk usage (one row per mount, shared timestamp)
	var diskUsage []models.DiskUsage
	if err := latestSnapshotQuery("disk_usage").Find(&diskUsage).Error; err != nil {
		log.Printf("Device %d: failed to get disk usage: %v", id, err)
	}

	// Latest load average (single row)
	var loadAverage *models.LoadAverage
	var la models.LoadAverage
	if err := gdb.Where("device_id = ?", id).Order("timestamp DESC").First(&la).Error; err == nil {
		loadAverage = &la
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		log.Printf("Device %d: failed to get load average: %v", id, err)
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"device":           device,
		"system_status":    systemStatus,
		"interfaces":       interfaces,
		"vpn_status":       vpnStatuses,
		"hardware_sensors": sensors,
		"processor_stats":  processorStats,
		"disk_usage":       diskUsage,
		"load_average":     loadAverage,
		"recent_alerts":    recentAlerts,
		"ping_stats":       pingStats,
		"ha_status":        haStatus,
		"security_stats":   securityStats,
		"sdwan_health":     sdwanHealth,
		"license_info":     licenseInfo,
	}))
}

func (h *Handler) GetDeviceStatusHistory(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}

	// Zoom window (v0.11.270): ?from=&to= in epoch milliseconds, the range the
	// user selected on the chart. Parsed here rather than by
	// httputil.ParseChartWindow, which silently falls back to a 24h window on a
	// malformed window; this endpoint wants an explicit 400 instead.
	// The response echoes the window actually served (clamped).
	if c.Query("from") != "" {
		fromMs, errF := strconv.ParseInt(c.Query("from"), 10, 64)
		toMs, errT := strconv.ParseInt(c.Query("to"), 10, 64)
		if errF != nil || errT != nil || fromMs <= 0 || toMs <= fromMs {
			c.JSON(http.StatusBadRequest, response.Error("Invalid from/to window"))
			return
		}
		to := time.UnixMilli(toMs).UTC()
		// A drag cannot select the future; a `to` past now (plus an hour of
		// clock skew) is junk, and clamping `from` against it would otherwise
		// serve a window that lies entirely ahead of the data.
		if to.After(time.Now().Add(time.Hour)) {
			c.JSON(http.StatusBadRequest, response.Error("Invalid from/to window"))
			return
		}
		from := database.ClampChartWindowFrom(time.UnixMilli(fromMs).UTC(), to)
		buckets, err := db.GetSystemStatusBucketsWindow(id, from, to)
		if err != nil {
			httputil.InternalError(c, "Failed to get status history", err)
			return
		}
		c.JSON(http.StatusOK, response.Success(gin.H{
			"buckets": buckets,
			"from":    from.UnixMilli(),
			"to":      to.UnixMilli(),
		}))
		return
	}

	// New mode (v0.10.205+): if the client passes ?range=, return server-side
	// bucketed data shaped for uPlot — one row per bucket with AVG-aggregated
	// metrics. This is what the device-detail page uses now. The legacy
	// "?hours=N → raw rows" mode is kept for backward compatibility with any
	// external caller that still relies on it.
	if rangeStr := c.Query("range"); rangeStr != "" {
		buckets, err := db.GetSystemStatusBuckets(id, rangeStr)
		if err != nil {
			httputil.InternalError(c, "Failed to get status history", err)
			return
		}
		c.JSON(http.StatusOK, response.Success(gin.H{
			"buckets": buckets,
			"range":   rangeStr,
		}))
		return
	}

	hours := httputil.ParseHours(c)

	statuses, err := db.GetSystemStatusHistory(id, hours)
	if err != nil {
		httputil.InternalError(c, "Failed to get status history", err)
		return
	}

	pingHistory, err := db.GetPingResultHistory(id, hours)
	if err != nil {
		// Non-fatal: return system status without ping data
		pingHistory = nil
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"system_status": statuses,
		"ping_history":  pingHistory,
	}))
}

// interfaceHistoryLimit caps the raw interface samples one request returns.
const interfaceHistoryLimit = 500

// GetInterfaceHistory returns the raw interface_stats rows of one interface
// over the last `hours` (default 24): the per-sample counters, discards and
// status that the bucketed /chart endpoint does not carry.
func (h *Handler) GetInterfaceHistory(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	deviceID := c.Param("id")
	ifIndex := c.Param("ifIndex")

	deviceIDUint, err := strconv.ParseUint(deviceID, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	ifIndexInt, err := strconv.Atoi(ifIndex)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid interface index"))
		return
	}

	hours := httputil.ParseHours(c)

	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	// The newest interfaceHistoryLimit samples of the window, oldest first.
	// Taking the first rows in ascending order returned the OLDEST samples
	// instead: a 24-hour window of 60-second polls holds ~1,440 rows, so the
	// answer stopped hours before now and the latest samples never showed.
	var stats []models.InterfaceStats
	err = db.Gorm().Where("device_id = ? AND \"index\" = ? AND timestamp > ?", deviceIDUint, ifIndexInt, since).
		Order("timestamp DESC").Limit(interfaceHistoryLimit).Find(&stats).Error
	if err != nil {
		httputil.InternalError(c, "Failed to get interface history", err)
		return
	}
	for i, j := 0, len(stats)-1; i < j; i, j = i+1, j-1 {
		stats[i], stats[j] = stats[j], stats[i]
	}
	if stats == nil {
		stats = []models.InterfaceStats{}
	}

	c.JSON(http.StatusOK, response.Success(stats))
}

func (h *Handler) GetInterfaceChart(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	deviceID := c.Param("id")
	ifIndex := c.Param("ifIndex")

	deviceIDUint, err := strconv.ParseUint(deviceID, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	ifIndexInt, err := strconv.Atoi(ifIndex)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid interface index"))
		return
	}

	// Window resolution (v0.10.410): an explicit from/to pair (epoch ms, from
	// the drag-to-zoom selection) re-queries that sub-window at finer
	// resolution; otherwise the range preset maps to [now-dur, now]. Adaptive
	// bucketing keeps the point count readable at every zoom level.
	from, to := httputil.ParseChartWindow(c, "24h")
	buckets, err := db.GetInterfaceChartWindow(uint(deviceIDUint), ifIndexInt, from, to)
	if err != nil {
		httputil.InternalError(c, "Failed to get chart data", err)
		return
	}

	c.JSON(http.StatusOK, response.Success(buckets))
}

// GetInterfaceSFlowChart is the sFlow-native counterpart of GetInterfaceChart:
// it serves interface bandwidth from flow_if_counters (agent-pushed) instead of
// SNMP interface_stats. Same response shape, so the frontend renders it with the
// same code and falls back to the SNMP endpoint when this returns no data.
func (h *Handler) GetInterfaceSFlowChart(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}

	deviceIDUint, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}
	ifIndexInt, err := strconv.Atoi(c.Param("ifIndex"))
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid interface index"))
		return
	}

	from, to := httputil.ParseChartWindow(c, "24h")
	buckets, err := db.GetFlowInterfaceChartWindow(uint(deviceIDUint), ifIndexInt, from, to)
	if err != nil {
		httputil.InternalError(c, "Failed to get sFlow chart data", err)
		return
	}

	c.JSON(http.StatusOK, response.Success(buckets))
}

type TestDeviceRequest struct {
	IPAddress      string `json:"ip_address" binding:"required"`
	SNMPPort       int    `json:"snmp_port"`
	SNMPCommunity  string `json:"snmp_community"`
	SNMPVersion    string `json:"snmp_version"`
	SNMPV3Username string `json:"snmpv3_username"`
	SNMPV3AuthType string `json:"snmpv3_auth_type"`
	SNMPV3AuthPass string `json:"snmpv3_auth_pass"`
	SNMPV3PrivType string `json:"snmpv3_priv_type"`
	SNMPV3PrivPass string `json:"snmpv3_priv_pass"`
	ProbeID        *uint  `json:"probe_id"`
	// Vendor picks the SNMP profile the test polls with (the form's vendor
	// select). Empty is generic: MIB-II only, so a FortiGate tested without
	// its vendor answers with sysDescr and 0% CPU / memory.
	Vendor string `json:"vendor"`
}

// systemStatusPoller is what TestDeviceConnection needs from an SNMP client;
// newTestSNMPClient is the seam a test replaces to see which vendor the
// handler polls with (no SNMP agent in unit tests).
type systemStatusPoller interface {
	GetSystemStatus(vendor ...string) (*models.SystemStatus, error)
	Close() error
}

var newTestSNMPClient = func(cfg *config.Config) (systemStatusPoller, error) {
	return snmp.NewSNMPClient(cfg)
}

func (h *Handler) TestDeviceConnection(c *gin.Context) {
	var req TestDeviceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}
	if req.Vendor == "" {
		req.Vendor = GenericVendor
	}
	if !isValidVendor(req.Vendor) {
		c.JSON(http.StatusBadRequest, response.Error(invalidVendorMessage()))
		return
	}

	if req.SNMPPort == 0 {
		req.SNMPPort = 161
	}
	if req.SNMPPort < 1 || req.SNMPPort > 65535 {
		c.JSON(http.StatusBadRequest, response.Error("Invalid SNMP port"))
		return
	}
	if req.SNMPVersion == "" {
		req.SNMPVersion = "2c"
	}
	// Require community string for v1/v2c (do not default to insecure "public")
	if req.SNMPCommunity == "" && (req.SNMPVersion == "1" || req.SNMPVersion == "2c") {
		c.JSON(http.StatusBadRequest, response.Error("SNMP community string is required for v1/v2c"))
		return
	}

	// Validate IP to prevent SSRF against internal services
	if !isValidExternalIP(req.IPAddress) {
		c.JSON(http.StatusBadRequest, response.Error("Invalid or disallowed IP address"))
		return
	}

	// Probe-managed devices cannot be tested from the API server
	if req.ProbeID != nil && *req.ProbeID > 0 {
		c.JSON(http.StatusOK, response.Success(gin.H{
			"success":       false,
			"probe_managed": true,
			"message":       "Device is managed by a remote probe. Direct test not available — the probe polls this device automatically.",
		}))
		return
	}

	cfg := &config.Config{
		SNMP: config.SNMPConfig{
			SNMPHost:   req.IPAddress,
			SNMPPort:   req.SNMPPort,
			Community:  req.SNMPCommunity,
			Version:    req.SNMPVersion,
			V3Username: req.SNMPV3Username,
			V3AuthType: req.SNMPV3AuthType,
			V3AuthPass: req.SNMPV3AuthPass,
			V3PrivType: req.SNMPV3PrivType,
			V3PrivPass: req.SNMPV3PrivPass,
			Timeout:    10 * time.Second,
			Retries:    1,
		},
	}

	client, err := newTestSNMPClient(cfg)
	if err != nil {
		log.Printf("TestDevice connect error for %s: %v", req.IPAddress, err)
		c.JSON(http.StatusOK, response.Success(gin.H{
			"success": false,
			"message": "Connection test failed: unable to reach device",
			"online":  false,
		}))
		return
	}
	defer client.Close()

	status, err := client.GetSystemStatus(req.Vendor)
	if err != nil {
		log.Printf("TestDevice poll error for %s: %v", req.IPAddress, err)
		c.JSON(http.StatusOK, response.Success(gin.H{
			"success": false,
			"message": "Connection test failed: device did not respond to SNMP query",
			"online":  false,
		}))
		return
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"success":  true,
		"message":  "Connected successfully",
		"online":   true,
		"hostname": status.Hostname,
		"version":  status.Version,
		"cpu":      status.CPUUsage,
		"memory":   status.MemoryUsage,
		"sessions": status.SessionCount,
		"uptime":   status.Uptime,
	}))
}

func (h *Handler) GetDeviceSecurityStats(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}
	// Unified parsing (v0.10.217, bundle D2). 720h cap retained for the
	// per-device process/security stats — going further back is unsafe
	// on busy fleets (millions of rows).
	hours := httputil.ParseHours(c)
	if hours > 720 {
		hours = 720
	}

	latest, err := db.GetLatestSecurityStats(uint(id))
	if err != nil {
		log.Printf("Device %d: failed to get latest security stats: %v", id, err)
	}
	// A failed history read must not answer 200 with history:null: the console
	// renders that as "no security samples", a false statement about the
	// device. (A missing latest row is the normal no-data case, hence only logged.)
	history, err := db.GetSecurityStatsHistory(uint(id), hours)
	if err != nil {
		httputil.InternalError(c, "Failed to get security stats history", err)
		return
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"latest":  latest,
		"history": history,
	}))
}

func (h *Handler) GetDeviceSDWANHealth(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	health, err := db.GetLatestSDWANHealth(uint(id))
	if err != nil {
		httputil.InternalError(c, "Failed to get SD-WAN health", err)
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"health": health}))
}

func (h *Handler) GetDeviceHAStatus(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	ha, err := db.GetLatestHAStatus(uint(id))
	if err != nil {
		httputil.InternalError(c, "Failed to get HA status", err)
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"ha_status": ha}))
}

func (h *Handler) GetDeviceConfigHistory(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	// In v0.10.198+ the table contains one row per logical config state thanks
	// to merge-into-latest, so this is always a simple newest-first list.
	// `?distinct=true` is accepted for one release for backward-compat with
	// older clients but is now a no-op (every row is already distinct).
	const displayLimit = 100

	// AUDIT-193: surface a count-query failure as a 500 (mirroring the Find below)
	// instead of discarding .Error, so total_all can never report 0 alongside a
	// populated revisions page when the count query transiently fails.
	var totalAll int64
	if err := db.Gorm().Model(&models.DeviceConfigRevision{}).Where("device_id = ?", uint(id)).Count(&totalAll).Error; err != nil {
		httputil.InternalError(c, "Failed to count config revisions", err)
		return
	}

	var revisions []models.DeviceConfigRevision
	if err := db.Gorm().Where("device_id = ?", uint(id)).
		Order("first_seen_at DESC").Limit(displayLimit).Find(&revisions).Error; err != nil {
		httputil.InternalError(c, "Failed to get config history", err)
		return
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"revisions":   revisions,
		"distinct":    true, // legacy field name; every row is already distinct now
		"total_all":   totalAll,
		"total_shown": len(revisions),
	}))
}

// GetDeviceConfigDiff returns an aligned line diff of two config revisions plus
// the per-object semantic diff. The line diff is computed server-side with a
// Myers O(ND) algorithm (configdiff.DiffLines) so an inserted/removed line no
// longer drifts every subsequent line into a false delta, and volatile masking
// participates in the alignment. The raw config text is intentionally NOT
// returned here — the line diff already carries the display text, and the
// view/download endpoints serve the full text when needed.
func (h *Handler) GetDeviceConfigDiff(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}
	fromID, err := strconv.ParseUint(c.Query("from"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid 'from' revision ID"))
		return
	}
	toID, err := strconv.ParseUint(c.Query("to"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid 'to' revision ID"))
		return
	}

	var fromRev, toRev models.DeviceConfigRevision
	if err := db.Gorm().Where("id = ? AND device_id = ?", uint(fromID), uint(id)).First(&fromRev).Error; err != nil {
		c.JSON(http.StatusNotFound, response.Error("'from' revision not found"))
		return
	}
	if err := db.Gorm().Where("id = ? AND device_id = ?", uint(toID), uint(id)).First(&toRev).Error; err != nil {
		c.JSON(http.StatusNotFound, response.Error("'to' revision not found"))
		return
	}

	// Look up the device's vendor so we know which volatile patterns the UI
	// should highlight as "(volatile — IV churn)" rather than red/green deltas.
	vendor := ""
	if dev, err := db.GetDevice(uint(id)); err == nil && dev != nil {
		vendor = dev.Vendor
	}
	patterns := configdiff.VolatilePatternsFor(vendor)

	// Semantic per-object diff + risk classification, computed server-side (the
	// FortiGate config parser lives in Go, not the browser). Empty for vendors
	// without an object parser — the UI then falls back to the line diff.
	rep := configdiff.Analyze(vendor, []byte(fromRev.ConfigText), []byte(toRev.ConfigText))

	// Aligned, volatile-aware line diff (Myers O(ND)), computed server-side.
	lineDiff := configdiff.DiffLines(vendor, []byte(fromRev.ConfigText), []byte(toRev.ConfigText))

	c.JSON(http.StatusOK, response.Success(gin.H{
		"from": gin.H{
			"id":                  fromRev.ID,
			"timestamp":           fromRev.Timestamp,
			"checksum":            fromRev.Checksum,
			"normalized_checksum": fromRev.NormalizedChecksum,
			"trigger_source":      fromRev.TriggerSource,
			"backup_quality":      fromRev.BackupQuality,
			"changed_by":          fromRev.ChangedBy,
			"change_method":       fromRev.ChangeMethod,
			"attributed":          fromRev.Attributed,
			"attribution_checked": fromRev.AttributionChecked,
		},
		"to": gin.H{
			"id":                  toRev.ID,
			"timestamp":           toRev.Timestamp,
			"checksum":            toRev.Checksum,
			"normalized_checksum": toRev.NormalizedChecksum,
			"trigger_source":      toRev.TriggerSource,
			"backup_quality":      toRev.BackupQuality,
			"changed_by":          toRev.ChangedBy,
			"change_method":       toRev.ChangeMethod,
			"attributed":          toRev.Attributed,
			"attribution_checked": toRev.AttributionChecked,
		},
		"vendor":            vendor,
		"volatile_patterns": patterns,
		"object_changes":    rep.ObjectChanges,
		"summary":           rep.Summary,
		"line_diff":         lineDiff,
	}))
}

func (h *Handler) GetDeviceConfigRevisionDownload(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}
	revID, err := strconv.ParseUint(c.Param("revId"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid revision ID"))
		return
	}

	var rev models.DeviceConfigRevision
	if err := db.Gorm().Where("id = ? AND device_id = ?", uint(revID), uint(id)).First(&rev).Error; err != nil {
		c.JSON(http.StatusNotFound, response.Error("Config revision not found"))
		return
	}

	c.Header("Content-Type", "text/plain")
	c.Header("Content-Disposition", "attachment; filename=config_"+strconv.FormatUint(uint64(rev.DeviceID), 10)+"_"+strconv.FormatUint(uint64(rev.ID), 10)+".txt")
	c.String(http.StatusOK, rev.ConfigText)
}

func (h *Handler) GetDeviceConfigRevision(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}
	revID, err := strconv.ParseUint(c.Param("revId"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid revision ID"))
		return
	}

	var rev models.DeviceConfigRevision
	if err := db.Gorm().Where("id = ? AND device_id = ?", uint(revID), uint(id)).First(&rev).Error; err != nil {
		c.JSON(http.StatusNotFound, response.Error("Config revision not found"))
		return
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"revision": gin.H{
			"id":          rev.ID,
			"device_id":   rev.DeviceID,
			"timestamp":   rev.Timestamp,
			"checksum":    rev.Checksum,
			"config_text": rev.ConfigText,
			"length":      rev.Length,
		},
	}))
}

func (h *Handler) DeleteDeviceConfigRevision(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}
	revID, err := strconv.ParseUint(c.Param("revId"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid revision ID"))
		return
	}

	result := db.Gorm().Where("id = ? AND device_id = ?", uint(revID), uint(id)).Delete(&models.DeviceConfigRevision{})
	if result.Error != nil {
		// AUDIT-256: log/surface result.Error, not the stale `err` (the revID
		// strconv error, which is nil here) — otherwise the real DB failure was
		// neither logged nor reflected in the 500.
		httputil.InternalError(c, "Failed to delete config revision", result.Error)
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, response.Error("Config revision not found"))
		return
	}

	c.JSON(http.StatusOK, response.Success(gin.H{"deleted": true}))
}

func (h *Handler) GetDeviceProcessHistory(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	from := c.Query("from")
	to := c.Query("to")
	limit := 100
	if l, err := strconv.Atoi(c.Query("limit")); err == nil && l > 0 && l <= 500 {
		limit = l
	}

	query := db.Gorm().Where("device_id = ?", uint(id)).Order("timestamp DESC").Limit(limit)
	if from != "" {
		if t, err := time.Parse(time.RFC3339, from); err == nil {
			query = query.Where("timestamp >= ?", t)
		}
	}
	if to != "" {
		if t, err := time.Parse(time.RFC3339, to); err == nil {
			query = query.Where("timestamp <= ?", t)
		}
	}

	var stats []models.ProcessStats
	if err := query.Find(&stats).Error; err != nil {
		httputil.InternalError(c, "Failed to get process history", err)
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"process_stats": stats}))
}

func (h *Handler) GetDeviceInterfaceErrors(c *gin.Context) {
	db := h.reqDB(c)
	if db == nil {
		c.JSON(http.StatusServiceUnavailable, response.Error("Database not available"))
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid device ID"))
		return
	}

	iface := c.Query("interface")
	from := c.Query("from")
	to := c.Query("to")
	limit := 100
	if l, err := strconv.Atoi(c.Query("limit")); err == nil && l > 0 && l <= 500 {
		limit = l
	}

	query := db.Gorm().Where("device_id = ?", uint(id)).Order("timestamp DESC").Limit(limit)
	if iface != "" {
		query = query.Where("interface = ?", iface)
	}
	if from != "" {
		if t, err := time.Parse(time.RFC3339, from); err == nil {
			query = query.Where("timestamp >= ?", t)
		}
	}
	if to != "" {
		if t, err := time.Parse(time.RFC3339, to); err == nil {
			query = query.Where("timestamp <= ?", t)
		}
	}

	var errs []models.InterfaceErrors
	if err := query.Find(&errs).Error; err != nil {
		httputil.InternalError(c, "Failed to get interface errors", err)
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"interface_errors": errs}))
}

// sflowIfStatus decodes the sFlow v5 generic interface counter ifStatus bit
// field (sflow_version_5.txt: "bit 0 = ifAdminStatus (0 = down, 1 = up),
// bit 1 = ifOperStatus (0 = down, 1 = up)") into the InterfaceStats
// Status / AdminStatus vocabulary the SNMP poller writes ("up" / "down"), so
// an sFlow-only interface card renders the same way as a polled one. The
// pre-fix code treated every non-zero value as "up", so an admin-up /
// oper-down interface (ifStatus 1) was shown as up.
//
// 0 is kept as "unknown" with no admin status: it is both "admin down, oper
// down" on the wire and "field absent" (the relay struct marks if_status
// omitempty), and the two cannot be told apart here.
func sflowIfStatus(bits uint32) (status, adminStatus string) {
	if bits == 0 {
		return "unknown", ""
	}
	status, adminStatus = "down", "down"
	if bits&0x1 != 0 {
		adminStatus = "up"
	}
	if bits&0x2 != 0 {
		status = "up"
	}
	return status, adminStatus
}
