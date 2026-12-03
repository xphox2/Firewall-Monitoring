package snmp

import (
	"strings"
	"time"

	"firewall-mon/internal/models"

	"github.com/gosnmp/gosnmp"
)

// Palo Alto Networks SNMP OIDs — PAN-COMMON-MIB + standard MIBs.
// Enterprise OID: .1.3.6.1.4.1.25461
var (
	// --- SNMPv2-MIB system scalars ---
	paOIDSysName   = ".1.3.6.1.2.1.1.5.0"
	paOIDSysUpTime = ".1.3.6.1.2.1.1.3.0"

	// --- PAN-COMMON-MIB panSys (.1.3.6.1.4.1.25461.2.1.2.1) ---
	paOIDSwVersion     = ".1.3.6.1.4.1.25461.2.1.2.1.1.0"
	paOIDHwVersion     = ".1.3.6.1.4.1.25461.2.1.2.1.2.0"
	paOIDSerialNumber  = ".1.3.6.1.4.1.25461.2.1.2.1.3.0"
	paOIDAvVersion     = ".1.3.6.1.4.1.25461.2.1.2.1.8.0"
	paOIDThreatVersion = ".1.3.6.1.4.1.25461.2.1.2.1.9.0"

	// --- PAN-COMMON-MIB panSession (.1.3.6.1.4.1.25461.2.1.2.3) ---
	paOIDSessionUtil   = ".1.3.6.1.4.1.25461.2.1.2.3.1.0"
	paOIDSessionMax    = ".1.3.6.1.4.1.25461.2.1.2.3.2.0"
	paOIDSessionActive = ".1.3.6.1.4.1.25461.2.1.2.3.3.0"

	// --- PAN-COMMON-MIB GlobalProtect gateway ---
	paOIDGPActiveTunnels = ".1.3.6.1.4.1.25461.2.1.2.5.1.3.0"
	paOIDGPMaxTunnels    = ".1.3.6.1.4.1.25461.2.1.2.5.1.2.0"

	// --- HOST-RESOURCES-MIB CPU ---
	paBaseOIDProcessor  = ".1.3.6.1.2.1.25.3.3.1"
	paOIDProcessorLoad  = ".1.3.6.1.2.1.25.3.3.1.2"
	paOIDProcessorLoad1 = ".1.3.6.1.2.1.25.3.3.1.2.1" // Management plane CPU
)

// PaloAltoProfile implements VendorProfile for Palo Alto Networks firewalls.
type PaloAltoProfile struct{}

func init() {
	RegisterVendor(&PaloAltoProfile{})
}

func (p *PaloAltoProfile) Name() string { return "paloalto" }

func (p *PaloAltoProfile) SystemOIDs() []string {
	return []string{
		paOIDSysName,
		paOIDSysUpTime,
		paOIDSwVersion,
		paOIDHwVersion,
		paOIDSerialNumber,
		paOIDProcessorLoad1,
		paOIDSessionActive,
		paOIDSessionMax,
		paOIDSessionUtil,
		paOIDAvVersion,
		paOIDThreatVersion,
		paOIDGPActiveTunnels,
		paOIDGPMaxTunnels,
	}
}

func (p *PaloAltoProfile) ParseSystemStatus(pdus []gosnmp.SnmpPDU) *models.SystemStatus {
	status := &models.SystemStatus{Timestamp: time.Now()}

	for _, pdu := range pdus {
		if !isValidPDU(pdu) {
			continue
		}
		switch pdu.Name {
		case paOIDSysName:
			status.Hostname = safeString(pdu.Value)
		case paOIDSwVersion:
			status.Version = "PAN-OS " + safeString(pdu.Value)
		case paOIDSysUpTime:
			ticks := gosnmp.ToBigInt(pdu.Value).Uint64()
			status.Uptime = ticks // AUDIT-220: store RAW hundredths (the consumer FormatUptime divides by 100 once; pre-dividing here was a latent 100x error should this legacy single-device path ever select a non-FortiGate profile — same fix as the collector profiles).
		case paOIDProcessorLoad1:
			status.CPUUsage = float64(gosnmp.ToBigInt(pdu.Value).Int64())
		case paOIDSessionActive:
			status.SessionCount = int(gosnmp.ToBigInt(pdu.Value).Int64())
		case paOIDAvVersion:
			status.AVVersion = safeString(pdu.Value)
		case paOIDThreatVersion:
			status.IPSVersion = safeString(pdu.Value)
		case paOIDGPActiveTunnels:
			status.SSLVPNTunnels = int(gosnmp.ToBigInt(pdu.Value).Int64())
		}
	}

	return status
}

// VPN: Palo Alto tunnel.* interfaces are IPSec VTI tunnels visible in IF-MIB.
// No pollable IPSec SA table exists — only SNMP traps for tunnel up/down.

func (p *PaloAltoProfile) VPNBaseOID() string { return BaseOIDInterface }

func (p *PaloAltoProfile) ParseVPNStatus(pdus []gosnmp.SnmpPDU) []models.VPNStatus {
	return parsePaloAltoVPNFromInterfacePDUs(pdus)
}

// paIfData holds interface data for Palo Alto VPN detection.
type paIfData struct {
	name     string
	operUp   bool
	bytesIn  uint64
	bytesOut uint64
}

func parsePaloAltoVPNFromInterfacePDUs(pdus []gosnmp.SnmpPDU) []models.VPNStatus {
	interfaces := make(map[int]*paIfData)

	for _, pdu := range pdus {
		if !isValidPDU(pdu) {
			continue
		}
		name := pdu.Name

		if strings.HasPrefix(name, OIDIfDescr+".") {
			idx := getIndexFromOID(name, OIDIfDescr)
			if idx < 0 {
				continue
			}
			ifd := getOrCreatePAIf(interfaces, idx)
			ifd.name = safeString(pdu.Value)
		} else if strings.HasPrefix(name, OIDIfOperStatus+".") {
			idx := getIndexFromOID(name, OIDIfOperStatus)
			if idx < 0 {
				continue
			}
			ifd := getOrCreatePAIf(interfaces, idx)
			ifd.operUp = gosnmp.ToBigInt(pdu.Value).Int64() == 1
		} else if strings.HasPrefix(name, OIDIfInOctets+".") {
			idx := getIndexFromOID(name, OIDIfInOctets)
			if idx < 0 {
				continue
			}
			ifd := getOrCreatePAIf(interfaces, idx)
			ifd.bytesIn = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
		} else if strings.HasPrefix(name, OIDIfOutOctets+".") {
			idx := getIndexFromOID(name, OIDIfOutOctets)
			if idx < 0 {
				continue
			}
			ifd := getOrCreatePAIf(interfaces, idx)
			ifd.bytesOut = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
		}
		// 64-bit counters from ifXTable
		if strings.HasPrefix(name, OIDIfHCInOctets+".") {
			idx := getIndexFromOID(name, OIDIfHCInOctets)
			if idx < 0 {
				continue
			}
			ifd := getOrCreatePAIf(interfaces, idx)
			ifd.bytesIn = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
		} else if strings.HasPrefix(name, OIDIfHCOutOctets+".") {
			idx := getIndexFromOID(name, OIDIfHCOutOctets)
			if idx < 0 {
				continue
			}
			ifd := getOrCreatePAIf(interfaces, idx)
			ifd.bytesOut = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
		}
	}

	now := time.Now()
	var result []models.VPNStatus

	for _, ifd := range interfaces {
		lower := strings.ToLower(ifd.name)
		if !strings.HasPrefix(lower, "tunnel.") {
			continue
		}

		vpnStatus := "down"
		state := "inactive"
		if ifd.operUp {
			vpnStatus = "up"
			state = "active"
		}

		result = append(result, models.VPNStatus{
			Timestamp:  now,
			TunnelName: ifd.name,
			TunnelType: "ipsec",
			Status:     vpnStatus,
			State:      state,
			BytesIn:    ifd.bytesIn,
			BytesOut:   ifd.bytesOut,
		})
	}

	return result
}

func getOrCreatePAIf(m map[int]*paIfData, idx int) *paIfData {
	if v, ok := m[idx]; ok {
		return v
	}
	v := &paIfData{}
	m[idx] = v
	return v
}

// Processors: HOST-RESOURCES-MIB hrProcessorLoad.
// Index 1 = management plane, 2 = data plane system, 3+ = data plane packet processors.

func (p *PaloAltoProfile) ProcessorBaseOID() string { return paBaseOIDProcessor }

func (p *PaloAltoProfile) ParseProcessors(pdus []gosnmp.SnmpPDU) []models.ProcessorStats {
	now := time.Now()
	var result []models.ProcessorStats
	for _, pdu := range pdus {
		if !isValidPDU(pdu) {
			continue
		}
		if strings.HasPrefix(pdu.Name, paOIDProcessorLoad+".") {
			idx := getIndexFromOID(pdu.Name, paOIDProcessorLoad)
			if idx < 0 {
				continue
			}
			result = append(result, models.ProcessorStats{
				Timestamp: now,
				Index:     idx,
				Usage:     float64(gosnmp.ToBigInt(pdu.Value).Int64()),
			})
		}
	}
	return result
}

// HA: Palo Alto exposes HA state as scalar OIDs in PAN-COMMON-MIB.

func (p *PaloAltoProfile) HABaseOID() string { return "" }

func (p *PaloAltoProfile) ParseHAStatus(_ []gosnmp.SnmpPDU) []models.HAStatus {
	return nil
}

// Traps: PAN-TRAPS-MIB notifications.

func (p *PaloAltoProfile) TrapOIDs() map[string]TrapDef {
	return map[string]TrapDef{
		".1.3.6.1.4.1.25461.2.1.3.2.0.1746": {Type: "vpn-tunnel-up", Severity: "info"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.1747": {Type: "vpn-tunnel-down", Severity: "critical"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.801":  {Type: "ha-state-change", Severity: "warning"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.803":  {Type: "ha-dataplane-down", Severity: "critical"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.826":  {Type: "ha-split-brain", Severity: "critical"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.900":  {Type: "hw-disk-error", Severity: "critical"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.913":  {Type: "hw-ps-failure", Severity: "critical"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.916":  {Type: "hw-fan-failure", Severity: "critical"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.700":  {Type: "gp-login-success", Severity: "info"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.701":  {Type: "gp-login-failed", Severity: "warning"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.702":  {Type: "gp-logout", Severity: "info"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.600":  {Type: "system-general", Severity: "info"},
		".1.3.6.1.4.1.25461.2.1.3.2.0.4":    {Type: "threat-detected", Severity: "critical"},
	}
}
