package snmp

import (
	"strings"
	"time"

	"firewall-mon/internal/models"

	"github.com/gosnmp/gosnmp"
)

// Firewalla SNMP OIDs — standard Linux MIBs (Net-SNMP / UCD-SNMP-MIB / HOST-RESOURCES-MIB).
// Firewalla runs Ubuntu Linux; SNMP requires manual snmpd installation.
var (
	// --- SNMPv2-MIB system scalars ---
	fwOIDSysDescr  = ".1.3.6.1.2.1.1.1.0"
	fwOIDSysUpTime = ".1.3.6.1.2.1.1.3.0"
	fwOIDSysName   = ".1.3.6.1.2.1.1.5.0"

	// --- UCD-SNMP-MIB CPU (1.3.6.1.4.1.2021.11) ---
	fwOIDCpuUser   = ".1.3.6.1.4.1.2021.11.9.0"  // ssCpuRawUser (%)
	fwOIDCpuSystem = ".1.3.6.1.4.1.2021.11.10.0" // ssCpuRawSystem (%)
	fwOIDCpuIdle   = ".1.3.6.1.4.1.2021.11.11.0" // ssCpuRawIdle (%)

	// --- UCD-SNMP-MIB Memory (1.3.6.1.4.1.2021.4) ---
	fwOIDMemTotalReal = ".1.3.6.1.4.1.2021.4.5.0"  // memTotalReal (kB)
	fwOIDMemAvailReal = ".1.3.6.1.4.1.2021.4.6.0"  // memAvailReal (kB)
	fwOIDMemBuffer    = ".1.3.6.1.4.1.2021.4.14.0" // memBuffer (kB)
	fwOIDMemCached    = ".1.3.6.1.4.1.2021.4.15.0" // memCached (kB)
	fwOIDMemTotalSwap = ".1.3.6.1.4.1.2021.4.3.0"  // memTotalSwap (kB)

	// --- HOST-RESOURCES-MIB Processor (1.3.6.1.2.1.25.3.3.1) ---
	fwBaseOIDProcessor = ".1.3.6.1.2.1.25.3.3.1"
	fwOIDProcessorLoad = ".1.3.6.1.2.1.25.3.3.1.2" // hrProcessorLoad (%)
)

// FirewallaProfile implements VendorProfile for Firewalla devices.
// Firewalla runs Ubuntu Linux — all metrics come from standard Linux SNMP MIBs.
// VPN, HA, security stats, SD-WAN, and license info are not available via SNMP.
type FirewallaProfile struct{}

func init() {
	RegisterVendor(&FirewallaProfile{})
}

func (fw *FirewallaProfile) Name() string { return "firewalla" }

func (fw *FirewallaProfile) SystemOIDs() []string {
	return []string{
		fwOIDSysName,
		fwOIDSysDescr,
		fwOIDSysUpTime,
		fwOIDCpuUser,
		fwOIDCpuSystem,
		fwOIDCpuIdle,
		fwOIDMemTotalReal,
		fwOIDMemAvailReal,
		fwOIDMemBuffer,
		fwOIDMemCached,
		fwOIDMemTotalSwap,
	}
}

func (fw *FirewallaProfile) ParseSystemStatus(pdus []gosnmp.SnmpPDU) *models.SystemStatus {
	status := &models.SystemStatus{Timestamp: time.Now()}
	var cpuUser, cpuSystem, cpuIdle int64
	var memTotalKB, memAvailKB, memBufferKB, memCachedKB int64

	for _, pdu := range pdus {
		if !isValidPDU(pdu) {
			continue
		}
		switch pdu.Name {
		case fwOIDSysName:
			status.Hostname = safeString(pdu.Value)
		case fwOIDSysDescr:
			status.Version = extractFirewallaVersion(safeString(pdu.Value))
		case fwOIDSysUpTime:
			// sysUpTime is in hundredths of a second; store it RAW (AUDIT-220)
			ticks := gosnmp.ToBigInt(pdu.Value).Uint64()
			status.Uptime = ticks // AUDIT-220: store RAW hundredths (the consumer FormatUptime divides by 100 once; pre-dividing here was a latent 100x error should this legacy single-device path ever select a non-FortiGate profile — same fix as the collector profiles).
		case fwOIDCpuUser:
			cpuUser = gosnmp.ToBigInt(pdu.Value).Int64()
		case fwOIDCpuSystem:
			cpuSystem = gosnmp.ToBigInt(pdu.Value).Int64()
		case fwOIDCpuIdle:
			cpuIdle = gosnmp.ToBigInt(pdu.Value).Int64()
		case fwOIDMemTotalReal:
			memTotalKB = gosnmp.ToBigInt(pdu.Value).Int64()
		case fwOIDMemAvailReal:
			memAvailKB = gosnmp.ToBigInt(pdu.Value).Int64()
		case fwOIDMemBuffer:
			memBufferKB = gosnmp.ToBigInt(pdu.Value).Int64()
		case fwOIDMemCached:
			memCachedKB = gosnmp.ToBigInt(pdu.Value).Int64()
		}
	}

	// CPU: compute usage from user+system, or from 100-idle as fallback
	total := cpuUser + cpuSystem + cpuIdle
	if total > 0 {
		status.CPUUsage = float64(cpuUser+cpuSystem) / float64(total) * 100
	} else if cpuIdle > 0 {
		status.CPUUsage = float64(100 - cpuIdle)
	}

	// Memory: Linux "used" = total - available - buffers - cached
	if memTotalKB > 0 {
		status.MemoryTotal = uint64(memTotalKB / 1024) // Convert kB to MB
		usedKB := memTotalKB - memAvailKB - memBufferKB - memCachedKB
		if usedKB < 0 {
			usedKB = memTotalKB - memAvailKB
		}
		status.MemoryUsage = float64(usedKB) / float64(memTotalKB) * 100
	}

	return status
}

// extractFirewallaVersion extracts a useful version string from sysDescr.
func extractFirewallaVersion(sysDescr string) string {
	if sysDescr == "" {
		return ""
	}
	parts := strings.Fields(sysDescr)
	if len(parts) >= 3 && strings.EqualFold(parts[0], "Linux") {
		return "Linux " + parts[2]
	}
	if len(sysDescr) > 80 {
		return sysDescr[:80]
	}
	return sysDescr
}

// VPN: Detected via IF-MIB interface name patterns.
// WireGuard (wg*), OpenVPN (tun*/tap*), and IPSec VTI (vti*) interfaces
// are real OS interfaces on Linux with status and traffic counters.

func (fw *FirewallaProfile) VPNBaseOID() string { return BaseOIDInterface }

func (fw *FirewallaProfile) ParseVPNStatus(pdus []gosnmp.SnmpPDU) []models.VPNStatus {
	return parseLinuxVPNFromInterfacePDUs(pdus)
}

// SSL-VPN: Not applicable for Firewalla.

// Processors: HOST-RESOURCES-MIB hrProcessorTable for per-CPU load.

func (fw *FirewallaProfile) ProcessorBaseOID() string { return fwBaseOIDProcessor }

func (fw *FirewallaProfile) ParseProcessors(pdus []gosnmp.SnmpPDU) []models.ProcessorStats {
	now := time.Now()
	var result []models.ProcessorStats
	for _, pdu := range pdus {
		if !isValidPDU(pdu) {
			continue
		}
		if strings.HasPrefix(pdu.Name, fwOIDProcessorLoad+".") {
			idx := getIndexFromOID(pdu.Name, fwOIDProcessorLoad)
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

// HA: Firewalla does not support HA clustering.

func (fw *FirewallaProfile) HABaseOID() string { return "" }

func (fw *FirewallaProfile) ParseHAStatus(pdus []gosnmp.SnmpPDU) []models.HAStatus {
	return nil
}

// Traps: No Firewalla-specific SNMP traps.

func (fw *FirewallaProfile) TrapOIDs() map[string]TrapDef {
	return nil
}
