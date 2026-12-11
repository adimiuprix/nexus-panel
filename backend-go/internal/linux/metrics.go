package linux

import (
	"math"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nexus-panel-go/internal/models"
)

type LiveMetrics struct {
	CPUPercent    float64
	Load1         float64
	Load5         float64
	Load15        float64
	RAMTotalGB    float64
	RAMUsedGB     float64
	SwapTotalGB   float64
	SwapUsedGB    float64
	DiskTotalGB   float64
	DiskUsedGB    float64
	DiskReadMBps  float64
	DiskWriteMBps float64
	NetInMbps     float64
	NetOutMbps    float64
	UptimeSeconds int64
	ProcessCount  int
	Hostname      string
	PublicIP      string
	OS            string
	KernelVersion string
	Architecture  string
	CPUModel      string
	CPUCores      int
	Partitions    []models.DiskPartition
	Interfaces    []models.NetworkInterface
	CollectedAt   time.Time
}

type cpuStat struct {
	idle  uint64
	total uint64
}

var (
	metricsMu       sync.RWMutex
	cachedMetrics   LiveMetrics
	metricsInited   bool
	prevCPU         *cpuStat
	prevNetRx       uint64
	prevNetTx       uint64
	hasPrevNet      bool
	prevDiskReadB   uint64
	prevDiskWriteB  uint64
	hasPrevDisk     bool
	prevCollectedAt time.Time
	numOnlyRe       = regexp.MustCompile(`^\d+$`)
)

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func bytesToGB(b uint64) float64 {
	return round2(float64(b) / (1024 * 1024 * 1024))
}

func readCPUStat() *cpuStat {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "cpu ") {
		return nil
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 5 {
		return nil
	}
	var vals []uint64
	var total uint64
	for _, f := range fields[1:] {
		n, _ := strconv.ParseUint(f, 10, 64)
		vals = append(vals, n)
		total += n
	}
	idle := vals[3]
	if len(vals) > 4 {
		idle += vals[4]
	}
	return &cpuStat{idle: idle, total: total}
}

func readLoadAvg() (float64, float64, float64) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return round2(l1), round2(l5), round2(l15)
}

func readUptimeSeconds() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	f, _ := strconv.ParseFloat(fields[0], 64)
	return int64(f)
}

func readKernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err == nil {
		return strings.TrimSpace(string(data))
	}
	return runtime.GOOS
}

func readCPUModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "model name") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
					return strings.TrimSpace(parts[1])
				}
			}
		}
	}
	return strconv.Itoa(runtime.NumCPU()) + " vCPU"
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err == nil {
		var name, ver string
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
			}
			if strings.HasPrefix(line, "NAME=") {
				name = strings.Trim(strings.TrimPrefix(line, "NAME="), `"`)
			}
			if strings.HasPrefix(line, "VERSION_ID=") {
				ver = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
			}
		}
		if name != "" && ver != "" {
			return name + " " + ver
		}
		if name != "" {
			return name
		}
	}
	if runtime.GOOS == "linux" {
		return "Linux"
	}
	return runtime.GOOS
}

func readMemoryStats() (ramTotal, ramUsed, swapTotal, swapUsed float64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, 0
	}
	vals := make(map[string]uint64)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			key := strings.TrimSuffix(fields[0], ":")
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				vals[key] = kb * 1024
			}
		}
	}
	if total, ok := vals["MemTotal"]; ok && total > 0 {
		avail := vals["MemAvailable"]
		if avail == 0 {
			avail = vals["MemFree"]
		}
		var used uint64
		if total > avail {
			used = total - avail
		}
		ramTotal = bytesToGB(total)
		ramUsed = bytesToGB(used)
	}
	if st, ok := vals["SwapTotal"]; ok {
		sf := vals["SwapFree"]
		var su uint64
		if st > sf {
			su = st - sf
		}
		swapTotal = bytesToGB(st)
		swapUsed = bytesToGB(su)
	}
	return
}

func readProcessCount() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if numOnlyRe.MatchString(e.Name()) {
			count++
		}
	}
	return count
}

func statfs(path string) (total uint64, used uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	bsize := uint64(st.Bsize)
	total = st.Blocks * bsize
	free := st.Bfree * bsize
	if total > free {
		used = total - free
	}
	return total, used, true
}

func readDiskUsage() (float64, float64, []models.DiskPartition) {
	partitions := make([]models.DiskPartition, 0)
	var diskTotal, diskUsed float64

	if total, used, ok := statfs("/"); ok {
		diskTotal = bytesToGB(total)
		diskUsed = bytesToGB(used)
		partitions = append(partitions, models.DiskPartition{
			MountPoint: "/",
			Filesystem: "overlay",
			UsedGB:     diskUsed,
			TotalGB:    diskTotal,
		})
	}

	if mounts, err := os.ReadFile("/proc/mounts"); err == nil {
		seen := map[string]struct{}{"/": {}}
		for _, line := range strings.Split(string(mounts), "\n") {
			if len(partitions) >= 4 {
				break
			}
			parts := strings.Fields(line)
			if len(parts) < 3 {
				continue
			}
			dev, mountPoint, fsType := parts[0], parts[1], parts[2]
			if !strings.HasPrefix(dev, "/dev/") {
				continue
			}
			if _, exists := seen[mountPoint]; exists {
				if mountPoint == "/" && len(partitions) > 0 {
					partitions[0].Filesystem = fsType
				}
				continue
			}
			seen[mountPoint] = struct{}{}
			total, used, ok := statfs(mountPoint)
			if !ok || total == 0 {
				continue
			}
			partitions = append(partitions, models.DiskPartition{
				MountPoint: mountPoint,
				Filesystem: fsType,
				UsedGB:     bytesToGB(used),
				TotalGB:    bytesToGB(total),
			})
		}
	}
	return diskTotal, diskUsed, partitions
}

func readNetIOBytes() (rx uint64, tx uint64, ok bool) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) <= 2 {
		return 0, 0, false
	}
	for _, line := range lines[2:] {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "" || iface == "lo" {
			continue
		}
		cols := strings.Fields(line[idx+1:])
		if len(cols) >= 9 {
			r, _ := strconv.ParseUint(cols[0], 10, 64)
			t, _ := strconv.ParseUint(cols[8], 10, 64)
			rx += r
			tx += t
		}
	}
	return rx, tx, true
}

func readDiskIOBytes() (readB uint64, writeB uint64, ok bool) {
	data, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		cols := strings.Fields(line)
		if len(cols) < 10 {
			continue
		}
		dev := cols[2]
		if dev == "" || strings.HasPrefix(dev, "loop") || strings.HasPrefix(dev, "ram") {
			continue
		}
		rSec, _ := strconv.ParseUint(cols[5], 10, 64)
		wSec, _ := strconv.ParseUint(cols[9], 10, 64)
		readB += rSec * 512
		writeB += wSec * 512
	}
	return readB, writeB, true
}

func collectInterfaces() ([]models.NetworkInterface, string) {
	result := make([]models.NetworkInterface, 0)
	publicIP := ""

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			lower := strings.ToLower(iface.Name)
			if lower == "lo" || strings.HasPrefix(lower, "docker") || strings.HasPrefix(lower, "br-") {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			ipv4 := ""
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if v4 := ip.To4(); v4 != nil {
					s := v4.String()
					if s != "127.0.0.1" {
						ipv4 = s
						break
					}
				}
			}
			if ipv4 == "" {
				continue
			}
			if publicIP == "" {
				publicIP = ipv4
			}
			result = append(result, models.NetworkInterface{
				Name: iface.Name,
				IPv4: ipv4,
			})
			if len(result) >= 4 {
				break
			}
		}
	}

	if publicIP == "" {
		publicIP = "127.0.0.1"
	}
	return result, publicIP
}

func collectMetricsLocked() LiveMetrics {
	now := time.Now()
	elapsedSec := 0.0
	if !prevCollectedAt.IsZero() {
		elapsedSec = now.Sub(prevCollectedAt).Seconds()
		if elapsedSec < 0.1 {
			elapsedSec = 0.1
		}
	}

	var cpuPct float64
	curCPU := readCPUStat()
	if curCPU != nil && prevCPU != nil && curCPU.total > prevCPU.total {
		totalDelta := float64(curCPU.total - prevCPU.total)
		var idleDelta float64
		if curCPU.idle > prevCPU.idle {
			idleDelta = float64(curCPU.idle - prevCPU.idle)
		}
		cpuPct = round1(math.Max(0, math.Min(100, ((totalDelta-idleDelta)/totalDelta)*100)))
	}
	prevCPU = curCPU

	load1, load5, load15 := readLoadAvg()
	ramTotal, ramUsed, swapTotal, swapUsed := readMemoryStats()
	diskTotal, diskUsed, partitions := readDiskUsage()

	var diskReadMBps, diskWriteMBps float64
	if rB, wB, ok := readDiskIOBytes(); ok {
		if hasPrevDisk && elapsedSec > 0 {
			if rB >= prevDiskReadB {
				diskReadMBps = round1(float64(rB-prevDiskReadB) / elapsedSec / (1024 * 1024))
			}
			if wB >= prevDiskWriteB {
				diskWriteMBps = round1(float64(wB-prevDiskWriteB) / elapsedSec / (1024 * 1024))
			}
		}
		prevDiskReadB, prevDiskWriteB, hasPrevDisk = rB, wB, true
	}

	var netInMbps, netOutMbps float64
	if rx, tx, ok := readNetIOBytes(); ok {
		if hasPrevNet && elapsedSec > 0 {
			if rx >= prevNetRx {
				netInMbps = round1((float64(rx-prevNetRx) * 8) / elapsedSec / 1_000_000)
			}
			if tx >= prevNetTx {
				netOutMbps = round1((float64(tx-prevNetTx) * 8) / elapsedSec / 1_000_000)
			}
		}
		prevNetRx, prevNetTx, hasPrevNet = rx, tx, true
	}

	prevCollectedAt = now
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "nexus-panel"
	}
	cores := runtime.NumCPU()
	if cores < 1 {
		cores = 1
	}
	ifaces, publicIP := collectInterfaces()

	return LiveMetrics{
		CPUPercent:    cpuPct,
		Load1:         load1,
		Load5:         load5,
		Load15:        load15,
		RAMTotalGB:    ramTotal,
		RAMUsedGB:     ramUsed,
		SwapTotalGB:   swapTotal,
		SwapUsedGB:    swapUsed,
		DiskTotalGB:   diskTotal,
		DiskUsedGB:    diskUsed,
		DiskReadMBps:  diskReadMBps,
		DiskWriteMBps: diskWriteMBps,
		NetInMbps:     netInMbps,
		NetOutMbps:    netOutMbps,
		UptimeSeconds: readUptimeSeconds(),
		ProcessCount:  readProcessCount(),
		Hostname:      hostname,
		PublicIP:      publicIP,
		OS:            readOSPrettyName(),
		KernelVersion: readKernelRelease(),
		Architecture:  runtime.GOARCH,
		CPUModel:      readCPUModel(),
		CPUCores:      cores,
		Partitions:    partitions,
		Interfaces:    ifaces,
		CollectedAt:   now,
	}
}

func StartMetricsCollector() {
	metricsMu.Lock()
	if !metricsInited {
		cachedMetrics = collectMetricsLocked()
		metricsInited = true
	}
	metricsMu.Unlock()

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			metricsMu.Lock()
			cachedMetrics = collectMetricsLocked()
			metricsMu.Unlock()
		}
	}()
}

func GetCachedMetrics() LiveMetrics {
	metricsMu.RLock()
	inited := metricsInited
	m := cachedMetrics
	metricsMu.RUnlock()
	if !inited {
		metricsMu.Lock()
		if !metricsInited {
			cachedMetrics = collectMetricsLocked()
			metricsInited = true
		}
		m = cachedMetrics
		metricsMu.Unlock()
	}
	return m
}

func BuildLiveVpsHost() models.VpsHost {
	m := GetCachedMetrics()
	return models.VpsHost{
		Hostname:       m.Hostname,
		IPAddress:      m.PublicIP,
		PublicIP:       m.PublicIP,
		OS:             m.OS,
		KernelVersion:  m.KernelVersion,
		Architecture:   m.Architecture,
		CPUModel:       m.CPUModel,
		CPUCores:       m.CPUCores,
		RAMTotalGB:     m.RAMTotalGB,
		RAMUsedGB:      m.RAMUsedGB,
		SwapTotalGB:    m.SwapTotalGB,
		SwapUsedGB:     m.SwapUsedGB,
		DiskTotalGB:    m.DiskTotalGB,
		DiskUsedGB:     m.DiskUsedGB,
		CPUUsage:       m.CPUPercent,
		LoadAverage:    [3]float64{m.Load1, m.Load5, m.Load15},
		NetworkInMbps:  m.NetInMbps,
		NetworkOutMbps: m.NetOutMbps,
		UptimeSeconds:  m.UptimeSeconds,
		ProcessCount:   m.ProcessCount,
		Status:         "online",
		Partitions:     m.Partitions,
		Interfaces:     m.Interfaces,
	}
}
