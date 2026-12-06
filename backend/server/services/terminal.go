package services

// Port of server/services/TerminalService.ts

import (
	"fmt"
	"math"
	"strings"

	"nexus-panel/backend/server"
	"nexus-panel/backend/types"
)

type TerminalService struct{ BaseService }

func (s *TerminalService) ExecTerminalCommand(actor types.UserAccount, serverId string, command string, ipAddress string) map[string]any {
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return map[string]any{"error": "Empty command."}
	}

	resolvedServerId := s.ResolveServerId(serverId)
	srvRow, _ := server.GetMap("SELECT * FROM servers WHERE id = ?", resolvedServerId)
	srv := s.GetLiveServerOverlay(server.MapServerRow(srvRow))

	var output string
	fields := strings.Fields(cmd)
	base := ""
	if len(fields) > 0 {
		base = fields[0]
	}

	switch {
	case cmd == "help":
		output = "Available allowlisted commands: uname -a, uptime, df -h, free -m, systemctl status, nginx -t, php -v, ss -tulpn, top -n 1, whoami, ls /var/www"
	case base == "whoami":
		output = "nexus-admin"
	case strings.HasPrefix(cmd, "uname"):
		output = fmt.Sprintf("Linux %s %s #48-Ubuntu SMP PREEMPT_DYNAMIC %s GNU/Linux", srv.Hostname, srv.KernelVersion, srv.Architecture)
	case base == "uptime":
		output = fmt.Sprintf(" 16:50:12 up %d days, 1 user, load average: %s", int(srv.UptimeSeconds/86400), joinFloats(srv.LoadAverage[:]))
	case strings.HasPrefix(cmd, "free"):
		totalMb := int(math.Round(srv.RAMTotalGB * 1024))
		usedMb := int(math.Round(srv.RAMUsedGB * 1024))
		output = fmt.Sprintf("               total        used        free      shared  buff/cache   available\nMem:           %d       %d        %d         412        3120        %d\nSwap:           %d         %d        %d",
			totalMb, usedMb, totalMb-usedMb, totalMb-usedMb+1800, int(srv.SwapTotalGB*1024), int(math.Round(srv.SwapUsedGB*1024)), int(srv.SwapTotalGB*1024)-int(math.Round(srv.SwapUsedGB*1024)))
	case strings.HasPrefix(cmd, "df"):
		lines := []string{"Filesystem      Size  Used Avail Use% Mounted on"}
		for _, p := range srv.Partitions {
			lines = append(lines, fmt.Sprintf("/dev/nvme0n1p1  %gG  %gG  %gG  %d%% %s", p.TotalGB, p.UsedGB, p.TotalGB-p.UsedGB, int(math.Round((p.UsedGB/p.TotalGB)*100)), p.MountPoint))
		}
		output = strings.Join(lines, "\n")
	case strings.HasPrefix(cmd, "nginx -t"):
		output = "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful"
	case strings.HasPrefix(cmd, "php -v"):
		defRow, ok := server.GetMap("SELECT * FROM php_versions WHERE is_default = 1 LIMIT 1")
		if !ok {
			defRow, _ = server.GetMap("SELECT * FROM php_versions LIMIT 1")
		}
		def := server.MapPhpVersionRow(defRow)
		output = fmt.Sprintf("PHP %s.4 (cli) (built: Nov 21 2026 11:04:12) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.4.0, with Zend OPcache v%s.4", def.Version, def.Version)
	case strings.HasPrefix(cmd, "systemctl"):
		lines := []string{}
		for _, row := range server.QueryMaps("SELECT * FROM services WHERE server_id = ?", server.RowInt(srvRow, "id")) {
			svc := server.MapServiceRow(row)
			lines = append(lines, fmt.Sprintf("%-18s loaded %-10s %s", svc.Name, svc.Status, svc.DisplayName))
		}
		output = strings.Join(lines, "\n")
	case strings.HasPrefix(cmd, "ss"):
		output = "Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port\ntcp    LISTEN  0       511     0.0.0.0:80           0.0.0.0:*\ntcp    LISTEN  0       511     0.0.0.0:443          0.0.0.0:*\ntcp    LISTEN  0       128     10.12.0.14:22        0.0.0.0:*"
	case strings.HasPrefix(cmd, "ls"):
		lsRes := server.ListLinuxFiles("/var/www")
		entries, _ := lsRes["entries"].([]types.FileEntry)
		lines := []string{}
		for _, f := range entries {
			lines = append(lines, fmt.Sprintf("%s %-18s %8d %s", f.Permissions, f.Owner, f.SizeBytes, f.Name))
		}
		output = strings.Join(lines, "\n")
	default:
		output = fmt.Sprintf("Command %q is not in the NEXUS Agent allowlist. Type \"help\" to inspect permitted diagnostic commands.", base)
	}

	s.AppendAudit(&actor, "TERMINAL_EXEC", srv.Name,
		fmt.Sprintf("Executed terminal command: %s", cmd), srv.ID, "info", ipAddress)
	return map[string]any{"output": output}
}

func joinFloats(vals []float64) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%g", v)
	}
	return strings.Join(parts, ", ")
}
