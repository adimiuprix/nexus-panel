package services

import (
	"fmt"
	"net/http"
	"strings"

	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/models"
)

type ServiceControlService struct {
	BaseService
}

func NewServiceControlService(store *db.Store) *ServiceControlService {
	return &ServiceControlService{BaseService: BaseService{Store: store}}
}

func (s *ServiceControlService) AckAlert(actor *models.UserAccount, id, ipAddress string) bool {
	numericID := s.ParseNumericID(id)
	if numericID <= 0 {
		return false
	}
	row := s.Store.GetMap("SELECT * FROM alerts WHERE id = ?", numericID)
	if row == nil {
		return false
	}
	alert := db.MapAlertRow(row)
	_, _, _ = s.Store.ExecSQL("UPDATE alerts SET acknowledged = 1 WHERE id = ?", numericID)
	s.AppendAudit(
		actor,
		"ALERT_ACK",
		alert.Title,
		fmt.Sprintf("Acknowledged %s alert", strings.ToLower(alert.Category)),
		"info",
		ipAddress,
	)
	return true
}

func (s *ServiceControlService) ServiceAction(
	actor *models.UserAccount,
	name, action, ipAddress string,
) (svc *models.SystemService, status int, errMsg string) {
	ok, service, note, errStr := linux.ControlLinuxServiceOnOs(name, action)
	if !ok || service == nil {
		if errStr == "" {
			errStr = fmt.Sprintf("Failed to execute %s on %s.", action, name)
		}
		st := http.StatusBadRequest
		if strings.Contains(errStr, "was not found") {
			st = http.StatusNotFound
		}
		return nil, st, errStr
	}

	if action == "toggle-boot" {
		verb := "Disabled"
		if service.EnabledOnBoot {
			verb = "Enabled"
		}
		s.AppendAudit(
			actor,
			"SERVICE_BOOT_POLICY",
			service.Name+".service",
			fmt.Sprintf("%s on boot (%s)", verb, note),
			"info",
			ipAddress,
		)
	} else {
		severity := "info"
		if service.Name == "ssh" && action == "stop" {
			severity = "high-risk"
		}
		s.AppendAudit(
			actor,
			"SERVICE_CONTROL",
			service.Name+".service",
			fmt.Sprintf("Executed %s (%s)", action, note),
			severity,
			ipAddress,
		)
	}
	return service, http.StatusOK, ""
}

func (s *ServiceControlService) CreateService(
	actor *models.UserAccount,
	payload models.CreateServicePayload,
	ipAddress string,
) (svc *models.SystemService, errMsg string) {
	ok, service, note, errStr := linux.CreateLinuxServiceOnOs(payload)
	if !ok || service == nil {
		if errStr == "" {
			errStr = "Failed to create Linux service."
		}
		return nil, errStr
	}
	s.AppendAudit(
		actor,
		"SERVICE_CREATE",
		service.Name+".service",
		fmt.Sprintf("Created Linux service unit (%s)", note),
		"info",
		ipAddress,
	)
	return service, ""
}

func (s *ServiceControlService) DeleteService(
	actor *models.UserAccount,
	name, ipAddress string,
) (ok bool, status int, errMsg string) {
	resOk, note, errStr := linux.DeleteCustomLinuxServiceOnOs(name)
	if !resOk {
		if errStr == "" {
			errStr = fmt.Sprintf(`Failed to delete service "%s".`, name)
		}
		return false, http.StatusBadRequest, errStr
	}
	cleanName := strings.TrimSuffix(strings.TrimSpace(name), ".service")
	s.AppendAudit(
		actor,
		"SERVICE_DELETE",
		cleanName+".service",
		note,
		"warning",
		ipAddress,
	)
	return true, http.StatusOK, ""
}
