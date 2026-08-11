package router

import (
	"fmt"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service"
)

const (
	newAPIAuthzOwner       = "team-relay-newapi"
	newAPIAuthzOwnerSub    = "user:team-relay-newapi"
	newAPIAuthzGeneratedAt = int64(1765000000)
	newAPIAuthzExpiresAt   = int64(1798000000)
)

type newAPIAuthzArtifact struct {
	SchemaVersion    int                            `json:"schema_version"`
	Service          string                         `json:"service"`
	Owner            string                         `json:"owner"`
	OwnerSub         string                         `json:"owner_sub"`
	ManifestID       string                         `json:"manifest_id"`
	GeneratedAt      int64                          `json:"generated_at"`
	DigestScope      string                         `json:"digest_scope"`
	Permissions      []newAPIArtifactPermission     `json:"permissions"`
	Entries          []newAPIArtifactRoute          `json:"entries"`
	Functions        []newAPIArtifactRoute          `json:"functions"`
	MachineEndpoints []newAPIArtifactRoute          `json:"machine_endpoints"`
	MachineDataPlane []enterpriseMachineDataPlane   `json:"machine_data_plane"`
	Exemptions       []newAPIArtifactRouteExemption `json:"exemptions"`
}

type newAPIArtifactPermission struct {
	Key             string                        `json:"key"`
	Risk            service.EnterpriseRisk        `json:"risk"`
	PrincipalClass  string                        `json:"principal_class"`
	OwnerSub        string                        `json:"owner_sub"`
	Approval        newAPIArtifactGrantApproval   `json:"approval"`
	Recertification newAPIArtifactRecertification `json:"recertification"`
}

type newAPIArtifactGrantApproval struct {
	MinimumApprovals int `json:"minimum_approvals"`
}

type newAPIArtifactRecertification struct {
	IntervalDays int `json:"interval_days"`
}

type newAPIArtifactRoute struct {
	Method      string                      `json:"method"`
	Path        string                      `json:"path"`
	Handler     string                      `json:"handler"`
	Action      string                      `json:"action"`
	Permission  string                      `json:"permission"`
	Plane       string                      `json:"plane"`
	Auth        string                      `json:"auth,omitempty"`
	Resource    newAPIArtifactResource      `json:"resource"`
	Zone        string                      `json:"zone"`
	MFA         string                      `json:"mfa"`
	Approval    newAPIArtifactRouteApproval `json:"approval"`
	Consequence newAPIArtifactConsequence   `json:"consequence"`
	Audit       newAPIArtifactAudit         `json:"audit"`
	Legacy      *newAPIArtifactLegacy       `json:"legacy,omitempty"`
}

type newAPIArtifactResource struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Resolution  string `json:"resolution"`
	Cardinality string `json:"cardinality"`
	Field       string `json:"field,omitempty"`
	ID          string `json:"id,omitempty"`
	Format      string `json:"format,omitempty"`
	MaxBytes    int    `json:"max_bytes,omitempty"`
}

type newAPIArtifactRouteApproval struct {
	Required     bool `json:"required"`
	MinApprovals int  `json:"min_approvals"`
}

type newAPIArtifactConsequence struct {
	Required   bool   `json:"required"`
	TokenClass string `json:"token_class"`
}

type newAPIArtifactAudit struct {
	Required bool   `json:"required"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
}

type newAPIArtifactLegacy struct {
	Mode        string `json:"mode"`
	Resource    string `json:"resource,omitempty"`
	Action      string `json:"action,omitempty"`
	Authorizing bool   `json:"authorizing"`
}

type newAPIArtifactRouteExemption struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Handler     string `json:"handler"`
	Reason      string `json:"reason"`
	Owner       string `json:"owner"`
	IssuedAt    int64  `json:"issued_at"`
	ExpiresAt   int64  `json:"expires_at"`
	ApprovalRef string `json:"approval_ref"`
}

// GenerateNewAPIAuthzArtifact deterministically projects the runtime route
// manifest into the fleet-wide service authorization artifact.
func GenerateNewAPIAuthzArtifact() ([]byte, error) {
	artifact, err := buildNewAPIAuthzArtifact(loadedEnterpriseManifest)
	if err != nil {
		return nil, err
	}
	raw, err := common.Marshal(artifact)
	if err != nil {
		return nil, fmt.Errorf("marshal NewAPI authorization artifact: %w", err)
	}
	return append(raw, '\n'), nil
}

func buildNewAPIAuthzArtifact(manifest enterprisePermissionManifest) (newAPIAuthzArtifact, error) {
	artifact := newAPIAuthzArtifact{
		SchemaVersion: 1,
		Service:       "newapi",
		Owner:         newAPIAuthzOwner,
		OwnerSub:      newAPIAuthzOwnerSub,
		ManifestID:    "newapi-authz-v1",
		GeneratedAt:   newAPIAuthzGeneratedAt,
		DigestScope:   "authz-manifest-v1",
	}
	permissionRisks := make(map[string]service.EnterpriseRisk, len(manifest.Permissions))
	for _, definition := range manifest.Permissions {
		minimumApprovals, intervalDays := newAPIArtifactGovernance(definition.Risk)
		artifact.Permissions = append(artifact.Permissions, newAPIArtifactPermission{
			Key: definition.Key, Risk: definition.Risk,
			PrincipalClass: enterprisePermissionPrincipalClass(definition),
			OwnerSub:       newAPIAuthzOwnerSub,
			Approval:       newAPIArtifactGrantApproval{MinimumApprovals: minimumApprovals},
			Recertification: newAPIArtifactRecertification{
				IntervalDays: intervalDays,
			},
		})
		permissionRisks[definition.Key] = definition.Risk
	}
	for _, entry := range manifest.Entries {
		risk, ok := permissionRisks[entry.Permission]
		if !ok {
			return newAPIAuthzArtifact{}, fmt.Errorf("entry %q references unknown permission", entry.Name)
		}
		minimumApprovals, _ := newAPIArtifactGovernance(risk)
		artifact.Entries = append(artifact.Entries, newAPIArtifactRoute{
			Method: "GET", Path: "/", Handler: "dashboard-entry:" + entry.Name,
			Action: entry.Permission, Permission: entry.Permission, Plane: "browser-safe",
			Resource: newAPIArtifactResource{Type: "route", Source: "static", Resolution: "pre-handler", Cardinality: "single", ID: entry.Name},
			Zone:     "internal", MFA: "none",
			Approval:    newAPIArtifactRouteApproval{Required: false, MinApprovals: minimumApprovals},
			Consequence: newAPIArtifactConsequence{Required: false, TokenClass: "none"},
			Audit:       newAPIArtifactAudit{Required: true, Target: "dashboard", Severity: "info"},
		})
	}
	for _, group := range manifest.RouteGroups {
		for _, route := range group.Routes {
			fullPath, err := joinEnterpriseManifestPath(group.BasePath, route.Path)
			if err != nil {
				return newAPIAuthzArtifact{}, err
			}
			risk, ok := permissionRisks[route.Permission]
			if !ok {
				return newAPIAuthzArtifact{}, fmt.Errorf("route %s %s references unknown permission", route.Method, fullPath)
			}
			legacy := group.Legacy
			if route.Legacy != nil {
				legacy = *route.Legacy
			}
			artifact.Functions = append(artifact.Functions, newAPIArtifactFunction(route, fullPath, risk, legacy))
		}
	}
	for _, endpoint := range manifest.MachineEndpoints {
		risk, ok := permissionRisks[endpoint.Permission]
		if !ok {
			return newAPIAuthzArtifact{}, fmt.Errorf("machine endpoint %s %s references unknown permission", endpoint.Method, endpoint.Path)
		}
		minimumApprovals, _ := newAPIArtifactGovernance(risk)
		artifact.MachineEndpoints = append(artifact.MachineEndpoints, newAPIArtifactRoute{
			Method: endpoint.Method, Path: endpoint.Path, Handler: endpoint.Handler,
			Action: endpoint.Permission, Permission: endpoint.Permission, Plane: "machine",
			Resource: newAPIArtifactResourceFromSpec(endpoint.Resource),
			Zone:     "internal", MFA: "none",
			Approval:    newAPIArtifactRouteApproval{Required: false, MinApprovals: minimumApprovals},
			Consequence: newAPIArtifactConsequence{Required: true, TokenClass: "jml"},
			Audit:       newAPIArtifactAudit{Required: endpoint.Audit, Target: endpoint.Resource.Type, Severity: "critical"},
		})
	}
	artifact.MachineDataPlane = append(artifact.MachineDataPlane, manifest.MachineDataPlane...)
	for index, exemption := range manifest.Exemptions {
		artifact.Exemptions = append(artifact.Exemptions, newAPIArtifactRouteExemption{
			Method: exemption.Method, Path: exemption.Path,
			Handler: newAPIArtifactHandler(exemption.Method, exemption.Path), Reason: exemption.Reason,
			Owner: newAPIAuthzOwner, IssuedAt: newAPIAuthzGeneratedAt, ExpiresAt: newAPIAuthzExpiresAt,
			ApprovalRef: fmt.Sprintf("iga-newapi-exempt-2026-%03d", index+1),
		})
	}
	return artifact, nil
}

func newAPIArtifactFunction(route enterpriseManifestRoute, fullPath string, risk service.EnterpriseRisk, legacy enterpriseLegacySpec) newAPIArtifactRoute {
	minimumApprovals, _ := newAPIArtifactGovernance(risk)
	auth := ""
	if enterpriseHumanRouteAuth(route) == enterpriseHybridVideoAuth {
		auth = "dashboard-or-token"
	}
	consequenceRequired := risk == service.EnterpriseRiskCritical && isMutationMethod(route.Method)
	tokenClass := "none"
	if consequenceRequired {
		tokenClass = "newapi-mutation"
	}
	auditRequired := route.Audit || isMutationMethod(route.Method)
	return newAPIArtifactRoute{
		Method: route.Method, Path: fullPath, Handler: newAPIArtifactHandler(route.Method, fullPath),
		Action: route.Permission, Permission: route.Permission, Plane: "browser-safe", Auth: auth,
		Resource: newAPIArtifactResourceFromSpec(route.Resource), Zone: "internal", MFA: newAPIArtifactMFA(risk),
		Approval:    newAPIArtifactRouteApproval{Required: false, MinApprovals: minimumApprovals},
		Consequence: newAPIArtifactConsequence{Required: consequenceRequired, TokenClass: tokenClass},
		Audit:       newAPIArtifactAudit{Required: auditRequired, Target: route.Resource.Type, Severity: newAPIArtifactSeverity(risk)},
		Legacy:      &newAPIArtifactLegacy{Mode: legacy.Mode, Resource: legacy.Resource, Action: legacy.Action, Authorizing: false},
	}
}

func newAPIArtifactResourceFromSpec(spec enterpriseResourceSpec) newAPIArtifactResource {
	resource := newAPIArtifactResource{
		Type: spec.Type, Source: spec.Source, Resolution: "pre-handler", Cardinality: "single",
		Field: spec.Field, ID: spec.ID, Format: spec.Format,
	}
	if spec.Source == "body" {
		resource.MaxBytes = 4096
	}
	return resource
}

func newAPIArtifactGovernance(risk service.EnterpriseRisk) (int, int) {
	switch risk {
	case service.EnterpriseRiskCritical:
		return 2, 90
	case service.EnterpriseRiskHigh:
		return 2, 180
	case service.EnterpriseRiskMedium, service.EnterpriseRiskLow:
		return 1, 365
	default:
		return 0, 0
	}
}

func newAPIArtifactMFA(risk service.EnterpriseRisk) string {
	if risk == service.EnterpriseRiskCritical || risk == service.EnterpriseRiskHigh {
		return "strong"
	}
	return "none"
}

func newAPIArtifactSeverity(risk service.EnterpriseRisk) string {
	switch risk {
	case service.EnterpriseRiskCritical:
		return "critical"
	case service.EnterpriseRiskHigh:
		return "error"
	case service.EnterpriseRiskMedium:
		return "warning"
	default:
		return "info"
	}
}

func newAPIArtifactHandler(method, path string) string {
	return "route:" + strings.ToUpper(method) + ":" + path
}
